// Package store keeps snapshots, events and undelivered messages in one file
package store

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/devlab-rwa/rwa-watch/pkg/event"
	"github.com/devlab-rwa/rwa-watch/pkg/rules"
	"go.etcd.io/bbolt"
	berrors "go.etcd.io/bbolt/errors"
)

const (
	keepCheckpoints = 8
	keepEvents      = 10_000
)

// Checkpoint is the state of a target at one block
type Checkpoint struct {
	Block  uint64       `json:"block"`
	Hash   string       `json:"hash"`
	Time   uint64       `json:"time"`
	Memory rules.Memory `json:"memory"`
}

// Delivery is an event on its way to one recipient
type Delivery struct {
	Seq       uint64      `json:"-"`
	Recipient string      `json:"recipient"`
	Event     event.Event `json:"event"`
	Attempts  int         `json:"attempts"`
	Next      time.Time   `json:"next"`
	Error     string      `json:"error,omitempty"`
}

// Record is a stored event with the target it belongs to
type Record struct {
	Key        string      `json:"key"`
	Event      event.Event `json:"event"`
	Recipients []string    `json:"recipients,omitempty"`
	// Withdrawn events stay for the history
	Withdrawn bool `json:"withdrawn,omitempty"`
}

// Commit is everything one cycle changes. It is saved as a whole or not at all.
type Commit struct {
	Key         string
	Checkpoints []Checkpoint
	Events      []event.Event
	Recipients  []string
	// Withdraw voids the events of the target after this block
	Withdraw *uint64
}

var (
	targets = []byte("targets")
	events  = []byte("events")
	outbox  = []byte("outbox")
)

// ErrLocked means another rwa-watch works with the same state
var ErrLocked = errors.New("another rwa-watch is running with this state file")

// Store opens the file for each operation, so that a running service does not block readers
type Store struct{ path string }

func New(path string) *Store { return &Store{path} }

// Lock keeps a second service away until the returned function is called
func (s *Store) Lock() (func() error, error) {
	db, err := bbolt.Open(s.path+".lock", 0o600, &bbolt.Options{Timeout: 100 * time.Millisecond})
	if errors.Is(err, berrors.ErrTimeout) {
		return nil, ErrLocked
	} else if err != nil {
		return nil, fmt.Errorf("the state file cannot be created in %s: %w", filepath.Dir(s.path), err)
	}
	return db.Close, nil
}

func (s *Store) view(f func(*bbolt.Tx) error) error {
	if info, err := os.Stat(s.path); errors.Is(err, os.ErrNotExist) || err == nil && info.Size() == 0 {
		return nil
	}
	return s.open(true, func(db *bbolt.DB) error { return db.View(f) })
}

func (s *Store) update(f func(*bbolt.Tx) error) error {
	return s.open(false, func(db *bbolt.DB) error {
		return db.Update(func(tx *bbolt.Tx) error {
			for _, name := range [][]byte{targets, events, outbox} {
				if _, err := tx.CreateBucketIfNotExists(name); err != nil {
					return err
				}
			}
			return f(tx)
		})
	})
}

func (s *Store) open(readOnly bool, f func(*bbolt.DB) error) (err error) {
	var db *bbolt.DB
	defer func() {
		p := recover() // bbolt panics on a damaged page
		if db != nil {
			err = errors.Join(err, db.Close())
		}
		if p != nil || damaged(err) {
			err = fmt.Errorf("the state file %s is damaged; delete it to start anew", s.path)
		}
	}()
	db, err = bbolt.Open(s.path, 0o600, &bbolt.Options{Timeout: 30 * time.Second, ReadOnly: readOnly})
	if err != nil {
		return fmt.Errorf("opening the state file: %w", err)
	}
	return f(db)
}

func damaged(err error) bool {
	var syntax *json.SyntaxError
	var kind *json.UnmarshalTypeError
	return errors.Is(err, berrors.ErrInvalid) || errors.Is(err, berrors.ErrChecksum) || errors.Is(err, berrors.ErrVersionMismatch) ||
		errors.As(err, &syntax) || errors.As(err, &kind) || err != nil && strings.Contains(err.Error(), "file size too small")
}

// Load returns the checkpoints of a target, oldest first
func (s *Store) Load(key string) (list []Checkpoint, err error) {
	err = s.view(func(tx *bbolt.Tx) error {
		if b := tx.Bucket(targets); b != nil {
			if raw := b.Get([]byte(key)); raw != nil {
				return json.Unmarshal(raw, &list)
			}
		}
		return nil
	})
	return list, err
}

func number(n uint64) []byte { return binary.BigEndian.AppendUint64(nil, n) }

func put(b *bbolt.Bucket, key []byte, v any) error {
	raw, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return b.Put(key, raw)
}

func add(b *bbolt.Bucket, v any) error {
	seq, err := b.NextSequence()
	if err != nil {
		return err
	}
	return put(b, number(seq), v)
}

// Save stores a commit and returns the events that are new, with withdrawals first
func (s *Store) Save(c Commit) (fresh []event.Event, err error) {
	if n := len(c.Checkpoints); n > keepCheckpoints {
		c.Checkpoints = c.Checkpoints[n-keepCheckpoints:]
	}
	err = s.update(func(tx *bbolt.Tx) error {
		history, queue := tx.Bucket(events), tx.Bucket(outbox)
		if c.Withdraw != nil {
			if fresh, err = withdraw(history, queue, &c); err != nil {
				return err
			}
		}
		for _, e := range c.Events {
			if err := add(history, Record{Key: c.Key, Event: e, Recipients: c.Recipients}); err != nil {
				return err
			}
			for _, name := range c.Recipients {
				if err := add(queue, Delivery{Recipient: name, Event: e}); err != nil {
					return err
				}
			}
			fresh = append(fresh, e)
		}
		if err := trim(history); err != nil {
			return err
		}
		return put(tx.Bucket(targets), []byte(c.Key), c.Checkpoints)
	})
	if err != nil {
		return nil, err
	}
	return fresh, nil
}

// withdraw drops messages not sent yet and queues a notice for each one that was sent. An event
// found again in the same block stays as it is and is taken out of the commit.
func withdraw(history, queue *bbolt.Bucket, c *Commit) (notices []event.Event, err error) {
	waiting := map[string]map[string][]byte{} // event ID, recipient, key
	if err := each(queue, func(k []byte, d Delivery) error {
		if waiting[d.Event.ID] == nil {
			waiting[d.Event.ID] = map[string][]byte{}
		}
		waiting[d.Event.ID][d.Recipient] = k
		return nil
	}); err != nil {
		return nil, err
	}
	void, kept, gone := map[string]Record{}, map[string]bool{}, map[string]bool{}
	var order []string
	if err := each(history, func(k []byte, r Record) error {
		switch {
		case r.Key != c.Key || r.Event.Withdraws != "" || r.Event.Rule == event.CheckFailed:
		case r.Withdrawn:
			gone[r.Event.ID] = true
		case slices.ContainsFunc(c.Events, func(e event.Event) bool { return e.ID == r.Event.ID }):
			kept[r.Event.ID] = true
		case r.Event.Block <= *c.Withdraw:
		default:
			void[string(k)] = r
			order = append(order, string(k))
		}
		return nil
	}); err != nil {
		return nil, err
	}
	c.Events = slices.DeleteFunc(slices.Clone(c.Events), func(e event.Event) bool { return kept[e.ID] })
	for i, e := range c.Events {
		// The chain went back to a block it had replaced: a new ID, because recipients drop repeated ones
		for gone[c.Events[i].ID] {
			c.Events[i].ID = event.ID("again", e.ID, c.Events[i].ID)
		}
	}
	for _, k := range order {
		r := void[k]
		r.Withdrawn = true
		if err := put(history, []byte(k), r); err != nil {
			return nil, err
		}
		notice, sent := event.Withdraw(r.Event), len(r.Recipients) == 0
		for _, name := range r.Recipients {
			if key := waiting[r.Event.ID][name]; key != nil {
				if err := queue.Delete(key); err != nil {
					return nil, err
				}
				continue
			}
			sent = true
			if err := add(queue, Delivery{Recipient: name, Event: notice}); err != nil {
				return nil, err
			}
		}
		if sent {
			notices = append(notices, notice)
			if err := add(history, Record{Key: c.Key, Event: notice}); err != nil {
				return nil, err
			}
		}
	}
	return notices, nil
}

func each[T any](b *bbolt.Bucket, f func(key []byte, v T) error) error {
	return b.ForEach(func(k, raw []byte) error {
		var v T
		if err := json.Unmarshal(raw, &v); err != nil {
			return err
		}
		return f(append([]byte(nil), k...), v)
	})
}

func trim(history *bbolt.Bucket) error {
	last := history.Sequence()
	if last <= keepEvents {
		return nil
	}
	var old [][]byte
	c := history.Cursor()
	for k, _ := c.First(); k != nil && binary.BigEndian.Uint64(k) <= last-keepEvents; k, _ = c.Next() {
		old = append(old, append([]byte(nil), k...))
	}
	for _, k := range old {
		if err := history.Delete(k); err != nil {
			return err
		}
	}
	return nil
}

// Undelivered lists the messages still in the queue, oldest first
func (s *Store) Undelivered() (list []Delivery, err error) {
	err = s.view(func(tx *bbolt.Tx) error {
		b := tx.Bucket(outbox)
		if b == nil {
			return nil
		}
		return each(b, func(k []byte, d Delivery) error {
			d.Seq = binary.BigEndian.Uint64(k)
			list = append(list, d)
			return nil
		})
	})
	return list, err
}

// Queued tells whether a message still has to be sent
func (s *Store) Queued(d Delivery) (queued bool, err error) {
	err = s.view(func(tx *bbolt.Tx) error {
		b := tx.Bucket(outbox)
		queued = b != nil && b.Get(number(d.Seq)) != nil
		return nil
	})
	return queued, err
}

// Done removes a delivered message. If the event was withdrawn during the delivery, the
// recipient gets the withdrawal too.
func (s *Store) Done(d Delivery) error {
	return s.update(func(tx *bbolt.Tx) error {
		b := tx.Bucket(outbox)
		if b.Get(number(d.Seq)) == nil && d.Event.Withdraws == "" {
			return add(b, Delivery{Recipient: d.Recipient, Event: event.Withdraw(d.Event)})
		}
		return b.Delete(number(d.Seq))
	})
}

// Retry stores a failed attempt. A message withdrawn in the meantime stays removed.
func (s *Store) Retry(d Delivery) error {
	return s.update(func(tx *bbolt.Tx) error {
		if b := tx.Bucket(outbox); b.Get(number(d.Seq)) != nil {
			return put(b, number(d.Seq), d)
		}
		return nil
	})
}

// Events lists stored events, oldest first
func (s *Store) Events() (list []Record, err error) {
	err = s.view(func(tx *bbolt.Tx) error {
		b := tx.Bucket(events)
		if b == nil {
			return nil
		}
		return each(b, func(_ []byte, r Record) error {
			list = append(list, r)
			return nil
		})
	})
	return list, err
}
