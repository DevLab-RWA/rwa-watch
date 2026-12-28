// Package watch runs the checks of a target in a loop and delivers events
package watch

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"time"

	"github.com/devlab-rwa/rwa-inspect/pkg/collect"
	"github.com/devlab-rwa/rwa-inspect/pkg/engine"
	"github.com/devlab-rwa/rwa-inspect/pkg/report"
	"github.com/devlab-rwa/rwa-watch/internal/netfail"
	"github.com/devlab-rwa/rwa-watch/pkg/config"
	"github.com/devlab-rwa/rwa-watch/pkg/contract"
	"github.com/devlab-rwa/rwa-watch/pkg/event"
	"github.com/devlab-rwa/rwa-watch/pkg/rules"
	"github.com/devlab-rwa/rwa-watch/pkg/store"
)

// State is where a watcher keeps its results. store.Store implements it.
type State interface {
	Load(key string) ([]store.Checkpoint, error)
	Save(store.Commit) ([]event.Event, error)
}

// Watcher checks one token or contract
type Watcher struct {
	Target     config.Target
	Backend    collect.Backend
	State      State
	Recipients []string
	Version    string
	Fetch      func(ctx context.Context, uri string) ([]byte, error)

	scanned uint64
}

// Result is the outcome of one cycle
type Result struct {
	Events []event.Event
	Notes  []string
	Block  uint64
	Time   uint64
	// First means there was nothing to compare with
	First bool
	// Same means there is no new block
	Same bool
}

// Key names the state of a target. Another address, chain or type under the same name starts anew.
func Key(t config.Target) string {
	key := fmt.Sprintf("%s|%d|%s", t.Name, t.ChainID, t.Token.Hex())
	if t.Type == config.Contract {
		key += "|" + t.Type
	}
	return key
}

// inspect reads who controls the target at one block
func (w *Watcher) inspect(ctx context.Context, head collect.Header) (*report.Report, error) {
	t := w.Target
	if t.Type == config.Contract {
		return contract.Inspect(ctx, w.Backend, t.Token, t.ChainID, head)
	}
	rep, err := engine.Inspect(ctx, w.Backend, engine.Options{Token: t.Token, ChainID: t.ChainID, Block: &head.Number, Version: w.Version})
	if errors.Is(err, engine.ErrNotToken) {
		return nil, fmt.Errorf("%w; to watch another kind of contract, set type: contract", err)
	}
	return rep, err
}

func hexNumber(n uint64) string { return "0x" + strconv.FormatUint(n, 16) }

// head is the newest block that counts as settled
func (w *Watcher) head(ctx context.Context) (collect.Header, error) {
	if w.Target.Depth == nil {
		h, err := w.Backend.Header(ctx, "finalized")
		if err != nil {
			if _, other := w.Backend.Header(ctx, "latest"); other != nil {
				return h, other // the node gives nothing at all
			}
			return h, fmt.Errorf("the node does not give the finalized block; set confirmations to a number of blocks: %w", err)
		}
		return h, nil
	}
	h, err := w.Backend.Header(ctx, "latest")
	if err != nil || *w.Target.Depth == 0 {
		return h, err
	}
	return w.Backend.Header(ctx, hexNumber(h.Number-min(h.Number, *w.Target.Depth)))
}

// ErrBehind means the node shows an older block than before
var ErrBehind = errors.New("the node is behind the last checked block")

// hide takes the address of the node out of an error
func hide(err error) error {
	if err != nil && !errors.Is(err, context.Canceled) && netfail.Is(err) {
		return errors.New("no answer from the node, check your internet connection: " + netfail.Reason(err))
	}
	return err
}

// Cycle checks the target at the newest settled block
func (w *Watcher) Cycle(ctx context.Context) (Result, error) {
	head, err := w.head(ctx)
	if err != nil {
		return Result{}, hide(err)
	}
	return w.CycleAt(ctx, head)
}

// CycleAt checks the target at one block
func (w *Watcher) CycleAt(ctx context.Context, head collect.Header) (Result, error) {
	res, err := w.cycle(ctx, head)
	return res, hide(err)
}

func (w *Watcher) cycle(ctx context.Context, head collect.Header) (Result, error) {
	key := Key(w.Target)
	points, err := w.State.Load(key)
	if err != nil {
		return Result{}, err
	}
	var withdraw *uint64
	if n := len(points); n > 0 && points[n-1].Block > head.Number {
		return Result{}, ErrBehind
	}
	var base *store.Checkpoint
	deep := false
	for len(points) > 0 {
		last := points[len(points)-1]
		base = &last
		h, err := w.Backend.Header(ctx, hexNumber(last.Block))
		if err != nil {
			return Result{}, fmt.Errorf("reading the last checked block: %w", err)
		}
		if h.Hash.Hex() == last.Hash {
			break
		}
		points = points[:len(points)-1]
		withdraw = new(uint64)
		if deep = len(points) == 0; deep {
			*withdraw = last.Block // nothing older to compare with
		} else {
			*withdraw = points[len(points)-1].Block
		}
	}
	res := Result{Block: head.Number, Time: head.Time, First: base == nil}
	if withdraw == nil && !res.First && base.Block == head.Number {
		res.Same = true
		return res, nil
	}

	rep, err := w.inspect(ctx, head)
	if err != nil {
		return Result{}, err
	}
	if rep.Subject.BlockHash != head.Hash.Hex() {
		return Result{}, engine.ErrReorg
	}
	in := rules.Input{Target: &w.Target, Backend: w.Backend, Reader: collect.NewReader(ctx, w.Backend, head.Number), Report: rep, Head: head,
		Memory: &rules.Memory{}, Fetch: w.Fetch}
	if in.Fetch == nil {
		in.Fetch = rules.Fetch
	}
	if !res.First {
		memory, err := base.Memory.Clone()
		if err != nil {
			return Result{}, err
		}
		in.Compare, in.From, in.Memory = true, base.Block, &memory
	}
	out, err := rules.Run(ctx, in)
	if err != nil {
		return Result{}, err
	}
	again, err := w.Backend.Header(ctx, hexNumber(head.Number))
	if err != nil {
		return Result{}, err
	}
	if again.Hash != head.Hash {
		return Result{}, engine.ErrReorg
	}
	points = append(slices.Clone(points), store.Checkpoint{Block: head.Number, Hash: head.Hash.Hex(), Time: head.Time, Memory: *in.Memory})
	res.Notes = out.Notes
	if w.Target.Type == config.Contract {
		res.Notes = append(res.Notes, rep.Limitations...)
	}
	if deep {
		res.Notes = append(res.Notes, fmt.Sprintf("the chain replaced block %d, the oldest one remembered; look for events before it yourself", base.Block))
	}
	res.Events, err = w.State.Save(store.Commit{Key: key, Checkpoints: points, Events: out.Events, Recipients: w.Recipients, Withdraw: withdraw})
	return res, err
}

// Poll looks for events that should not wait for the next cycle
func (w *Watcher) Poll(ctx context.Context) (bool, error) {
	points, err := w.State.Load(Key(w.Target))
	if err != nil || len(points) == 0 {
		return true, err
	}
	head, err := w.head(ctx)
	if err != nil {
		return false, hide(err)
	}
	last := points[len(points)-1]
	from := max(w.scanned, last.Block) + 1
	if from > head.Number {
		return false, nil
	}
	found, err := rules.Watched(ctx, w.Backend, last.Memory.Contracts, from, head.Number)
	if err == nil && !found {
		w.scanned = head.Number
	}
	return found, hide(err)
}

// Run repeats cycles until the context ends
func (w *Watcher) Run(ctx context.Context, done func(Result, error)) {
	next, pause := time.Now(), time.Duration(w.Target.Poll)
	for {
		now := !time.Now().Before(next)
		if !now {
			found, err := w.Poll(ctx)
			if err != nil && ctx.Err() == nil {
				done(Result{}, err)
			}
			now = found
		}
		if now && ctx.Err() == nil {
			res, err := w.Cycle(ctx)
			if ctx.Err() == nil {
				done(res, err)
			}
			if err == nil {
				next, pause = time.Now().Add(time.Duration(w.Target.Interval)), time.Duration(w.Target.Poll)
			} else {
				next, pause = time.Now(), min(2*pause, time.Duration(w.Target.Interval))
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(pause):
		}
	}
}

// Replay runs the rules over past blocks: at every block with an event and at every step
func (w *Watcher) Replay(ctx context.Context, from, to, step uint64, done func(Result)) error {
	at := func(block uint64) error {
		h, err := w.Backend.Header(ctx, hexNumber(block))
		if err != nil {
			return hide(err)
		}
		res, err := w.CycleAt(ctx, h)
		if err != nil {
			return fmt.Errorf("block %d: %w", block, err)
		}
		done(res)
		return nil
	}
	if err := at(from); err != nil {
		return err
	}
	for block := from; block < to; {
		points, err := w.State.Load(Key(w.Target))
		if err != nil {
			return err
		}
		next := min(block+step, to)
		first, err := rules.First(ctx, w.Backend, points[len(points)-1].Memory.Contracts, block+1, next)
		if err != nil {
			return hide(err)
		}
		if first != 0 {
			next = first
		}
		if err := at(next); err != nil {
			return err
		}
		block = next
	}
	return nil
}
