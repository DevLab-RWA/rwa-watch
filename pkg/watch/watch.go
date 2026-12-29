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
	"github.com/devlab-rwa/rwa-watch/pkg/diff"
	"github.com/devlab-rwa/rwa-watch/pkg/event"
	"github.com/devlab-rwa/rwa-watch/pkg/rules"
	"github.com/devlab-rwa/rwa-watch/pkg/store"
	"github.com/ethereum/go-ethereum/common"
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
	// Since when checks fail, and whether the recipients know
	failing time.Time
	told    bool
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
func (w *Watcher) inspect(ctx context.Context, backend collect.Backend, head collect.Header) (*report.Report, error) {
	t := w.Target
	if t.Type == config.Contract {
		return contract.Inspect(ctx, backend, t.Token, t.ChainID, head)
	}
	rep, err := engine.Inspect(ctx, backend, engine.Options{Token: t.Token, ChainID: t.ChainID, Block: &head.Number, Version: w.Version})
	if errors.Is(err, engine.ErrNotToken) {
		return nil, fmt.Errorf("%w; to watch another kind of contract, set type: contract", err)
	}
	return rep, err
}

// Limitations of every report. The README has them, so they are not repeated for each target.
var general = []string{
	"only addresses the tool found are listed; a contract can have other holders of a right",
	"rights are confirmed by simulated calls, which a contract can detect and answer differently",
	"not every dependency on oracles, bridges and other contracts is found",
	"the DevLab platform is recognized by its functions, not by comparing its code",
}

// limits names what could not be read about this target
func limits(rep *report.Report, code *diff.Code) []string {
	list := slices.DeleteFunc(slices.Clone(rep.Limitations), func(l string) bool { return slices.Contains(general, l) })
	if u := rep.Upgradeability; u.Status == report.Undetermined && !contract.IsSafe(rep) {
		text := "it is not clear whether the code can be replaced: " + u.Reason
		if code != nil && code.Slots != nil {
			text += ". The program compares the contracts named in its storage, which can miss a change or report a harmless one"
		}
		list = append(list, text)
	}
	if code != nil && code.Unread {
		list = append(list, "the list of functions the contract gives could not be read, so replaced parts of its code cannot be seen")
	}
	return list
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

// tail is how many checked blocks are read again. Some nodes give a new block before its events;
// with final blocks this is long over.
func (w *Watcher) tail() uint64 {
	if w.Target.Depth == nil {
		return 0
	}
	return 100 - min(100, *w.Target.Depth)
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

	var silent []string
	if base != nil {
		silent = base.Memory.Silent
	}
	backend := newBounded(w.Backend, silent)
	rep, err := w.inspect(ctx, backend, head)
	if err != nil {
		return Result{}, err
	}
	if rep.Subject.BlockHash != head.Hash.Hex() {
		return Result{}, engine.ErrReorg
	}
	in := rules.Input{Target: &w.Target, Backend: backend, Reader: collect.NewReader(ctx, backend, head.Number), Report: rep, Head: head, Tail: w.tail(),
		Memory: &rules.Memory{}, Fetch: w.Fetch, Silent: func(a string) bool { return backend.silent[common.HexToAddress(a)] }}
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
	if in.Memory.Silent = backend.unread(); !res.First {
		out.Events = append(out.Events, w.unread(head, silent, in.Memory.Silent)...)
	}
	points = append(slices.Clone(points), store.Checkpoint{Block: head.Number, Hash: head.Hash.Hex(), Time: head.Time, Memory: *in.Memory})
	res.Notes = slices.Concat(out.Notes, limits(rep, in.Memory.Code), backend.notes())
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
	scanned := max(w.scanned, last.Block)
	if scanned >= head.Number {
		return false, nil
	}
	found, err := rules.Watched(ctx, w.Backend, last.Memory, rules.Span{Last: last.Block, Scanned: scanned, To: head.Number, Tail: w.tail()})
	if err == nil && !found {
		w.scanned = head.Number
	}
	return found, hide(err)
}

const (
	// The recipients are told when checks have failed for so long
	quiet = 3 * time.Hour
	// StaleAfter is the age of a settled block that points to a stuck node or chain
	StaleAfter = 6 * time.Hour
)

// blind tells the recipients when the target could not be checked for a long time, and when it can
// be again. Otherwise silence would look as if nothing had happened.
func (w *Watcher) blind(now time.Time, res Result, failure error) error {
	reason, since := "", now
	if at := time.Unix(int64(res.Time), 0); failure != nil {
		reason = failure.Error()
	} else if now.Sub(at) > StaleAfter {
		reason, since = "the node shows no newer block, so the node or the chain may be stuck", at
	}
	if reason == "" {
		if w.told {
			if err := w.tell(now, event.Info, "This target is checked again. Changes since the last check are reported as usual."); err != nil {
				return err
			}
		}
		w.failing, w.told = time.Time{}, false
		return nil
	}
	if w.failing.IsZero() || since.Before(w.failing) {
		w.failing = since
	}
	if w.told || now.Sub(w.failing) < quiet {
		return nil
	}
	err := w.tell(now, event.High, fmt.Sprintf("This target could not be checked since %s. No change is reported until this works again. Reason: %s.",
		w.failing.UTC().Format(time.RFC3339), reason))
	w.told = err == nil
	return err
}

// tell queues a message about the checks themselves
func (w *Watcher) tell(now time.Time, severity event.Severity, text string) error {
	key := Key(w.Target)
	points, err := w.State.Load(key)
	if err != nil {
		return err
	}
	block := uint64(0)
	if n := len(points); n > 0 {
		block = points[n-1].Block
	}
	_, err = w.State.Save(store.Commit{Key: key, Checkpoints: points, Recipients: w.Recipients,
		Events: []event.Event{w.message(severity, block, now, text, w.failing.Unix())}})
	return err
}

// message is an event about the checks, not about the target
func (w *Watcher) message(severity event.Severity, block uint64, at time.Time, text string, id any) event.Event {
	subject := event.Subject{ChainID: w.Target.ChainID, Address: w.Target.Token.Hex()}
	return event.Event{
		Schema: event.Schema, ID: event.ID(subject, w.Target.Name, event.CheckFailed, severity, id), Target: w.Target.Name,
		Rule: event.CheckFailed, Severity: severity, Subject: subject, Block: block, ObservedAt: at.UTC().Format(time.RFC3339),
		Summary: event.Clean(text, 2000), Before: map[string]any{}, After: map[string]any{}, Evidence: event.None,
	}
}

// unread reports contracts whose answers cannot be read any more, and those that can be again
func (w *Watcher) unread(head collect.Header, before, now []string) (list []event.Event) {
	without := func(a, b []string) []string {
		return slices.DeleteFunc(slices.Clone(a), func(s string) bool { return slices.Contains(b, s) })
	}
	at := time.Unix(int64(head.Time), 0)
	if fresh := without(now, before); len(fresh) > 0 {
		list = append(list, w.message(event.High, head.Number, at, "The answers of "+names(fresh)+
			" are too long or take too long. Changes behind these contracts cannot be seen until this ends. A contract can do this on purpose.", head.Hash))
	}
	if back := without(before, now); len(back) > 0 {
		list = append(list, w.message(event.Info, head.Number, at, "The answers of "+names(back)+" can be read again.", head.Hash))
	}
	return list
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
				if err := w.blind(time.Now(), res, err); err != nil {
					done(Result{}, err)
				}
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
		first, err := rules.First(ctx, w.Backend, points[len(points)-1].Memory, rules.Span{Last: block, Scanned: block, To: next, Tail: w.tail()})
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
