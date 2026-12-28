package rules

import (
	"cmp"
	"context"
	"crypto/rand"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/devlab-rwa/rwa-inspect/pkg/collect"
	"github.com/devlab-rwa/rwa-watch/pkg/config"
	"github.com/devlab-rwa/rwa-watch/pkg/event"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto"
)

// Recent tells which events of a contract were already read
type Recent struct {
	Since uint64 `json:"since"`          // nothing up to this block is read again
	Tail  uint64 `json:"tail,omitempty"` // blocks before the end of the last check that are read again, also if the settings change
	// Blocks near the last check that had events
	Blocks []uint64 `json:"blocks,omitempty"`
}

// start is the block after which events are read
func (c Recent) start(s Span) uint64 { return max(c.Since, back(s.Last, max(s.Tail, c.Tail))) }

func back(block, n uint64) uint64 { return block - min(block, n) }

// Span is the part of the chain to look at
type Span struct {
	Last    uint64 // where the last full check ended
	Scanned uint64 // blocks up to here were already searched for events
	To      uint64
	Tail    uint64 // blocks before the start that are read again
}

// Unread is a run of blocks with more events than can be read
type Unread struct {
	From, To   uint64
	Signatures []string
}

// read loads the events since the last cycle, also from contracts the token used before
func (r *run) read(plan map[common.Address][]string) error {
	accounts := map[common.Address][]string{}
	for a, s := range r.Memory.Contracts {
		accounts[common.HexToAddress(a)] = s
	}
	for a, s := range plan {
		accounts[a] = s
	}
	recent := map[string]Recent{}
	for account, signatures := range accounts {
		name := account.Hex()
		old := r.Memory.Contracts[name]
		known, ok := r.Memory.Recent[name]
		if !ok || slices.ContainsFunc(signatures, func(s string) bool { return !slices.Contains(old, s) }) {
			known = Recent{Since: r.From}
		}
		list, unread, err := Logs(r.ctx, r.Backend, account, signatures, known.start(Span{Last: r.From, Tail: r.Tail})+1, r.Head.Number)
		if err != nil {
			return err
		}
		next := Recent{Since: max(known.Since, back(r.Head.Number, r.Tail)), Tail: r.Tail}
		for _, l := range list {
			if l.Block+r.Tail > r.Head.Number && !slices.Contains(next.Blocks, l.Block) {
				next.Blocks = append(next.Blocks, l.Block)
			}
			if l.Block > r.From || !slices.Contains(known.Blocks, l.Block) {
				r.logs = append(r.logs, found{account, l})
			}
		}
		if n := len(unread); n > 0 {
			next.Since = unread[n-1].To
			r.flooded(account, unread)
		}
		recent[name] = next
	}
	r.Memory.Recent = recent
	slices.SortFunc(r.logs, func(a, b found) int {
		return cmp.Or(cmp.Compare(a.Block, b.Block), cmp.Compare(a.Index, b.Index))
	})
	return nil
}

// flooded reports blocks whose events could not be read, for each rule that needs them
func (r *run) flooded(account common.Address, unread []Unread) {
	for _, rule := range config.Rules {
		var names, blocks []string
		for _, u := range unread {
			hit := false
			for _, s := range u.Signatures {
				if r.sources[s] != rule.Name {
					continue
				}
				hit = true
				if name, _, _ := strings.Cut(s, "("); !slices.Contains(names, name) {
					names = append(names, name)
				}
			}
			switch {
			case hit && u.From == u.To:
				blocks = append(blocks, fmt.Sprint(u.From))
			case hit:
				blocks = append(blocks, fmt.Sprintf("%d to %d", u.From, u.To))
			}
		}
		if len(names) == 0 {
			continue
		}
		r.emit(finding{rule: rule.Name, kind: "unread events", key: fmt.Sprint("unread", account.Hex(), blocks), severity: event.High,
			after: map[string]any{"contract": account.Hex(), "blocks": blocks, "events": names},
			summary: fmt.Sprintf("Contract %s emitted more events than can be read, so this check did not see all of them. A flood of events can hide a change. Look at block %s yourself. Events: %s.",
				account.Hex(), strings.Join(blocks, ", "), strings.Join(names, ", "))})
	}
}

// Watched tells whether anything happened that needs a full cycle now. Transfers alone do not.
func Watched(ctx context.Context, backend collect.Backend, memory Memory, s Span) (bool, error) {
	first, err := First(ctx, backend, memory, s)
	return first != 0, err
}

// First is the earliest block with such an event, 0 if there is none
func First(ctx context.Context, backend collect.Backend, memory Memory, span Span) (first uint64, err error) {
	for account, signatures := range memory.Contracts {
		known, ok := memory.Recent[account]
		if !ok {
			known.Since = span.Last
		}
		signatures = slices.DeleteFunc(slices.Clone(signatures), func(s string) bool { return s == transfer })
		from := max(known.start(span), back(span.Scanned, max(span.Tail, known.Tail))) + 1
		list, unread, err := Logs(ctx, backend, common.HexToAddress(account), signatures, from, span.To)
		if err != nil {
			return 0, err
		}
		for _, u := range unread {
			list = append(list, collect.Log{Block: u.From})
		}
		for _, l := range list {
			if (first == 0 || l.Block < first) && (l.Block > span.Last || !slices.Contains(known.Blocks, l.Block)) {
				first = l.Block
			}
		}
	}
	return first, nil
}

const (
	maxLogRequests = 3600
	// After so many flooded blocks the rest of the range is not read, so that a check always ends
	maxUnread = 20
	// More events than this in one check are a flood too, even if the node gives them all
	maxLogs = 100_000
	// So many answers in a row make the range longer again
	longerAfter = 5
)

// Pauses before asking a busy node again, so that a long read does not start anew
var logPauses = []time.Duration{15 * time.Second, 30 * time.Second, time.Minute}

// Logs reads events in ranges the node accepts. Unlike a report, a rule cannot work with a part,
// so it names the blocks that have more events than can be read.
func Logs(ctx context.Context, backend collect.Backend, account common.Address, signatures []string, from, to uint64) (all []collect.Log, unread []Unread, err error) {
	if len(signatures) == 0 || from > to {
		return nil, nil, nil
	}
	size, failures, answers := to-from+1, 0, 0
	for range maxLogRequests {
		size = min(size, to-from+1)
		list, err := backend.Logs(ctx, account, topics(signatures...), from, from+size-1)
		switch {
		case err == nil:
			all, failures = append(all, list...), 0
			from += size
			if answers++; answers == longerAfter {
				size, answers = 2*size, 0
			}
		case ctx.Err() != nil:
			return nil, nil, ctx.Err()
		case !isRange(err) && failures < len(logPauses):
			select {
			case <-ctx.Done():
				return nil, nil, ctx.Err()
			case <-time.After(logPauses[failures]):
			}
			failures++
		case !isRange(err):
			return nil, nil, noEvents(from, err)
		case size > 1:
			size, answers = shorter(size), 0
		default:
			list, refused, err := single(ctx, backend, account, signatures, from)
			if err != nil {
				return nil, nil, err
			}
			all = append(all, list...)
			if len(refused) > 0 {
				unread = append(unread, Unread{from, from, refused})
			}
			from++
		}
		if from > to {
			return all, unread, nil
		}
		if len(unread) == maxUnread || len(all) > maxLogs {
			return all, append(unread, Unread{from, to, signatures}), nil
		}
	}
	return nil, nil, fmt.Errorf("blocks %d to %d still have to be read, and the node gives them in pieces that are too small", from, to)
}

func noEvents(block uint64, err error) error {
	return fmt.Errorf("the node does not give the events of block %d: %w", block, err)
}

// RefusalPauses come before a refused block is asked for again. Behind one address there can be many
// servers, and one that does not have the newest block yet refuses it too.
var RefusalPauses = []time.Duration{2 * time.Second, 5 * time.Second}

// single reads one refused block, each kind of event on its own, and returns the kinds that stay refused
func single(ctx context.Context, backend collect.Backend, account common.Address, signatures []string, block uint64) (all []collect.Log, refused []string, err error) {
	refused = signatures
	for round := range len(RefusalPauses) + 1 {
		if round > 0 {
			select {
			case <-ctx.Done():
				return nil, nil, ctx.Err()
			case <-time.After(RefusalPauses[round-1]):
			}
		}
		// If the node refuses even a random address without events, the contract is not the reason
		var nobody common.Address
		var nothing common.Hash
		rand.Read(nobody[:])
		rand.Read(nothing[:])
		if _, err := backend.Logs(ctx, nobody, []common.Hash{nothing}, block, block); err != nil {
			return nil, nil, noEvents(block, err)
		}
		var left []string
		for _, s := range refused {
			list, err := backend.Logs(ctx, account, topics(s), block, block)
			switch {
			case err == nil:
				all = append(all, list...)
			case isRange(err):
				left = append(left, s)
			default:
				return nil, nil, noEvents(block, err)
			}
		}
		if refused = left; len(left) == 0 {
			break
		}
	}
	return all, refused, nil
}

func topics(signatures ...string) []common.Hash {
	list := make([]common.Hash, len(signatures))
	for i, s := range signatures {
		list[i] = topic(s)
	}
	return list
}

func topic(signature string) common.Hash { return crypto.Keccak256Hash([]byte(signature)) }
