package watch

import (
	"bytes"
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/devlab-rwa/rwa-inspect/pkg/collect"
	"github.com/ethereum/go-ethereum/common"
)

const (
	maxAnswer = 128 << 10 // bytes kept of one answer; a list of 4000 addresses fits
	maxReason = 4 << 10   // bytes kept of a refusal, and of every answer once maxKept is used up
	maxKept   = 32 << 20  // bytes kept in one check
	maxLong   = 32 << 20  // bytes one contract can send in answers that are too long
	maxLongs  = 256 << 20 // the same for all contracts
)

// bounded keeps a contract with endless answers from using up the memory or stopping the check.
// It serves one check.
type bounded struct {
	collect.Backend
	kept, longs int
	slow        int                    // contracts that were given up because they take too long
	long        map[common.Address]int // bytes in answers that are too long
	silent      map[common.Address]bool
	known       []string // contracts that were silent in the last check
}

func newBounded(b collect.Backend, known []string) *bounded {
	return &bounded{Backend: b, long: map[common.Address]int{}, silent: map[common.Address]bool{}, known: known}
}

// Names some nodes give to failures of a contract; rwa-inspect knows the usual ones, such as "out of gas"
var halts = []string{"OutOfGas", "OpcodeNotFound", "InvalidFEOpcode", "InvalidJump", "StackUnderflow", "StackOverflow", "OutOfOffset", "StateChangeDuringStaticCall"}

// Pauses before a slow contract is asked again: a busy node needs some time
var slowPauses = []time.Duration{2 * time.Second, 10 * time.Second}

// After so many slow contracts the next ones are not asked again, so that the check ends
const maxSlow = 5

func (b *bounded) Call(ctx context.Context, from, to common.Address, data []byte, block uint64) (collect.CallResult, error) {
	if b.silent[to] {
		return collect.CallResult{Reverted: true}, nil
	}
	res, err := b.Backend.Call(ctx, from, to, data, block)
	for n := 0; err != nil; n++ {
		if contains(err, halts...) {
			return collect.CallResult{Reverted: true}, nil
		}
		slow := contains(err, "execution aborted", "execution timeout")
		if ctx.Err() != nil || !slow && !contains(err, "the response exceeds") {
			return res, err
		}
		if slow {
			// A busy node is slow with every contract, also with an empty address
			if _, other := b.Backend.Call(ctx, common.Address{}, common.Address{}, []byte{0, 0, 0, 0}, block); other != nil {
				return res, err
			}
		}
		if !slow || n == len(slowPauses) || b.slow >= maxSlow || slices.Contains(b.known, to.Hex()) {
			if b.silent[to] = true; slow {
				b.slow++
			}
			return collect.CallResult{Reverted: true}, nil
		}
		select {
		case <-ctx.Done():
			return res, ctx.Err()
		case <-time.After(slowPauses[n]):
		}
		res, err = b.Backend.Call(ctx, from, to, data, block)
	}
	limit, spent := maxAnswer, b.kept > maxKept
	if res.Reverted || spent {
		limit = maxReason
	}
	if n := len(res.Output); n > limit {
		// The start is enough for a number or an address; a longer list counts as unreadable
		res.Output = bytes.Clone(res.Output[:limit])
		b.long[to] += n
		b.longs += n
		b.silent[to] = spent && !res.Reverted || b.long[to] > maxLong || b.longs > maxLongs
	}
	b.kept += len(res.Output)
	return res, nil
}

func contains(err error, parts ...string) bool {
	return slices.ContainsFunc(parts, func(s string) bool { return strings.Contains(err.Error(), s) })
}

// unread lists the contracts whose answers could not be read
func (b *bounded) unread() (list []string) {
	for a, yes := range b.silent {
		if yes {
			list = append(list, a.Hex())
		}
	}
	slices.Sort(list)
	return list
}

func (b *bounded) notes() []string {
	if list := b.unread(); len(list) > 0 {
		return []string{"the answers of " + names(list) + " are too long or take too long, so changes behind these contracts cannot be seen"}
	}
	return nil
}

func names(list []string) string {
	if n := len(list); n > 5 {
		return strings.Join(list[:5], ", ") + fmt.Sprintf(" and %d more", n-5)
	}
	return strings.Join(list, ", ")
}
