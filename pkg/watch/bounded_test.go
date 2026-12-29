package watch

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/devlab-rwa/rwa-inspect/pkg/collect"
	"github.com/devlab-rwa/rwa-inspect/pkg/engine"
	"github.com/devlab-rwa/rwa-watch/internal/fakechain"
	"github.com/devlab-rwa/rwa-watch/pkg/rules"
	"github.com/ethereum/go-ethereum/common"
)

func init() {
	slowPauses = []time.Duration{time.Millisecond, time.Millisecond}
	rules.RefusalPauses = slowPauses
}

// The texts of errors come from rwa-inspect and from nodes, so the real client is used here
func TestBounded(t *testing.T) {
	var (
		big     = `{"jsonrpc":"2.0","id":1,"result":"0x` + strings.Repeat("00", 9<<20) + `"}`
		list    = `{"jsonrpc":"2.0","id":1,"result":"0x` + strings.Repeat("11", 1<<20) + `"}`
		aborted = `{"jsonrpc":"2.0","id":1,"error":{"code":-32000,"message":"execution aborted (timeout = 5s)"}}`
		other   = `{"jsonrpc":"2.0","id":1,"error":{"code":-32000,"message":"something else"}}`
		halted  = `{"jsonrpc":"2.0","id":1,"error":{"code":-32603,"message":"EVM error OutOfGas"}}`
		empty   = `{"jsonrpc":"2.0","id":1,"result":"0x"}`
	)
	contract := common.Address{19: 1}
	for name, c := range map[string]struct {
		answer, control string
		requests        int // for two calls
		fails           bool
		length          int
		silent          bool
	}{
		"above the limit of the client": {big, empty, 1, false, 0, true},
		"long":                          {list, empty, 2, false, maxAnswer, false},
		"slow contract":                 {aborted, empty, 6, false, 0, true},
		"slow node":                     {aborted, aborted, 4, true, 0, false},
		"out of gas":                    {halted, empty, 2, false, 0, false},
		"other error":                   {other, empty, 2, true, 0, false},
	} {
		t.Run(name, func(t *testing.T) {
			requests := 0
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests++
				body, _ := io.ReadAll(r.Body)
				if strings.Contains(string(body), strings.ToLower(contract.Hex())) {
					io.WriteString(w, c.answer)
				} else {
					io.WriteString(w, c.control)
				}
			}))
			defer server.Close()
			backend, err := collect.NewHTTPBackend(server.URL)
			if err != nil {
				t.Fatal(err)
			}
			b := newBounded(backend, nil)
			for range 2 {
				res, err := b.Call(context.Background(), common.Address{}, contract, []byte{1, 2, 3, 4}, 1)
				if (err != nil) != c.fails || len(res.Output) != c.length || res.Reverted != (c.silent || c.answer == halted) {
					t.Errorf("%d bytes, reverted %v, %v", len(res.Output), res.Reverted, err)
				}
			}
			if requests != c.requests || len(b.notes()) != map[bool]int{true: 1}[c.silent] {
				t.Errorf("%d requests, notes %q", requests, b.notes())
			}
		})
	}
}

// Every report has these texts. If one changes, it would appear as a note of each target.
func TestGeneralLimitations(t *testing.T) {
	token := common.Address{19: 1}
	chain := &fakechain.Chain{Contracts: map[common.Address]*fakechain.Contract{token: fakechain.Token()}, Latest: 100, Finalized: 100}
	rep, err := engine.Inspect(context.Background(), chain, engine.Options{Token: token, ChainID: 1})
	if err != nil {
		t.Fatal(err)
	}
	for _, g := range general[:3] {
		if !slices.Contains(rep.Limitations, g) {
			t.Errorf("not in a report: %s", g)
		}
	}
	if left := limits(rep, nil); len(left) != 0 {
		raw, _ := json.Marshal(left)
		t.Errorf("%s", raw)
	}
}

// answers gives the same answer to every call and counts the calls
type answers struct {
	collect.Backend
	output  []byte
	refusal bool
	err     error
	calls   map[common.Address]int
}

func (a answers) Call(_ context.Context, _, to common.Address, _ []byte, _ uint64) (collect.CallResult, error) {
	if a.calls[to]++; to == (common.Address{}) {
		return collect.CallResult{}, nil
	}
	return collect.CallResult{Output: a.output, Reverted: a.refusal}, a.err
}

func TestManySlowContracts(t *testing.T) {
	a := answers{err: errors.New("execution aborted (timeout = 5s)"), calls: map[common.Address]int{}}
	known := common.Address{19: 100}
	b := newBounded(a, []string{known.Hex()})
	ask := func(to common.Address) int {
		if res, err := b.Call(context.Background(), common.Address{}, to, nil, 1); err != nil || !res.Reverted {
			t.Error(res, err)
		}
		return a.calls[to]
	}
	if n := ask(known); n != 1 {
		t.Errorf("the contract known to be slow was asked %d times", n)
	}
	for i := range 10 {
		if n, want := ask(common.Address{19: byte(i + 1)}), map[bool]int{true: 3, false: 1}[i+1 < maxSlow]; n != want {
			t.Errorf("contract %d was asked %d times, want %d", i, n, want)
		}
	}
	if n := len(b.unread()); n != 11 || !strings.Contains(b.notes()[0], "and 6 more") {
		t.Errorf("%d %q", n, b.notes())
	}
}

// After the memory of a check is used up, a cut list is unreadable, but a cut refusal is still a refusal
func TestLongRefusalIsAnAnswer(t *testing.T) {
	for _, refusal := range []bool{true, false} {
		b := newBounded(answers{output: make([]byte, maxReason+1), refusal: refusal, calls: map[common.Address]int{}}, nil)
		b.kept = maxKept + 1
		if _, err := b.Call(context.Background(), common.Address{}, common.Address{19: 1}, nil, 1); err != nil {
			t.Fatal(err)
		}
		if silent := len(b.unread()) == 1; silent == refusal {
			t.Errorf("refusal %t: silent %t", refusal, silent)
		}
	}
}

func TestMemoryOfOneCheck(t *testing.T) {
	b := newBounded(answers{output: make([]byte, maxAnswer), calls: map[common.Address]int{}}, nil)
	total := 0
	for i := range 1000 {
		res, err := b.Call(context.Background(), common.Address{}, common.Address{18: byte(i >> 8), 19: byte(i) | 1}, nil, 1)
		if err != nil {
			t.Fatal(err)
		}
		total += len(res.Output)
	}
	if most := maxKept + maxAnswer + 1000*maxReason; total > most {
		t.Errorf("%d bytes were kept, want at most %d", total, most)
	}
}
