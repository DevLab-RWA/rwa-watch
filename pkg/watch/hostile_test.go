package watch_test

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/devlab-rwa/rwa-inspect/pkg/collect"
	"github.com/devlab-rwa/rwa-watch/internal/fakechain"
	"github.com/devlab-rwa/rwa-watch/pkg/config"
	"github.com/devlab-rwa/rwa-watch/pkg/event"
	"github.com/devlab-rwa/rwa-watch/pkg/sink"
	"github.com/devlab-rwa/rwa-watch/pkg/store"
	"github.com/devlab-rwa/rwa-watch/pkg/watch"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto"
)

func number(i int) common.Address { return common.Address{17: 0xcc, 18: byte(i >> 8), 19: byte(i)} }

func has(list []event.Event, parts ...string) bool {
	return slices.ContainsFunc(list, func(e event.Event) bool {
		return !slices.ContainsFunc(parts, func(p string) bool { return !strings.Contains(e.Summary, p) })
	})
}

// Small changes before an important one do not hide it
func TestManySmallChanges(t *testing.T) {
	e := setup(t, defaults())
	e.cycle()
	for i := range 200 {
		e.token().Emit(105, "Blacklisted(address)", []any{number(i)})
	}
	e.token().Emit(105, "ForcedTransfer(address,address,uint256)", []any{bob, alice}, uint64(7))
	e.token().Emit(105, "Paused(address)", nil, alice)
	got := e.next()
	if len(got) != 51 || !has(got, "Forced transfer of 7 TKN") || !has(got, "paused by "+alice.Hex()) || !has(got, "152 more changes", "Not shown: Blacklisted (152)") {
		t.Errorf("%d events, the last one: %s", len(got), got[len(got)-1].Summary)
	}
}

func TestManyRoles(t *testing.T) {
	k := newRoles()
	k.set(50, common.Hash{}, alice, true)
	e := contract(t, k.Contract)
	e.cycle()
	// Above the number of roles a report reads
	for i := range 100 {
		k.set(105, common.BigToHash(common.Big1.SetUint64(uint64(i+1))), controller, true)
	}
	for i := range 60 {
		k.set(105, crypto.Keccak256Hash([]byte("BRIDGE")), number(i), true)
	}
	k.set(105, crypto.Keccak256Hash([]byte("POOL_ADMIN")), bob, true)
	got := e.next()
	logs := 0
	for _, g := range got {
		if g.Block == 105 {
			logs++
		}
	}
	if logs != 50 || !has(got, "POOL_ADMIN", bob.Hex()) || !has(got, "BRIDGE") || !has(got, "role without a known name (") {
		t.Errorf("%d events, the last one: %s", len(got), got[len(got)-1].Summary)
	}
	e.expect(e.next())
}

// capped refuses a query with more than ten results, as services do with 10000
type capped struct{ *fakechain.Chain }

func (c capped) Logs(ctx context.Context, a common.Address, topics []common.Hash, from, to uint64) ([]collect.Log, error) {
	list, err := c.Chain.Logs(ctx, a, topics, from, to)
	if len(list) > 10 {
		return nil, collect.ErrTooManyLogs
	}
	return list, err
}

func TestFloodOfEvents(t *testing.T) {
	slot := common.HexToHash("0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc")
	one, two := common.Address{19: 0x81}, common.Address{19: 0x82}
	for name, blocks := range map[string]int{"one block": 1, "many blocks": 40} {
		t.Run(name, func(t *testing.T) {
			e := setup(t, defaults())
			k := e.token()
			k.Code = append(k.Code, 0xf4)
			k.Storage[slot] = common.BytesToHash(one[:])
			e.chain.Contracts[one], e.chain.Contracts[two] = fakechain.New(), fakechain.New()
			e.w.Backend = capped{e.chain}
			e.w.Target.Depth = new(uint64) // the last 100 blocks are read again, but not the flooded ones
			e.cycle()
			k.Storage[slot] = common.BytesToHash(two[:])
			for i := range blocks {
				for range 11 {
					k.Emit(uint64(110+i), "Upgraded(address)", []any{two})
				}
			}
			// Events with these names were used to tell a flood from a node that gives nothing
			for range 11 {
				k.Emit(110, "rwa-watch", nil)
			}
			e.chain.Latest, e.chain.Finalized = 200, 200
			if found, err := e.w.Poll(context.Background()); err != nil || !found {
				t.Error(found, err)
			}
			k.Emit(110, "ForcedTransfer(address,address,uint256)", []any{bob, alice}, uint64(7))
			got := e.cycle()
			if !has(got, "The code was upgraded to "+two.Hex()) || !has(got, "more events than can be read", "block 110", "Events: Upgraded") || !has(got, "Forced transfer") {
				t.Errorf("%s", summary(got))
			}
			if long := has(got, "130 to 200"); long != (blocks > 20) {
				t.Errorf("%s", summary(got))
			}
			e.expect(e.next())
			k.Emit(215, "Paused(address)", nil, alice)
			e.expect(e.next(), "enforcement high: paused")
		})
	}
}

func summary(list []event.Event) string {
	var lines []string
	for _, e := range list {
		lines = append(lines, e.Summary)
	}
	return strings.Join(lines, "\n")
}

// A node that gives no events at all is not a flood
func TestNoEventsIsNotAFlood(t *testing.T) {
	e := setup(t, defaults())
	e.cycle()
	e.chain.NoLogs = true
	e.chain.Latest, e.chain.Finalized = 110, 110
	if res, err := e.w.Cycle(context.Background()); err == nil {
		t.Errorf("%+v", res)
	}
}

// long is a node where some contracts give endless answers
type long struct {
	*fakechain.Chain
	calls map[common.Address]int
}

func (l long) Call(ctx context.Context, from, to common.Address, data []byte, n uint64) (collect.CallResult, error) {
	if _, ok := l.calls[to]; ok {
		l.calls[to]++
		return collect.CallResult{Output: make([]byte, 5<<20)}, nil
	}
	return l.Chain.Call(ctx, from, to, data, n)
}

func (l long) Code(ctx context.Context, a common.Address, n uint64) ([]byte, error) {
	if _, ok := l.calls[a]; ok {
		return []byte{0}, nil
	}
	return l.Chain.Code(ctx, a, n)
}

func TestEndlessAnswers(t *testing.T) {
	k := newRoles()
	k.set(50, common.Hash{}, alice, true)
	e := contract(t, k.Contract)
	l := long{e.chain, map[common.Address]int{}}
	e.w.Backend = l
	e.cycle()
	for i := range 30 {
		l.calls[number(i)] = 0
		k.set(105, crypto.Keccak256Hash([]byte("BRIDGE")), number(i), true)
	}
	e.chain.Latest, e.chain.Finalized = 110, 110
	res, err := e.w.Cycle(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	total := 0
	for _, n := range l.calls {
		total += n
	}
	if !has(res.Events, "BRIDGE") || !strings.Contains(strings.Join(res.Notes, "\n"), "are too long") || total > 90 {
		t.Errorf("%d calls, notes %q, events:\n%s", total, res.Notes, summary(res.Events))
	}
}

// slow gives the events of a block three blocks later
type slow struct{ *fakechain.Chain }

func (s slow) Logs(ctx context.Context, a common.Address, topics []common.Hash, from, to uint64) ([]collect.Log, error) {
	list, err := s.Chain.Logs(ctx, a, topics, from, to)
	return slices.DeleteFunc(list, func(l collect.Log) bool { return l.Block+3 > s.Latest }), err
}

func TestLateEvents(t *testing.T) {
	e := setup(t, defaults())
	depth := uint64(0)
	e.w.Target.Depth = &depth
	e.w.Backend = slow{e.chain}
	k := e.token()
	k.Owned(alice, "mint(address,uint256)")
	k.Emit(99, "Paused(address)", nil, alice) // before the first check
	e.expect(e.cycle())
	k.Owned(bob, "mint(address,uint256)")
	k.Emit(109, "OwnershipTransferred(address,address)", []any{alice, bob})
	e.expect(e.next(), "role-change high: New: "+bob.Hex())
	k.Emit(119, "ForcedTransfer(address,address,uint256)", []any{bob, alice}, uint64(7))
	e.expect(e.next())
	e.chain.Latest, e.chain.Finalized = 123, 123
	if found, err := e.w.Poll(context.Background()); err != nil || !found {
		t.Error(found, err)
	}
	e.expect(e.cycle(), "enforcement high: Forced transfer")
	if found, err := e.w.Poll(context.Background()); err != nil || found {
		t.Error(found, err)
	}
	e.expect(e.next())
	e.expect(e.next())
}

// Another number of confirmations does not bring old events again
func TestConfirmationsChanged(t *testing.T) {
	e := setup(t, defaults())
	e.cycle()
	e.token().Emit(109, "Blacklisted(address)", []any{bob})
	e.expect(e.next(), "enforcement medium: blocked")
	depth := uint64(0)
	e.w.Target.Depth = &depth
	e.expect(e.next())
	e.token().Emit(129, "Blacklisted(address)", []any{alice})
	e.expect(e.next(), "enforcement medium: blocked")
	e.w.Target.Depth = nil
	e.expect(e.next())
}

func TestReorganizationKeepsOtherEvents(t *testing.T) {
	e := setup(t, defaults())
	e.cycle()
	e.token().Emit(103, "Blacklisted(address)", []any{bob})
	e.token().Emit(108, "Blacklisted(address)", []any{alice})
	first := e.next()
	e.expect(first, "enforcement medium: "+bob.Hex(), "enforcement medium: "+alice.Hex())
	delivered := func() {
		t.Helper()
		for _, d := range must(e.store.Undelivered()) {
			if err := e.store.Done(d); err != nil {
				t.Fatal(err)
			}
		}
	}
	delivered()
	// Only the second event was in a block that is replaced
	logs := e.token().Logs
	e.chain.Fork, e.chain.Salt = 105, 1
	e.token().Logs = logs[:1]
	got := e.cycle()
	e.expect(got, "enforcement info: Withdrawn after a chain reorganization: Address "+alice.Hex())
	if len(must(e.store.Undelivered())) != 1 || got[0].Withdraws != first[1].ID {
		t.Errorf("%+v", got)
	}
	delivered()
	// The chain goes back: recipients that drop repeated IDs must see the event again
	e.chain.Salt = 0
	e.token().Logs = logs
	back := e.cycle()
	e.expect(back, "enforcement medium: "+alice.Hex())
	if back[0].ID == first[1].ID || len(must(e.store.Undelivered())) != 1 {
		t.Errorf("%+v", back)
	}
}

func TestRefusedMessage(t *testing.T) {
	list := make([]event.Event, 6)
	for i := range list {
		list[i].ID = string(rune('1' + i))
	}
	for name, bad := range map[string]string{"one message": "2", "all messages": "123456"} {
		t.Run(name, func(t *testing.T) {
			s := store.New(t.TempDir() + "/state.db")
			if _, err := s.Save(store.Commit{Key: "k", Recipients: []string{"a"}, Events: list}); err != nil {
				t.Fatal(err)
			}
			var got string
			attempts, most := 0, 0
			senders := map[string]sink.Sender{"a": sendFunc(func(e event.Event) error {
				if attempts++; strings.Contains(bad, e.ID) {
					return errors.New("the service answered with HTTP status 400")
				}
				got += e.ID
				return nil
			})}
			now := time.Now()
			for range 60 { // half an hour
				before := attempts
				if err := watch.Deliver(context.Background(), s, senders, now, func(store.Delivery, error) {}); err != nil {
					t.Fatal(err)
				}
				if len(bad) > 1 {
					most = max(most, attempts-before)
				}
				now = now.Add(30 * time.Second)
			}
			left := must(s.Undelivered())
			if len(bad) == 1 && (got != "13456" || len(left) != 1 || left[0].Event.ID != "2") || len(bad) > 1 && (len(left) != 6 || most > 2) {
				t.Errorf("delivered %q, %d wait, up to %d attempts at a time", got, len(left), most)
			}
		})
	}
}

func TestNotesOfATokenNameWhatIsMissing(t *testing.T) {
	e := setup(t, only(config.RoleChange))
	k := e.token()
	k.Set("masterMinter()", fakechain.Address(alice))
	k.Func("isMinter(address)", func(common.Address, []byte) (r fakeResult) { r.Output = fakechain.Uint(0); return })
	k.Func("configureMinter(address,uint256)", func(common.Address, []byte) (r fakeResult) { return })
	k.Code = append(k.Code, 0xf4) // runs other code
	e.chain.NoLogs = true
	res, err := e.w.Cycle(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	notes := strings.Join(res.Notes, "\n")
	if len(res.Notes) != 2 || !strings.Contains(notes, "isMinter(address) could not be listed") || !strings.Contains(notes, "not clear whether the code can be replaced") {
		t.Errorf("%q", res.Notes)
	}
}

// Known names of roles make many kinds, and the grant that matters comes last
func TestManyKindsOfRoles(t *testing.T) {
	k := newRoles()
	k.set(50, common.Hash{}, alice, true)
	e := contract(t, k.Contract)
	e.cycle()
	for i := range 55 {
		k.set(105, common.BigToHash(common.Big1.SetUint64(uint64(i+1))), number(i), true)
	}
	k.set(105, crypto.Keccak256Hash([]byte("LIQUIDATOR_ROLE")), bob, true)
	if got := e.next(); !has(got, bob.Hex()) {
		t.Errorf("%d events, the last one: %s", len(got), got[len(got)-1].Summary)
	}
}

// What is not shown is listed in the last event
func TestListOfOtherChanges(t *testing.T) {
	e := setup(t, defaults())
	e.cycle()
	for i := range 700 {
		e.token().Emit(105, "Blacklisted(address)", []any{number(i)})
	}
	got := e.next()
	last := got[len(got)-1]
	list, _ := last.After["changes"].([]string)
	if len(got) != 51 || len(list) != 500 || last.After["notShown"] != 650 || !strings.Contains(list[0], number(50).Hex()) || !strings.HasPrefix(list[0], "block 105: ") {
		t.Errorf("%d events, %d listed, %v", len(got), len(list), last.After["notShown"])
	}
}

// aborting gives no answer for one contract
type aborting struct {
	collect.Backend
	at *common.Address
}

func (a aborting) Call(ctx context.Context, from, to common.Address, data []byte, n uint64) (collect.CallResult, error) {
	if to == *a.at {
		return collect.CallResult{}, errors.New("execution aborted (timeout = 5s)")
	}
	return a.Backend.Call(ctx, from, to, data, n)
}

// The token stops answering, and meanwhile its owner changes
func TestContractWithoutAnswers(t *testing.T) {
	for name, owner := range map[string]common.Address{"another owner": bob, "the same owner": alice} {
		t.Run(name, func(t *testing.T) {
			e := setup(t, defaults())
			var at common.Address
			e.w.Backend = aborting{e.chain, &at}
			k := fakechain.New()
			k.Owned(alice, "mint(address,uint256)")
			e.chain.Contracts[vault] = k
			e.w.Target.Token, e.w.Target.Type = vault, config.Contract
			e.expect(e.cycle())
			at = vault
			if got := e.next(); !has(got, "The answers of "+vault.Hex(), "cannot be seen") || !has(got, "no longer clear") || has(got, "Gone") {
				t.Error(summary(got))
			}
			k.Owned(owner, "mint(address,uint256)")
			e.expect(e.next())
			at = common.Address{}
			got := e.next()
			if !has(got, "The answers of "+vault.Hex()+" can be read again") {
				t.Error(summary(got))
			}
			if changed := has(got, "New: "+bob.Hex(), "Gone: "+alice.Hex()); changed != (owner == bob) || has(got, "It is clear again", "the same addresses") != (owner == alice) {
				t.Error(summary(got))
			}
			e.expect(e.next())
		})
	}
}

// A Safe with rights stops answering, but its storage can still be read
func TestSafeWithoutAnswers(t *testing.T) {
	e := setup(t, defaults())
	var at common.Address
	e.w.Backend = aborting{e.chain, &at}
	k := safe(one, alice, bob)
	e.chain.Contracts[vault], e.chain.Contracts[one], e.chain.Contracts[two] = k, fakechain.New(), fakechain.New()
	e.token().Owned(vault, "mint(address,uint256)")
	e.expect(e.cycle())
	at = vault
	e.expect(e.next(), "check-failed high: The answers of "+vault.Hex())
	k.Storage[common.Hash{}] = common.BytesToHash(two[:])
	e.expect(e.next(), "signer-change high: runs code of: "+two.Hex())
	k.Calls = safe(two, alice, controller).Calls
	at = common.Address{}
	e.expect(e.next(), "signer-change high: added "+controller.Hex()+", removed "+bob.Hex(), "check-failed info: can be read again")
	e.expect(e.next())
}

// A block's events come late, and confirmations is changed in between
func TestLateEventAndChangedConfirmations(t *testing.T) {
	e := setup(t, defaults())
	depth := uint64(0)
	e.w.Target.Depth = &depth
	e.w.Backend = slow{e.chain}
	e.expect(e.cycle())
	e.token().Emit(109, "ForcedTransfer(address,address,uint256)", []any{bob, alice}, uint64(7))
	e.expect(e.next())
	e.w.Target.Depth = nil
	e.expect(e.next(), "enforcement high: Forced transfer")
	e.expect(e.next())
}

// Only the block of the check is replaced, not the older block of a late event
func TestLateEventAndReorganization(t *testing.T) {
	e := setup(t, defaults())
	depth := uint64(0)
	e.w.Target.Depth = &depth
	e.w.Backend = slow{e.chain}
	e.expect(e.cycle())
	e.token().Emit(109, "ForcedTransfer(address,address,uint256)", []any{bob, alice}, uint64(7))
	e.expect(e.next())
	e.expect(e.next(), "enforcement high: Forced transfer")
	e.chain.Fork, e.chain.Salt = 120, 1
	e.expect(e.cycle())
	e.expect(e.next())
}

// Events from before a rule was switched on are not news
func TestRuleSwitchedOn(t *testing.T) {
	e := setup(t, only(config.Upgrade))
	depth := uint64(0)
	e.w.Target.Depth = &depth
	e.expect(e.cycle())
	e.token().Emit(105, "ForcedTransfer(address,address,uint256)", []any{bob, alice}, uint64(7))
	e.expect(e.next())
	e.w.Target.Rules = defaults()
	e.expect(e.next())
	e.token().Emit(125, "ForcedTransfer(address,address,uint256)", []any{bob, alice}, uint64(8))
	e.expect(e.next(), "enforcement high: Forced transfer of 8")
}
