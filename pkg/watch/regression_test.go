package watch_test

import (
	"context"
	"encoding/json"
	"errors"
	"net"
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
	"github.com/devlab-rwa/rwa-watch/schema"
	"github.com/ethereum/go-ethereum/common"
)

func bit(yes bool) []byte {
	if yes {
		return fakechain.Uint(1)
	}
	return fakechain.Uint(0)
}

func TestAdminTransferScheduled(t *testing.T) {
	e := setup(t, defaults())
	k := e.token()
	k.Func("hasRole(bytes32,address)", func(_ common.Address, d []byte) (r fakeResult) {
		r.Output = bit(common.BytesToHash(d[:32]) == (common.Hash{}) && common.BytesToAddress(d[32:64]) == alice)
		return r
	})
	k.Set("getRoleAdmin(bytes32)", fakechain.Uint(0))
	k.Set("defaultAdmin()", fakechain.Address(alice))
	k.Set("defaultAdminDelay()", fakechain.Uint(86400))
	k.Set("pendingDefaultAdmin()", fakechain.Words(common.Address{}, uint64(0)))
	e.cycle()
	e.expect(e.next())
	k.Set("pendingDefaultAdmin()", fakechain.Words(bob, uint64(start+99999)))
	e.expect(e.next(), "role-change medium: to "+bob.Hex()+" is scheduled")
	e.expect(e.next())
}

func proxy(e *env) (set func(common.Address), one, two common.Address) {
	slot := common.HexToHash("0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc")
	admin := common.HexToHash("0xb53127684a568b3173ae13b9f8a6016e243e63b6e8ee1178d6a717850b5d6103")
	one, two = common.Address{19: 0x81}, common.Address{19: 0x82}
	e.chain.Contracts[one], e.chain.Contracts[two] = fakechain.Token(), fakechain.Token()
	k := e.token()
	k.Code = append(k.Code, 0xf4)
	set = func(a common.Address) { k.Storage[slot] = common.BytesToHash(a[:]) }
	set(one)
	k.Storage[admin] = common.BytesToHash(alice[:])
	return set, one, two
}

func TestUpgradedAndBack(t *testing.T) {
	e := setup(t, defaults())
	_, one, two := proxy(e)
	e.cycle()
	e.token().Emit(103, "Upgraded(address)", []any{two})
	e.token().Emit(105, "Upgraded(address)", []any{one})
	e.expect(e.next(), "upgrade high: upgraded to "+two.Hex(), "upgrade high: upgraded to "+one.Hex())
}

func TestSignerDuringPause(t *testing.T) {
	for _, pausing := range []bool{false, true} {
		e := setup(t, defaults())
		safe := fakechain.New()
		safe.Set("getOwners()", fakechain.Words(uint64(32), uint64(2), alice, bob))
		safe.Set("getThreshold()", fakechain.Uint(2))
		e.chain.Contracts[vault] = safe
		k := e.token()
		paused := false
		k.Set("minter()", fakechain.Address(vault))
		k.Func("paused()", func(common.Address, []byte) (r fakeResult) { r.Output = bit(paused); return r })
		k.Func("mint(address,uint256)", func(from common.Address, _ []byte) (r fakeResult) {
			if paused {
				return fakeResult{Output: fakechain.Revert("Pausable: paused"), Reverted: true}
			}
			return fakeResult{Output: fakechain.Revert("caller is not the minter"), Reverted: from != vault}
		})
		e.cycle()
		paused = pausing
		var pause, active []string
		if pausing {
			pause, active = []string{"enforcement high: paused"}, []string{"signer-change high: threshold: 1, was 2", "enforcement medium: allowed again"}
		}
		e.expect(e.next(), pause...)
		safe.Set("getThreshold()", fakechain.Uint(1))
		got := e.next()
		if !pausing {
			e.expect(got, "signer-change high: threshold: 1, was 2")
		}
		paused = false
		e.expect(e.next(), active...)
		e.expect(e.next())
	}
}

func TestMintAddedDuringPause(t *testing.T) {
	for _, pausing := range []bool{false, true} {
		e := setup(t, defaults())
		set, _, two := proxy(e)
		k := e.token()
		paused := false
		k.Func("paused()", func(common.Address, []byte) (r fakeResult) { r.Output = bit(paused); return r })
		k.Set("minter()", fakechain.Address(bob))
		e.cycle()
		paused = pausing
		if pausing {
			e.next()
		}
		e.chain.Contracts[two].Func("mint(address,uint256)", func(common.Address, []byte) (r fakeResult) { return r })
		k.Calls[collect.SelectorOf("mint(address,uint256)")] = func(from common.Address, _ []byte) collect.CallResult {
			if paused {
				return collect.CallResult{Output: fakechain.Revert("Pausable: paused"), Reverted: true}
			}
			return collect.CallResult{Output: fakechain.Revert("caller is not the minter"), Reverted: from != bob}
		}
		set(two)
		got := e.next()
		paused = false
		got = append(got, e.next()...)
		found := 0
		for _, ev := range got {
			if ev.Rule == config.RoleChange && strings.HasPrefix(ev.Summary, "Rights to mint changed. New: "+bob.Hex()) {
				found++
			}
		}
		if found != 1 {
			t.Errorf("paused %v: %d events about the right to mint: %+v", pausing, found, got)
		}
		e.expect(e.next())
	}
}

// partial gives short ranges only, as a node that is too slow for the full history
type partial struct {
	*fakechain.Chain
	empty, limit bool
}

func (p *partial) Logs(ctx context.Context, a common.Address, topics []common.Hash, from, to uint64) ([]collect.Log, error) {
	if to-from > 50 {
		if p.empty {
			return nil, nil
		}
		if p.limit {
			return nil, context.DeadlineExceeded
		}
	}
	return p.Chain.Logs(ctx, a, topics, from, to)
}

func TestIncompleteAgentHistory(t *testing.T) {
	agent := func(withOwner bool) {
		e := setup(t, defaults())
		e.chain.Latest, e.chain.Finalized = 1000, 1000
		p := &partial{Chain: e.chain}
		e.w.Backend = p
		k := e.token()
		is := func(a common.Address) bool { return a == bob || a == vault || withOwner && a == alice }
		k.Set("owner()", fakechain.Address(alice))
		k.Func("isAgent(address)", func(_ common.Address, d []byte) (r fakeResult) {
			r.Output = bit(is(common.BytesToAddress(d)))
			return r
		})
		k.Func("mint(address,uint256)", func(from common.Address, _ []byte) (r fakeResult) {
			return fakeResult{Output: fakechain.Revert("AgentRole: caller does not have the Agent role"), Reverted: !is(from)}
		})
		k.Emit(10, "AgentAdded(address)", []any{bob})
		k.Emit(11, "AgentAdded(address)", []any{vault})
		e.cycle()
		e.expect(e.next())
		p.limit = true
		e.expect(e.next())
		p.limit = false
		e.expect(e.next())
	}
	agent(false)
	agent(true)
}

func TestOwnerWhoIsAlsoAgent(t *testing.T) {
	e := setup(t, defaults())
	e.chain.Latest, e.chain.Finalized = 1000, 1000
	p := &partial{Chain: e.chain}
	e.w.Backend = p
	k := e.token()
	is := func(a common.Address) bool { return a == bob || a == alice }
	k.Set("owner()", fakechain.Address(alice))
	k.Func("isAgent(address)", func(_ common.Address, d []byte) (r fakeResult) {
		r.Output = bit(is(common.BytesToAddress(d)))
		return r
	})
	k.Func("mint(address,uint256)", func(from common.Address, _ []byte) (r fakeResult) {
		return fakeResult{Output: fakechain.Revert("AgentRole: caller does not have the Agent role"), Reverted: !is(from)}
	})
	k.Emit(10, "AgentAdded(address)", []any{bob})
	k.Emit(11, "AgentAdded(address)", []any{alice})
	e.cycle()
	for _, p.limit = range []bool{false, true, true, false, false} {
		e.expect(e.next())
	}
	// The same when the first check has no history
	e.w.State, p.limit = &watch.Memory{}, true
	e.next()
	for _, p.limit = range []bool{true, false, false} {
		e.expect(e.next())
	}
}

// The token never gives role events, so the gap explains nothing new
func TestPermanentGap(t *testing.T) {
	e := setup(t, defaults())
	k := e.token()
	k.Set("hasRole(bytes32,address)", fakechain.Uint(0))
	k.Set("getRoleAdmin(bytes32)", fakechain.Uint(0))
	k.Owned(alice, "mint(address,uint256)")
	e.cycle()
	e.expect(e.next())
	refuse := func(common.Address, []byte) fakeResult {
		return fakeResult{Output: fakechain.Revert("no"), Reverted: true}
	}
	k.Func("mint(address,uint256)", refuse)
	e.expect(e.next(), "role-change medium: Rights to mint changed. It is no longer clear")
	e.expect(e.next())
	k.Func("freeze(address)", refuse)
	e.expect(e.next(), "role-change medium: There is a new function to freeze, and it is not clear", "upgrade high: The code at the address of the contract itself")
	e.expect(e.next())
}

func TestEmptyRoleHistory(t *testing.T) {
	e := setup(t, defaults())
	e.chain.Latest, e.chain.Finalized = 1000, 1000
	p := &partial{Chain: e.chain}
	e.w.Backend = p
	k := e.token()
	role := common.HexToHash("0x9f2df0fed2c77648de5860a4cc508cd0818c85b8b8a1ab4ceeef8d981c8956a6")
	k.Func("hasRole(bytes32,address)", func(_ common.Address, d []byte) (r fakeResult) {
		r.Output = bit(common.BytesToHash(d[:32]) == role && common.BytesToAddress(d[32:64]) == bob)
		return r
	})
	k.Set("getRoleAdmin(bytes32)", fakechain.Uint(0))
	k.Set("MINTER_ROLE()", role[:])
	k.Func("mint(address,uint256)", func(from common.Address, _ []byte) (r fakeResult) {
		return fakeResult{Output: fakechain.Revert("AccessControl: account 0x is missing role " + role.Hex()), Reverted: from != bob}
	})
	k.Emit(10, "RoleGranted(bytes32,address,address)", []any{role, bob, alice})
	e.cycle()
	e.expect(e.next())
	p.empty = true
	e.expect(e.next())
	p.empty = false
	e.expect(e.next())
}

func TestGrantNextToAnotherChange(t *testing.T) {
	e := setup(t, defaults())
	e.token().Owned(alice, "mint(address,uint256)")
	e.token().Set("hasRole(bytes32,address)", fakechain.Uint(0))
	e.cycle()
	e.token().Owned(bob, "mint(address,uint256)")
	e.token().Emit(103, "RoleGranted(bytes32,address,address)", []any{common.Hash{1}, bob, alice})
	got := e.next()
	n := 0
	for _, ev := range got {
		if strings.Contains(ev.Summary, "for "+bob.Hex()+": granted") {
			n++
		}
	}
	if n != 1 || len(got) < 2 {
		t.Errorf("%+v", got)
	}
}

func TestSameOwnerOnAnotherContract(t *testing.T) {
	e := setup(t, defaults())
	e.platform()
	linked := registry
	e.token().Owned(alice, "mint(address,uint256)")
	e.cycle()
	e.token().Owned(bob, "mint(address,uint256)")
	e.token().Emit(103, "OwnershipTransferred(address,address)", []any{alice, bob})
	e.chain.Contracts[linked].Emit(104, "OwnershipTransferred(address,address)", []any{alice, bob})
	n := 0
	for _, ev := range e.next() {
		if strings.HasPrefix(ev.Summary, "Ownership on ") {
			n++
			if !strings.Contains(ev.Summary, linked.Hex()) {
				t.Errorf("%+v", ev)
			}
		}
	}
	if n != 1 {
		t.Errorf("%d events about ownership", n)
	}
}

func TestLinkRemovedAndSet(t *testing.T) {
	e := setup(t, defaults())
	k := e.token()
	k.Set("oracle()", fakechain.Address(feed))
	e.chain.Contracts[feed] = fakechain.Feed(1, 0, start)
	e.chain.Contracts[second] = fakechain.Feed(1, 0, start)
	e.cycle()
	k.Set("oracle()", fakechain.Address(common.Address{}))
	e.expect(e.next(), "upgrade high: oracle() is not set, was "+feed.Hex())
	e.expect(e.next())
	k.Set("oracle()", fakechain.Address(second))
	e.expect(e.next(), "upgrade high: oracle() is "+second.Hex()+", was not set")
}

func TestReorganizationBelowAllCheckpoints(t *testing.T) {
	e := setup(t, defaults())
	e.cycle()
	e.token().Emit(105, "Blacklisted(address)", []any{bob})
	e.expect(e.next(), "enforcement medium: blocked")
	for range 9 {
		e.next()
	}
	e.chain.Fork, e.chain.Salt = e.chain.Latest-90, 1
	e.token().Emit(e.chain.Latest-5, "Paused(address)", nil, alice)
	res, err := e.w.Cycle(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	e.expect(res.Events, "enforcement high: paused")
	if res.First || !strings.Contains(strings.Join(res.Notes, ""), "the oldest one remembered") {
		t.Errorf("%+v", res)
	}
}

type sendFunc func(event.Event) error

func (f sendFunc) Send(_ context.Context, e event.Event) error { return f(e) }

func TestWithdrawnDuringDelivery(t *testing.T) {
	e := setup(t, defaults())
	e.cycle()
	e.token().Emit(105, "Blacklisted(address)", []any{bob})
	e.token().Emit(106, "Blacklisted(address)", []any{alice})
	e.next()
	var sent []event.Event
	send := sendFunc(func(ev event.Event) error {
		if sent = append(sent, ev); len(sent) == 1 {
			e.token().Logs = nil
			e.chain.Fork, e.chain.Salt = 105, 1
			e.w.Recipients = []string{"other"} // the notice goes to those who got the event
			e.cycle()
		}
		return nil
	})
	for range 2 {
		if err := watch.Deliver(context.Background(), e.store, map[string]sink.Sender{"team": send}, time.Now(), func(store.Delivery, error) {}); err != nil {
			t.Fatal(err)
		}
	}
	if len(sent) != 2 || sent[1].Withdraws != sent[0].ID {
		t.Errorf("%+v", sent)
	}
	if left, err := e.store.Undelivered(); err != nil || len(left) != 0 {
		t.Errorf("%+v %v", left, err)
	}
}

func TestAllowlistSwitchedOffAndOn(t *testing.T) {
	const changed = "StatusChanged(address,uint8,uint8,uint64,uint64,address)"
	e := setup(t, only(config.AllowlistFreshness))
	_, reg, _ := e.platform()
	e.token().Set("balanceOf(address)", fakechain.Uint(8))
	reg.Emit(50, changed, []any{bob, alice}, uint64(0), uint64(1), uint64(0), uint64(start+12*145))
	e.cycle()
	rules := e.w.Target.Rules
	e.w.Target.Rules = only(config.Enforcement)
	e.next()
	reg.Emit(115, changed, []any{bob, alice}, uint64(1), uint64(1), uint64(0), uint64(start*2))        // renewed
	reg.Emit(116, changed, []any{vault, alice}, uint64(0), uint64(1), uint64(0), uint64(start+12*145)) // new, ends soon
	e.next()
	e.w.Target.Rules = rules
	var got []event.Event
	for range 4 {
		got = append(got, e.next()...)
	}
	e.expect(got, "allowlist-freshness medium: approval of "+vault.Hex())
}

func TestPriceFromTheFuture(t *testing.T) {
	e := setup(t, map[string]config.Params{config.OracleStale: {Feed: feed.Hex(), Days: defaults()[config.RedemptionSLA].Days, MaxAge: config.Duration(24 * time.Hour)}})
	e.chain.Contracts[feed] = fakechain.Feed(100, 0, start+10*365*86400)
	e.expect(e.cycle(), "oracle-stale medium: no usable answer")
}

func TestEndlessRedemptions(t *testing.T) {
	e := setup(t, only(config.RedemptionSLA))
	_, _, esc := e.platform()
	calls := 0
	esc.Set("nextId()", fakechain.Uint(1<<62))
	esc.Func("getRedemption(uint256)", func(common.Address, []byte) (r fakeResult) {
		calls++
		r.Output = fakechain.Words(bob, uint64(40), uint64(0), uint64(start), uint64(1), common.Address{}, uint64(0), uint64(0))
		return r
	})
	for i := range 6 {
		calls = 0
		e.next()
		if calls > 4000 {
			t.Fatalf("cycle %d: %d calls", i, calls)
		}
	}
}

func TestHugeAnswers(t *testing.T) {
	e := setup(t, defaults())
	big := make([]byte, 1<<20)
	owner := alice
	k := e.token()
	k.Func("owner()", func(common.Address, []byte) fakeResult { return fakeResult{Output: fakechain.Address(owner)} })
	for _, s := range []string{"mint(address,uint256)", "mint(uint256)", "pause()", "freeze(address)", "blacklist(address)"} {
		k.Func(s, func(from common.Address, _ []byte) fakeResult {
			return fakeResult{Output: append(fakechain.Revert("Ownable: caller is not the owner"), big...), Reverted: from != owner}
		})
	}
	e.cycle()
	owner = bob
	got := e.next()
	for _, v := range []any{got, must(e.store.Load(watch.Key(e.w.Target)))} {
		if raw, err := json.Marshal(v); err != nil || len(got) == 0 || len(raw) > 200_000 {
			t.Errorf("%d events, %d bytes, %v", len(got), len(raw), err)
		}
	}
}

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

func TestLongWithdrawalFitsTheSchema(t *testing.T) {
	ev := event.Event{Schema: event.Schema, ID: event.ID("x"), Target: "t", Rule: "role-change", Severity: "high", Subject: event.Subject{ChainID: 1, Address: alice.Hex()},
		ObservedAt: "2027-01-01T00:00:00Z", Summary: event.Clean(strings.Repeat("a", 3000), 2000), Before: map[string]any{}, After: map[string]any{}, Evidence: event.None}
	if err := schema.ValidateEvent(must(json.Marshal(event.Withdraw(ev)))); err != nil {
		t.Error(err)
	}
}

type unreachable struct{ *fakechain.Chain }

func (unreachable) Header(context.Context, string) (collect.Header, error) {
	return collect.Header{}, &net.OpError{Op: "dial", Net: "tcp", Err: &net.DNSError{Err: "no such host", Name: "secret-node.invalid", IsNotFound: true}}
}

type refused struct{ *fakechain.Chain }

func (refused) Header(context.Context, string) (collect.Header, error) {
	return collect.Header{}, errors.New("the RPC service refused access; check the key")
}

func TestWrongKeyIsNamed(t *testing.T) {
	e := setup(t, defaults())
	e.w.Backend = refused{e.chain}
	if _, err := e.w.Cycle(context.Background()); err == nil || strings.Contains(err.Error(), "confirmations") {
		t.Error(err)
	}
}

func TestErrorsHideTheNode(t *testing.T) {
	e := setup(t, defaults())
	e.w.Backend = unreachable{e.chain}
	if _, err := e.w.Cycle(context.Background()); err == nil || errors.Is(err, context.Canceled) || strings.Contains(err.Error(), "secret-node") {
		t.Error(err)
	}
}
