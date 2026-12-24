package watch_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/devlab-rwa/rwa-watch/internal/fakechain"
	"github.com/devlab-rwa/rwa-watch/pkg/calendar"
	"github.com/devlab-rwa/rwa-watch/pkg/config"
	"github.com/devlab-rwa/rwa-watch/pkg/event"
	"github.com/devlab-rwa/rwa-watch/pkg/store"
	"github.com/devlab-rwa/rwa-watch/pkg/watch"
	"github.com/devlab-rwa/rwa-watch/schema"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto"
)

var (
	token      = common.Address{19: 0x70}
	alice      = common.HexToAddress("0xA11ce00000000000000000000000000000000001")
	bob        = common.HexToAddress("0xB0b0000000000000000000000000000000000002")
	controller = common.Address{19: 0x71}
	registry   = common.Address{19: 0x72}
	vault      = common.Address{19: 0x73}
	escrow     = common.Address{19: 0x74}
	feed       = common.Address{19: 0x75}
	second     = common.Address{19: 0x76}
)

const start = 1_800_000_000 // Friday, 2027-01-15 08:00 UTC

type env struct {
	t     *testing.T
	chain *fakechain.Chain
	w     *watch.Watcher
	store *store.Store
}

func setup(t *testing.T, rules map[string]config.Params) *env {
	t.Helper()
	chain := &fakechain.Chain{Contracts: map[common.Address]*fakechain.Contract{token: fakechain.Token()}, Latest: 100, Finalized: 100, Start: start}
	s := store.New(filepath.Join(t.TempDir(), "state.db"))
	target := config.Target{Name: "test", ChainID: 1, Token: token, Rules: rules}
	return &env{t, chain, &watch.Watcher{Target: target, Backend: chain, State: s, Recipients: []string{"team"}, Version: "test"}, s}
}

func defaults() map[string]config.Params {
	weekdays, _ := calendar.Builtin("weekdays")
	rules := map[string]config.Params{}
	for _, r := range config.Rules {
		if r.Default {
			rules[r.Name] = config.Params{Days: weekdays}
		}
	}
	return rules
}

func (e *env) cycle() []event.Event {
	e.t.Helper()
	res, err := e.w.Cycle(context.Background())
	if err != nil {
		e.t.Fatal(err)
	}
	for _, ev := range res.Events {
		raw, err := json.Marshal(ev)
		if err != nil {
			e.t.Fatal(err)
		}
		if err := schema.ValidateEvent(raw); err != nil {
			e.t.Errorf("%s: %v", raw, err)
		}
	}
	return res.Events
}

// next adds blocks and runs a cycle
func (e *env) next() []event.Event {
	e.t.Helper()
	e.chain.Latest += 10
	e.chain.Finalized += 10
	return e.cycle()
}

// expect compares rule, severity and a part of the summary
func (e *env) expect(got []event.Event, want ...string) {
	e.t.Helper()
	ok := len(got) == len(want)
	for i := range min(len(got), len(want)) {
		line := fmt.Sprint(got[i].Rule, " ", got[i].Severity, " ", got[i].Summary)
		head, part, _ := strings.Cut(want[i], ": ")
		ok = ok && strings.HasPrefix(line, head+" ") && strings.Contains(line, part)
	}
	if !ok {
		var lines []string
		for _, g := range got {
			lines = append(lines, fmt.Sprint(g.Rule, " ", g.Severity, ": ", g.Summary))
		}
		e.t.Errorf("got %d events:\n%s\nwant:\n%s", len(got), strings.Join(lines, "\n"), strings.Join(want, "\n"))
	}
}

func (e *env) token() *fakechain.Contract { return e.chain.Contracts[token] }

func TestOwnerChange(t *testing.T) {
	e := setup(t, defaults())
	e.token().Owned(alice, "mint(address,uint256)", "pause()")
	e.expect(e.cycle())
	e.expect(e.cycle()) // the same block
	e.expect(e.next())

	e.token().Owned(bob, "mint(address,uint256)", "pause()")
	e.token().Emit(115, "OwnershipTransferred(address,address)", []any{alice, bob})
	got := e.next()
	e.expect(got, "role-change high: New: "+bob.Hex()+" (owner()). Gone: "+alice.Hex())
	if !strings.Contains(got[0].Summary, "mint, pause") || len(got[0].Evidence) == 0 {
		t.Errorf("%+v", got[0])
	}
	e.expect(e.next())

	// A new process with the same state finds nothing new
	e.w = &watch.Watcher{Target: e.w.Target, Backend: e.chain, State: e.store, Recipients: e.w.Recipients}
	e.expect(e.cycle())
	e.expect(e.next())
	list, err := e.store.Undelivered()
	if err != nil || len(list) != 1 || list[0].Event.ID != got[0].ID {
		t.Errorf("%v %v", list, err)
	}
}

func TestRightGivenAndTakenBack(t *testing.T) {
	e := setup(t, defaults())
	e.cycle()
	role := crypto.Keccak256Hash([]byte("MINTER_ROLE"))
	e.token().Emit(103, "RoleGranted(bytes32,address,address)", []any{role, bob, alice})
	e.token().Emit(104, "RoleRevoked(bytes32,address,address)", []any{role, bob, alice})
	got := e.next()
	e.expect(got, "role-change high: MINTER_ROLE on "+token.Hex()+" for "+bob.Hex()+": granted, then revoked.")
	if got[0].Block != 104 || len(got[0].Evidence) != 2 {
		t.Errorf("%+v", got[0])
	}
}

func TestFinalizedAndDepth(t *testing.T) {
	e := setup(t, defaults())
	e.chain.Finalized = 80
	res, err := e.w.Cycle(context.Background())
	if err != nil || res.Block != 80 {
		t.Fatal(res.Block, err)
	}
	depth := uint64(5)
	e.w.Target.Depth = &depth
	if res, err = e.w.Cycle(context.Background()); err != nil || res.Block != 95 {
		t.Fatal(res.Block, err)
	}
	e.chain.Latest = 90
	if _, err = e.w.Cycle(context.Background()); !errors.Is(err, watch.ErrBehind) {
		t.Error(err)
	}
}

func TestReorganization(t *testing.T) {
	for name, sent := range map[string]bool{"already delivered": true, "not delivered yet": false} {
		t.Run(name, func(t *testing.T) {
			e := setup(t, defaults())
			e.token().Owned(alice, "mint(address,uint256)")
			e.cycle()
			e.token().Owned(bob, "mint(address,uint256)")
			first := e.next()
			e.expect(first, "role-change high: "+bob.Hex())
			if sent {
				list, err := e.store.Undelivered()
				if err != nil {
					t.Fatal(err)
				}
				if err := e.store.Done(list[0]); err != nil {
					t.Fatal(err)
				}
			}
			// Block 105 is replaced, and the owner never changed
			e.chain.Fork, e.chain.Salt = 105, 1
			e.token().Owned(alice, "mint(address,uint256)")
			got := e.cycle()
			waiting, err := e.store.Undelivered()
			if err != nil {
				t.Fatal(err)
			}
			if !sent {
				e.expect(got)
				if len(waiting) != 0 {
					t.Errorf("%+v", waiting)
				}
				return
			}
			e.expect(got, "role-change info: Withdrawn after a chain reorganization")
			if got[0].Withdraws != first[0].ID || len(waiting) != 1 {
				t.Errorf("%+v %+v", got[0], waiting)
			}
			e.expect(e.next())
		})
	}
}

func TestEnforcement(t *testing.T) {
	e := setup(t, defaults())
	e.token().Set("paused()", fakechain.Uint(0))
	e.cycle()
	k := e.token()
	k.Emit(101, "Paused(address)", nil, alice)
	k.Emit(102, "Unpaused(address)", nil, alice)
	k.Emit(103, "Frozen(address,uint256)", []any{bob}, uint64(5))
	k.Emit(104, "ForcedTransfer(address,address,uint256)", []any{bob, alice}, uint64(7))
	k.Emit(105, "AddressFrozen(address,bool,address)", []any{bob, true, alice})
	k.Emit(106, "AddressFrozen(address,bool,address)", []any{bob, false, alice})
	k.Emit(107, "AddedBlackList(address)", nil, bob)
	k.Emit(108, "Blacklisted(address)", []any{bob})
	e.expect(e.next(),
		"enforcement high: paused by "+alice.Hex(), "enforcement medium: allowed again", "enforcement medium: "+bob.Hex()+" is now 5 TKN",
		"enforcement high: 7 TKN from "+bob.Hex()+" to "+alice.Hex(), "enforcement medium: is frozen by "+alice.Hex(), "enforcement medium: no longer frozen",
		"enforcement medium: "+bob.Hex()+" is blocked", "enforcement medium: "+bob.Hex()+" is blocked")
	// A token can pause without a known event
	k.Set("paused()", fakechain.Uint(1))
	e.expect(e.next(), "enforcement high: Transfers are paused.")
	e.expect(e.next())
}

func TestUpgrade(t *testing.T) {
	slot := common.HexToHash("0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc")
	admin := common.HexToHash("0xb53127684a568b3173ae13b9f8a6016e243e63b6e8ee1178d6a717850b5d6103")
	e := setup(t, defaults())
	one, two := common.Address{19: 0x81}, common.Address{19: 0x82}
	e.chain.Contracts[one], e.chain.Contracts[two] = fakechain.Token(), fakechain.Token()
	k := e.token()
	k.Code = append(k.Code, 0xf4)
	k.Storage[slot], k.Storage[admin] = common.BytesToHash(one[:]), common.BytesToHash(alice[:])
	e.cycle()
	k.Storage[slot] = common.BytesToHash(two[:])
	e.expect(e.next(), "upgrade high: upgraded to "+two.Hex())
	k.Storage[admin] = common.BytesToHash(bob[:])
	e.expect(e.next(), "upgrade high: Rights to upgrade changed. New: "+bob.Hex())
}

func TestSafeOwners(t *testing.T) {
	e := setup(t, defaults())
	safe := fakechain.New()
	owners := func(list ...common.Address) {
		args := []any{uint64(32), uint64(len(list))}
		for _, a := range list {
			args = append(args, a)
		}
		safe.Set("getOwners()", fakechain.Words(args...))
	}
	safe.Set("getThreshold()", fakechain.Uint(1))
	owners(alice, controller)
	e.chain.Contracts[vault] = safe
	e.token().Owned(vault, "mint(address,uint256)")
	e.cycle()
	owners(alice, bob) // the number of owners stays the same
	e.expect(e.next(), "signer-change high: owners: added "+bob.Hex()+", removed "+controller.Hex())
	safe.Set("getThreshold()", fakechain.Uint(2))
	e.expect(e.next(), "signer-change high: threshold: 2, was 1")
	e.expect(e.next())
}

// platform turns the token into one of the DevLab platform
func (e *env) platform() (c, reg, esc *fakechain.Contract) {
	k := e.token()
	c, reg, esc = fakechain.New(), fakechain.New(), fakechain.New()
	refuse := func(s string) { k.Owned(controller, s) }
	refuse("controllerMint(address,uint256)")
	refuse("controllerBurn(address,uint256)")
	k.Set("supplyController()", fakechain.Address(controller))
	k.Set("compliance()", fakechain.Address(registry))
	k.Set("redemptionEscrow()", fakechain.Address(escrow))
	c.Set("token()", fakechain.Address(token))
	c.Set("auditor()", fakechain.Address(alice))
	c.Set("vault()", fakechain.Address(vault))
	esc.Set("redemptionTimeout()", fakechain.Uint(3*86400))
	esc.Set("nextId()", fakechain.Uint(0))
	e.chain.Contracts[controller], e.chain.Contracts[registry], e.chain.Contracts[escrow] = c, reg, esc
	return c, reg, esc
}

func only(names ...string) map[string]config.Params {
	rules, all := map[string]config.Params{}, defaults()
	for _, n := range names {
		rules[n] = all[n]
	}
	return rules
}

func TestAuditorChange(t *testing.T) {
	e := setup(t, defaults())
	c, _, _ := e.platform()
	e.cycle()
	c.Emit(101, "AuditorChangeScheduled(address,address,uint48)", []any{alice, bob}, uint64(start+5000))
	c.Emit(102, "AuditorChangeCancelled(address)", []any{bob})
	c.Emit(103, "AuditorChanged(address,address,address)", []any{alice, bob, alice})
	c.Set("auditor()", fakechain.Address(bob))
	// The auditor is the holder of mint and burn, but one event is enough
	e.expect(e.next(), "auditor-change high: scheduled: "+bob.Hex(), "auditor-change medium: cancelled", "auditor-change high: now "+bob.Hex()+" instead of "+alice.Hex())
}

func TestSupplyAttestation(t *testing.T) {
	const minted, transfer = "Minted(bytes32,bytes32,address,uint256,uint256,address)", "Transfer(address,address,uint256)"
	zero, id := common.Address{}, common.Hash{1}
	e := setup(t, only(config.SupplyAttestation))
	c, _, _ := e.platform()
	k := e.token()
	e.cycle()
	k.Emit(101, transfer, []any{zero, vault}, uint64(50))
	c.Emit(101, minted, []any{id, id, vault}, uint64(50), uint64(1), alice)
	k.Emit(102, transfer, []any{vault, bob}, uint64(9))
	k.Emit(103, transfer, []any{vault, zero}, uint64(20))
	c.Emit(103, "Burned(bytes32,bytes32,address,uint256,uint256,address)", []any{id, id, vault}, uint64(20), uint64(2), alice)
	k.Set("totalSupply()", fakechain.Uint(1030))
	e.expect(e.next())

	k.Emit(112, transfer, []any{zero, bob}, uint64(5))
	k.Set("totalSupply()", fakechain.Uint(1035))
	e.expect(e.next(), "supply-attestation high: 5 TKN were minted without")

	k.Set("totalSupply()", fakechain.Uint(2000)) // no event at all
	e.expect(e.next(), "supply-attestation high: The supply is 2000 TKN, but approved mints and burns give 1035 TKN")
	e.expect(e.next())
}

func TestRedemptionSLA(t *testing.T) {
	request := func(status, created uint64) []byte {
		return fakechain.Words(bob, uint64(40), uint64(0), created, status, common.Address{}, uint64(0), uint64(0))
	}
	day := uint64(86400)
	for name, c := range map[string]struct {
		term *config.Settlement
		late uint64 // days after which the request is overdue
		text string
	}{
		"contract timeout": {nil, 3, "because no disclosure"},
		"calendar days":    {&config.Settlement{Duration: "P2D"}, 2, "by the term from the disclosure"},
		// Requested on Friday: Monday and Tuesday are the two business days
		"business days": {&config.Settlement{Duration: "P2D", BusinessDays: true}, 5, "by the term from the disclosure"},
	} {
		t.Run(name, func(t *testing.T) {
			e := setup(t, only(config.RedemptionSLA))
			e.w.Target.Settlement = c.term
			_, _, esc := e.platform()
			esc.Set("nextId()", fakechain.Uint(2))
			answers := map[byte][]byte{0: request(3, start), 1: request(1, start)}
			esc.Func("getRedemption(uint256)", func(_ common.Address, data []byte) (r fakeResult) { r.Output = answers[data[31]]; return r })
			e.expect(e.cycle())
			at := func(days uint64, more uint64) {
				e.chain.Start = start + days*day + more - 12*(e.chain.Latest+10)
			}
			at(c.late-1, 0)
			e.expect(e.next())
			at(c.late, 57600) // past the end of the day
			e.expect(e.next(), "redemption-sla medium: Redemption request 1 of 40 TKN by "+bob.Hex())
			if got := e.next(); len(got) != 0 {
				t.Error("reported twice")
			}
			answers[1] = request(2, start)
			e.expect(e.next())
		})
	}
}

func TestAllowlistFreshness(t *testing.T) {
	const changed = "StatusChanged(address,uint8,uint8,uint64,uint64,address)"
	rules := only(config.AllowlistFreshness)
	rules[config.AllowlistFreshness] = config.Params{MaxQuiet: config.Duration(24 * time.Hour)}
	e := setup(t, rules)
	_, reg, _ := e.platform()
	e.token().Func("balanceOf(address)", func(_ common.Address, data []byte) (r fakeResult) {
		r.Output = fakechain.Uint(0)
		if common.BytesToAddress(data) == bob {
			r.Output = fakechain.Uint(8)
		}
		return r
	})
	soon := uint64(start + 12*115)
	reg.Emit(50, changed, []any{bob, alice}, uint64(0), uint64(1), uint64(0), soon)
	reg.Emit(51, changed, []any{alice, alice}, uint64(0), uint64(1), uint64(0), soon) // holds nothing
	e.expect(e.cycle())
	e.expect(e.next())
	e.expect(e.next(), "allowlist-freshness medium: The approval of "+bob.Hex()+" ended")
	reg.Emit(125, changed, []any{bob, alice}, uint64(1), uint64(1), soon, soon*2)
	e.expect(e.next())
	e.chain.Latest += 7300 // more than a day
	e.chain.Finalized = e.chain.Latest
	e.expect(e.next(), "allowlist-freshness info: has not changed since")

	// Without history the rule says that it is off
	blind := setup(t, rules)
	blind.platform()
	blind.chain.NoLogs = true
	res, err := blind.w.Cycle(context.Background())
	if err != nil || len(res.Notes) != 1 || !strings.Contains(res.Notes[0], "did not give the full event history") {
		t.Error(res.Notes, err)
	}
}

func TestOracleStale(t *testing.T) {
	weekdays, _ := calendar.Builtin("weekdays")
	rules := map[string]config.Params{config.OracleStale: {Feed: feed.Hex(), Days: weekdays, MaxAge: config.Duration(24 * time.Hour)}}
	e := setup(t, rules)
	friday := uint64(start)
	e.chain.Contracts[feed] = fakechain.Feed(100, 0, friday)
	at := func(t uint64) { e.chain.Start = t - 12*(e.chain.Latest+10) }
	at(friday + 3600)
	e.expect(e.next())
	at(friday + 86400) // Saturday
	e.expect(e.next())
	at(friday + 3*86400) // Monday at the same time is exactly 24 working hours
	e.expect(e.next())
	at(friday + 4*86400) // Tuesday
	e.expect(e.next(), "oracle-stale medium: out of date")
	e.expect(e.next())
	e.chain.Contracts[feed] = fakechain.Feed(101, 0, friday+4*86400)
	e.expect(e.next())
	e.chain.Contracts[feed] = fakechain.Feed(-1, 0, friday+4*86400)
	e.expect(e.next(), "oracle-stale medium: no usable answer")
}

func TestOracleDeviationAndReserve(t *testing.T) {
	e := setup(t, map[string]config.Params{
		config.OracleDeviation: {Feed: feed.Hex(), SecondFeed: second.Hex(), MaxDeviationBps: 100},
		config.SupplyReserve:   {ReserveFeed: vault.Hex()},
	})
	set := func(a int64, reserve int64) {
		e.chain.Contracts[feed] = fakechain.Feed(a, 4, start)
		e.chain.Contracts[second] = fakechain.Feed(100, 0, start)
		e.chain.Contracts[vault] = fakechain.Feed(reserve, 2, start)
	}
	set(1_010_000, 100_000) // exactly 1% and exactly the supply
	e.expect(e.cycle())
	set(1_010_001, 99_999)
	e.expect(e.next(), "supply-reserve high: above the reserve of 999.99", "oracle-deviation high: differs by 1.00%")
	e.expect(e.next())
	set(1_000_000, 100_000)
	e.expect(e.next())
	set(900_000, 100_000)
	e.expect(e.next(), "oracle-deviation high: differs by 10.00%")
}

func TestDisclosureChange(t *testing.T) {
	document := "one"
	e := setup(t, map[string]config.Params{config.DisclosureChange: {Fetch: true}})
	e.w.Fetch = func(context.Context, string) ([]byte, error) {
		if document == "" {
			return nil, errors.New("no answer")
		}
		return []byte(document), nil
	}
	e.token().Set("disclosureURI()", fakechain.Text("https://example.com/a"))
	e.expect(e.cycle())
	document = "two"
	e.expect(e.next(), "disclosure-change medium: The document at the disclosure link changed")
	document = ""
	e.expect(e.next())
	document = "two"
	e.expect(e.next())
	e.token().Set("disclosureURI()", fakechain.Text("https://example.com/\x1b[31mb"))
	e.expect(e.next(), "disclosure-change medium: now https://example.com/?[31mb, was https://example.com/a")
}

func TestPoll(t *testing.T) {
	e := setup(t, defaults())
	poll := func(want bool) {
		t.Helper()
		if got, err := e.w.Poll(context.Background()); err != nil || got != want {
			t.Errorf("%v %v", got, err)
		}
	}
	poll(true) // nothing is known yet
	e.cycle()
	poll(false)
	e.chain.Latest, e.chain.Finalized = 105, 105
	poll(false)
	e.token().Emit(106, "Paused(address)", nil, alice)
	poll(false)
	e.chain.Latest, e.chain.Finalized = 106, 106
	poll(true)
	e.expect(e.cycle(), "enforcement high: paused")
	poll(false)
}

func TestLogRanges(t *testing.T) {
	e := setup(t, only(config.Enforcement))
	e.cycle()
	e.token().Emit(150, "Pause()", nil)
	e.token().Emit(1099, "Unpause()", nil)
	e.chain.LogRange = 70
	e.chain.Latest, e.chain.Finalized = 1100, 1100
	e.expect(e.cycle(), "enforcement high: paused", "enforcement medium: allowed again")
	// A check without the events is not a check
	e.chain.NoLogs = true
	e.chain.Latest, e.chain.Finalized = 1200, 1200
	if _, err := e.w.Cycle(context.Background()); err == nil {
		t.Error("no error")
	}
	e.token().Emit(1150, "Pause()", nil)
	e.chain.NoLogs = false
	e.expect(e.cycle(), "enforcement high: paused")
}

func TestManyEvents(t *testing.T) {
	e := setup(t, defaults())
	e.cycle()
	for range 60 {
		e.token().Emit(105, "Blacklisted(address)", []any{bob})
	}
	got := e.next()
	if len(got) != 51 || !strings.HasPrefix(got[50].Summary, "10 more changes") {
		t.Errorf("%d %s", len(got), got[len(got)-1].Summary)
	}
	ids := map[string]bool{}
	for _, g := range got {
		ids[g.ID] = true
	}
	if len(ids) != len(got) {
		t.Error("IDs repeat")
	}
}

func TestReplay(t *testing.T) {
	e := setup(t, defaults())
	e.token().Emit(33, "Paused(address)", nil, alice)
	e.token().Emit(34, "Unpaused(address)", nil, alice)
	e.w.State = &watch.Memory{}
	var got []event.Event
	var blocks []uint64
	if err := e.w.Replay(context.Background(), 20, 60, 25, func(r watch.Result) {
		got, blocks = append(got, r.Events...), append(blocks, r.Block)
	}); err != nil {
		t.Fatal(err)
	}
	e.expect(got, "enforcement high: paused", "enforcement medium: allowed again")
	if fmt.Sprint(blocks) != "[20 33 34 59 60]" {
		t.Error(blocks)
	}
}
