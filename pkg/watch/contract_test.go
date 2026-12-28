package watch_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/devlab-rwa/rwa-inspect/pkg/engine"
	"github.com/devlab-rwa/rwa-watch/internal/fakechain"
	"github.com/devlab-rwa/rwa-watch/pkg/config"
	"github.com/devlab-rwa/rwa-watch/pkg/watch"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto"
)

const granted, revoked = "RoleGranted(bytes32,address,address)", "RoleRevoked(bytes32,address,address)"

// contract watches k, which is not a token
func contract(t *testing.T, k *fakechain.Contract) *env {
	t.Helper()
	e := setup(t, only(config.RoleChange, config.SignerChange, config.Upgrade))
	e.w.Target.Type = config.Contract
	e.chain.Contracts[token] = k
	return e
}

// roles is a list of roles like the one of a lending market
type roles struct {
	*fakechain.Contract
	members map[common.Hash]map[common.Address]bool
}

func newRoles() *roles {
	k := &roles{fakechain.New(), map[common.Hash]map[common.Address]bool{}}
	k.Set("getRoleAdmin(bytes32)", fakechain.Uint(0))
	k.Func("hasRole(bytes32,address)", func(_ common.Address, data []byte) (r fakeResult) {
		r.Output = fakechain.Uint(0)
		if k.members[common.BytesToHash(data[:32])][common.BytesToAddress(data[32:])] {
			r.Output = fakechain.Uint(1)
		}
		return r
	})
	return k
}

func (k *roles) set(block uint64, role common.Hash, who common.Address, on bool) {
	if k.members[role] == nil {
		k.members[role] = map[common.Address]bool{}
	}
	k.members[role][who] = on
	k.Emit(block, map[bool]string{true: granted, false: revoked}[on], []any{role, who, alice})
}

func TestContractRoles(t *testing.T) {
	bridge := crypto.Keccak256Hash([]byte("BRIDGE"))
	k := newRoles()
	k.set(50, common.Hash{}, alice, true)
	e := contract(t, k.Contract)
	e.expect(e.cycle())
	e.expect(e.next())

	k.set(115, bridge, bob, true)
	got := e.next()
	e.expect(got, "role-change high: Rights to use the role BRIDGE changed. New: "+bob.Hex()+" (BRIDGE).")
	if len(got) == 1 && len(got[0].Evidence) == 0 {
		t.Error("no evidence")
	}
	e.expect(e.next())
	k.set(135, bridge, bob, false)
	e.expect(e.next(), "role-change high: Rights to use the role BRIDGE changed. Gone: "+bob.Hex())
	k.set(143, bridge, controller, true)
	k.set(144, bridge, controller, false)
	e.expect(e.next(), "role-change high: BRIDGE on "+token.Hex()+" for "+controller.Hex()+": granted, then revoked.")
	e.expect(e.next())
}

func TestContractRolesWithoutHistory(t *testing.T) {
	k := newRoles()
	k.set(50, common.Hash{}, alice, true)
	e := contract(t, k.Contract)
	e.chain.LogRange = 1 // too small for the whole history, enough for new blocks
	e.chain.Latest, e.chain.Finalized = 5000, 5000
	res, err := e.w.Cycle(context.Background())
	if err != nil || !strings.Contains(strings.Join(res.Notes, "\n"), "did not give the full event history") {
		t.Fatal(res.Notes, err)
	}
	k.set(5005, crypto.Keccak256Hash([]byte("BRIDGE")), bob, true)
	e.expect(e.next(), "role-change high: BRIDGE on "+token.Hex()+" for "+bob.Hex()+": granted.")
	e.expect(e.next())
}

func TestContractUpgrade(t *testing.T) {
	slot := common.HexToHash("0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc")
	admin := common.HexToHash("0xb53127684a568b3173ae13b9f8a6016e243e63b6e8ee1178d6a717850b5d6103")
	one, two := common.Address{19: 0x81}, common.Address{19: 0x82}
	k := fakechain.New()
	k.Code = []byte{0xf4}
	k.Storage[slot], k.Storage[admin] = common.BytesToHash(one[:]), common.BytesToHash(alice[:])
	e := contract(t, k)
	e.chain.Contracts[one], e.chain.Contracts[two] = fakechain.New(), fakechain.New()
	e.chain.Contracts[one].Set("deposit(uint256)", nil)
	e.chain.Contracts[two].Set("withdrawAll()", nil)
	e.expect(e.cycle())
	e.expect(e.next())
	k.Storage[slot] = common.BytesToHash(two[:])
	k.Emit(115, "Upgraded(address)", []any{two})
	e.expect(e.next(), "upgrade high: The code was upgraded to "+two.Hex()+"; before, it was "+one.Hex())
	k.Storage[admin] = common.BytesToHash(bob[:])
	e.expect(e.next(), "upgrade high: Rights to upgrade changed. New: "+bob.Hex())
	e.expect(e.next())
}

func TestContractUUPS(t *testing.T) {
	slot := common.HexToHash("0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc")
	one := common.Address{19: 0x81}
	k, code := fakechain.New(), fakechain.New()
	code.Set("proxiableUUID()", slot[:])
	owned := func(owner common.Address) {
		for _, c := range []*fakechain.Contract{k, code} {
			c.Owned(owner, "upgradeToAndCall(address,bytes)")
		}
	}
	owned(alice)
	k.Code = []byte{0xf4}
	k.Storage[slot] = common.BytesToHash(one[:])
	e := contract(t, k)
	e.chain.Contracts[one] = code
	res, err := e.w.Cycle(context.Background())
	if err != nil || len(res.Notes) != 0 {
		t.Fatal(res.Notes, err)
	}
	owned(bob)
	e.expect(e.next(), "role-change high: Rights to control the contract changed. New: "+bob.Hex()+" (owner()). Gone: "+alice.Hex(),
		"upgrade high: Rights to upgrade changed. New: "+bob.Hex()+" (owner())")
}

func TestContractOwner(t *testing.T) {
	safe := fakechain.New()
	safe.Set("getThreshold()", fakechain.Uint(2))
	safe.Set("getOwners()", fakechain.Words(uint64(32), uint64(2), alice, bob))
	k := fakechain.New()
	k.Owned(vault)
	e := contract(t, k)
	e.chain.Contracts[vault] = safe
	e.expect(e.cycle())
	safe.Set("getThreshold()", fakechain.Uint(1))
	e.expect(e.next(), "signer-change high: threshold: 1, was 2")
	k.Owned(common.Address{})
	e.expect(e.next(), "role-change high: Rights to control the contract changed. Gone: "+vault.Hex()+" (owner()).")
	e.expect(e.next())
}

func TestContractProblems(t *testing.T) {
	e := contract(t, nil)
	delete(e.chain.Contracts, token)
	if _, err := e.w.Cycle(context.Background()); !errors.Is(err, engine.ErrNoContract) {
		t.Error(err)
	}
	k := fakechain.New()
	k.Set("deposit(uint256)", nil)
	e.chain.Contracts[token] = k
	res, err := e.w.Cycle(context.Background())
	if err != nil || len(res.Notes) != 1 || !strings.Contains(res.Notes[0], "nothing to compare") {
		t.Error(res.Notes, err)
	}
	e.w.Target.ChainID = 5
	e.chain.Latest, e.chain.Finalized = 110, 110
	if _, err := e.w.Cycle(context.Background()); !errors.Is(err, engine.ErrWrongChain) {
		t.Error(err)
	}
	// A token is still expected without type: contract
	e.w.Target.ChainID, e.w.Target.Type = 1, config.Token
	if _, err := e.w.Cycle(context.Background()); !errors.Is(err, engine.ErrNotToken) || !strings.Contains(err.Error(), "type: contract") {
		t.Error(err)
	}
}

func TestKeyKeepsOldState(t *testing.T) {
	target := config.Target{Name: "a", ChainID: 1, Token: alice}
	plain := watch.Key(target)
	target.Type = config.Token
	if plain != "a|1|"+alice.Hex() || watch.Key(target) != plain {
		t.Error(plain, watch.Key(target))
	}
	if target.Type = config.Contract; watch.Key(target) == plain {
		t.Error("a contract shares the state of a token")
	}
}

// A node can give the event history in one check and refuse it in the next
func TestContractHistoryComesAndGoes(t *testing.T) {
	bridge := crypto.Keccak256Hash([]byte("BRIDGE"))
	for name, first := range map[string]uint64{"given first": 0, "refused first": 1} {
		t.Run(name, func(t *testing.T) {
			k := newRoles()
			k.set(50, common.Hash{}, alice, true)
			k.set(51, bridge, bob, true)
			e := contract(t, k.Contract)
			e.chain.Latest, e.chain.Finalized = 5000, 5000
			e.chain.LogRange = first
			e.expect(e.cycle())
			for range 3 {
				e.chain.LogRange = 1 - e.chain.LogRange
				e.expect(e.next())
			}
		})
	}
}

// A node can also leave events out without an error
func TestContractHistoryIsEmpty(t *testing.T) {
	k := newRoles()
	k.set(50, common.Hash{}, alice, true)
	k.set(51, crypto.Keccak256Hash([]byte("BRIDGE")), bob, true)
	e := contract(t, k.Contract)
	e.chain.Latest, e.chain.Finalized = 1000, 1000
	p := &partial{Chain: e.chain}
	e.w.Backend = p
	e.expect(e.cycle())
	for _, p.empty = range []bool{true, true, false, true, false} {
		e.expect(e.next())
	}
}

func TestContractRoleChangesWithoutHistory(t *testing.T) {
	bridge, risk := crypto.Keccak256Hash([]byte("BRIDGE")), crypto.Keccak256Hash([]byte("RISK_ADMIN"))
	k := newRoles()
	k.set(50, common.Hash{}, alice, true)
	k.set(51, bridge, bob, true)
	e := contract(t, k.Contract)
	e.chain.Latest, e.chain.Finalized = 5000, 5000
	e.expect(e.cycle())
	e.chain.LogRange = 1
	k.set(5005, bridge, bob, false)
	k.set(5006, risk, controller, true)
	e.expect(e.next(), "role-change high: BRIDGE on "+token.Hex()+" for "+bob.Hex()+": revoked.",
		"role-change high: RISK_ADMIN on "+token.Hex()+" for "+controller.Hex()+": granted.")
	e.expect(e.next())
	e.chain.LogRange = 0
	// The full list confirms both changes once more
	e.expect(e.next(), "role-change high: BRIDGE changed. Gone: "+bob.Hex(), "role-change high: RISK_ADMIN changed. New: "+controller.Hex())
	e.expect(e.next())
}

func TestContractBeacon(t *testing.T) {
	slot := common.HexToHash("0xa3f0ad74e5423aebfd80d3ef4346578335a9a72aeaee59ff6cb3582b35133d50")
	one, two := common.Address{19: 0x81}, common.Address{19: 0x82}
	k, beacon := fakechain.New(), fakechain.New()
	k.Code = []byte{0xf4}
	k.Storage[slot] = common.BytesToHash(second[:])
	beacon.Set("implementation()", fakechain.Address(one))
	beacon.Owned(alice, "upgradeTo(address)")
	e := contract(t, k)
	e.chain.Contracts[second] = beacon
	for _, a := range []common.Address{one, two} {
		e.chain.Contracts[a] = fakechain.New()
		e.chain.Contracts[a].Set("deposit(uint256)", nil)
	}
	e.expect(e.cycle())
	beacon.Set("implementation()", fakechain.Address(two))
	e.expect(e.next(), "upgrade high: The code was upgraded to "+two.Hex())
	beacon.Owned(bob, "upgradeTo(address)")
	e.expect(e.next(), "upgrade high: Rights to upgrade changed. New: "+bob.Hex())
	e.expect(e.next())
}
