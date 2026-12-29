package watch_test

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/devlab-rwa/rwa-inspect/pkg/collect"
	"github.com/devlab-rwa/rwa-watch/internal/fakechain"
	"github.com/devlab-rwa/rwa-watch/pkg/config"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto"
)

const (
	cut     = "DiamondCut((address,uint8,bytes4[])[],address,bytes)"
	cutCall = "diamondCut((address,uint8,bytes4[])[],address,bytes)"
)

var one, two = common.Address{19: 0x81}, common.Address{19: 0x82}

type part struct {
	facet     common.Address
	functions []string
}

// facetList encodes the answer of facets()
func facetList(parts ...part) []byte {
	head, tail := []any{uint64(32), uint64(len(parts))}, []any{}
	for _, p := range parts {
		head = append(head, uint64(32*(len(parts)+len(tail))))
		tail = append(tail, p.facet, uint64(64), uint64(len(p.functions)))
		for _, f := range p.functions {
			s := collect.SelectorOf(f)
			tail = append(tail, common.BytesToHash(common.RightPadBytes(s[:], 32)))
		}
	}
	return fakechain.Words(append(head, tail...)...)
}

func selector(signature string) string {
	s := collect.SelectorOf(signature)
	return "0x" + common.Bytes2Hex(s[:])
}

func TestDiamond(t *testing.T) {
	k := fakechain.New()
	k.Owned(alice, cutCall)
	k.Code = append(k.Code, 0xf4)
	k.Set("facets()", facetList(part{one, []string{"deposit(uint256)", "withdraw(uint256)"}}))
	e := contract(t, k)
	e.chain.Contracts[one], e.chain.Contracts[two] = fakechain.New(), fakechain.New()
	e.expect(e.cycle())
	e.expect(e.next())

	k.Set("facets()", facetList(part{one, []string{"deposit(uint256)"}}, part{two, []string{"withdraw(uint256)", "sweep()"}}))
	k.Emit(115, cut, nil)
	got := e.next()
	e.expect(got, "upgrade high: Parts of the code were replaced")
	if !has(got, "Functions "+selector("withdraw(uint256)")+" now run code of "+two.Hex()+", before "+one.Hex(), "New functions "+selector("sweep()")+" run code of "+two.Hex()) {
		t.Error(summary(got))
	}
	if len(got[0].Evidence) == 0 {
		t.Error("no evidence")
	}
	e.expect(e.next())

	// Replaced and put back, or only code that ran once
	k.Emit(135, cut, nil)
	e.expect(e.next(), "upgrade high: diamondCut was called, but")
	k.Emit(144, cut, nil)
	k.Emit(145, cut, nil)
	e.expect(e.next(), "upgrade high: was called 2 times")

	k.Set("facets()", facetList(part{one, []string{"deposit(uint256)"}}))
	got = e.next()
	e.expect(got, "upgrade high: of "+two.Hex()+" were removed")
	// The list disappears and comes back, first the same and then another one
	for _, facet := range []common.Address{one, two} {
		k.Func("facets()", func(common.Address, []byte) fakeResult { return fakeResult{Reverted: true} })
		e.next()
		k.Set("facets()", facetList(part{facet, []string{"deposit(uint256)"}}))
		if got := e.next(); has(got, "now run code of "+two.Hex()+", before "+one.Hex()) != (facet == two) {
			t.Error(summary(got))
		}
	}
}

func TestDiamondWithStrangeAnswers(t *testing.T) {
	good := facetList(part{one, []string{"deposit(uint256)", "withdraw(uint256)"}}, part{two, []string{"sweep()"}})
	for i := range len(good) / 32 {
		for _, v := range []byte{0, 1, 0x20, 0xff} {
			k := fakechain.New()
			k.Owned(alice, cutCall)
			k.Code = append(k.Code, 0xf4)
			bad := append([]byte(nil), good...)
			bad[32*i+31], bad[32*i+24] = v, v
			k.Set("facets()", bad)
			e := contract(t, k)
			e.cycle()
			k.Set("facets()", bad[:len(bad)-32])
			e.next()
		}
	}
}

func safe(code common.Address, owners ...common.Address) *fakechain.Contract {
	k := fakechain.New()
	k.Code = append(append(k.Code, forwards...), 0xf4)
	list := []any{uint64(32), uint64(len(owners))}
	for _, o := range owners {
		list = append(list, o)
	}
	k.Set("getOwners()", fakechain.Words(list...))
	k.Set("getThreshold()", fakechain.Uint(uint64(len(owners))))
	k.Set("getModulesPaginated(address,uint256)", fakechain.Words(uint64(64), uint64(1), uint64(0)))
	k.Storage[common.Hash{}] = common.BytesToHash(code[:])
	return k
}

// The wallet gives the same answers after its code was replaced
func TestCodeOfASafe(t *testing.T) {
	e := setup(t, defaults())
	wallet := safe(one, alice, bob)
	e.chain.Contracts[vault], e.chain.Contracts[one], e.chain.Contracts[two] = wallet, fakechain.New(), fakechain.New()
	e.token().Owned(vault, "mint(address,uint256)")
	e.expect(e.cycle())
	e.expect(e.next())
	wallet.Storage[common.Hash{}] = common.BytesToHash(two[:])
	e.expect(e.next(), "signer-change high: runs code of: "+two.Hex()+", was "+one.Hex())
	e.expect(e.next())
}

// The new code does not answer like a Safe, and later it is replaced again
func TestSafeThatStopsBeingOne(t *testing.T) {
	e := setup(t, defaults())
	wallet := safe(one, alice, bob)
	e.chain.Contracts[vault], e.chain.Contracts[one], e.chain.Contracts[two] = wallet, fakechain.New(), fakechain.New()
	e.token().Owned(vault, "mint(address,uint256)")
	e.expect(e.cycle())
	wallet.Calls = fakechain.New().Calls
	wallet.Storage[common.Hash{}] = common.BytesToHash(two[:])
	e.expect(e.next(), "signer-change high: runs code of: "+two.Hex()+", was "+one.Hex())
	e.expect(e.next())
	wallet.Storage[common.Hash{}] = common.BytesToHash(one[:])
	e.expect(e.next(), "signer-change high: runs code of: "+one.Hex()+", was "+two.Hex())
}

func TestSafeAsTarget(t *testing.T) {
	wallet := safe(one, alice, bob)
	e := contract(t, wallet)
	e.chain.Contracts[one], e.chain.Contracts[two] = fakechain.New(), fakechain.New()
	e.chain.Contracts[one].Code, e.chain.Contracts[two].Code = []byte{0}, []byte{0}
	if res, err := e.w.Cycle(context.Background()); err != nil || len(res.Notes) != 0 {
		t.Error(res.Notes, err)
	}
	e.expect(e.next())
	wallet.Calls = safe(one, alice, controller).Calls
	e.expect(e.next(), "signer-change high: owners: added "+controller.Hex()+", removed "+bob.Hex())
	wallet.Storage[common.Hash{}] = common.BytesToHash(two[:])
	e.expect(e.next(), "signer-change high: runs code of: "+two.Hex())
	e.expect(e.next())
	// The new code does not answer like a Safe, as in the theft from Bybit
	calls := wallet.Calls
	wallet.Calls = fakechain.New().Calls
	wallet.Storage[common.Hash{}] = common.BytesToHash(controller[:])
	e.chain.Contracts[controller] = &fakechain.Contract{Code: []byte{0}}
	e.expect(e.next(), "role-change high: no longer answers like one", "upgrade high: now names the contract "+controller.Hex()+", before "+two.Hex())
	wallet.Calls = calls
	wallet.Storage[common.Hash{}] = common.BytesToHash(two[:])
	e.next()
	// Without that rule the change belongs to upgrade
	e.w.Target.Rules = only(config.Upgrade)
	e.next()
	wallet.Storage[common.Hash{}] = common.BytesToHash(one[:])
	e.expect(e.next(), "upgrade high: now names the contract "+one.Hex())
}

// The owner of the token is a contract with replaceable code
func TestCodeOfAnOwner(t *testing.T) {
	slot := common.HexToHash("0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc")
	e := setup(t, defaults())
	owner := fakechain.New()
	owner.Code = append(owner.Code, 0xf4)
	owner.Storage[slot] = common.BytesToHash(one[:])
	e.chain.Contracts[vault], e.chain.Contracts[one], e.chain.Contracts[two] = owner, fakechain.New(), fakechain.New()
	e.token().Owned(vault, "mint(address,uint256)")
	e.expect(e.cycle())
	owner.Storage[slot] = common.BytesToHash(two[:])
	e.expect(e.next(), "signer-change high: runs code of: "+two.Hex()+", was "+one.Hex())
	e.expect(e.next())
}

// CALLDATASIZE PUSH1 0 PUSH1 0 CALLDATACOPY copies the whole call
var forwards = []byte{0x36, 0x60, 0, 0x60, 0, 0x37}

// Contracts named in the storage are ordinary data here
func TestLibraryUser(t *testing.T) {
	e := setup(t, defaults())
	k := e.token()
	k.Owned(alice, "mint(address,uint256)")
	k.Code = append(k.Code, 0xf4)
	e.chain.Contracts[one] = &fakechain.Contract{Code: []byte{0}}
	res, err := e.w.Cycle(context.Background())
	if notes := strings.Join(res.Notes, "\n"); err != nil || !strings.Contains(notes, "not clear whether the code can be replaced") || strings.Contains(notes, "named in its storage") {
		t.Error(res.Notes, err)
	}
	k.Storage[common.Hash{31: 1}] = common.BytesToHash(one[:])
	e.expect(e.next())
}

// The new code names itself as the owner
func TestOwnerOfAnUnknownProxy(t *testing.T) {
	e := setup(t, defaults())
	k := e.token()
	k.Code = append(append(k.Code, forwards...), 0xf4)
	own := func(a common.Address) {
		k.Owned(a, "mint(address,uint256)")
		k.Storage[common.Hash{}] = common.BytesToHash(a[:])
	}
	for _, a := range []common.Address{one, two, vault} {
		e.chain.Contracts[a] = &fakechain.Contract{Code: []byte{0}}
	}
	own(one)
	e.cycle()
	k.Owned(two, "mint(address,uint256)")
	k.Storage[common.Hash{31: 2}] = common.BytesToHash(two[:])
	if got := e.next(); !has(got, "New: "+two.Hex()) || !has(got, "storage slot 2 now names the contract "+two.Hex()) {
		t.Error(summary(got))
	}
	e.expect(e.next())
}

func TestUnknownProxy(t *testing.T) {
	custom := crypto.Keccak256Hash([]byte("my.own.implementation.slot"))
	for name, slot := range map[string]common.Hash{"named in the code": custom, "third slot": {31: 2}} {
		t.Run(name, func(t *testing.T) {
			e := setup(t, defaults())
			k := e.token()
			k.Owned(alice, "mint(address,uint256)")
			k.Code = append(append(append(append(k.Code, forwards...), 0x7f), custom[:]...), 0x54, 0xf4) // PUSH32 slot SLOAD DELEGATECALL
			e.chain.Contracts[one], e.chain.Contracts[two] = fakechain.New(), fakechain.New()
			for _, a := range []common.Address{one, two} {
				e.chain.Contracts[a].Code = []byte{0}
			}
			k.Storage[slot] = common.BytesToHash(one[:])
			res, err := e.w.Cycle(context.Background())
			if err != nil || !strings.Contains(strings.Join(res.Notes, "\n"), "can miss a change") {
				t.Error(res.Notes, err)
			}
			k.Storage[common.Hash{31: 3}] = common.BytesToHash(alice[:]) // an address without code
			e.expect(e.next())
			k.Storage[slot] = common.BytesToHash(two[:])
			e.expect(e.next(), "upgrade high: now names the contract "+two.Hex()+", before "+one.Hex())
			e.expect(e.next())
		})
	}
}

// Another code at the same address, possible where contracts can be destroyed and created again
func TestCodeReplacedInPlace(t *testing.T) {
	slot := common.HexToHash("0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc")
	k := fakechain.New()
	k.Owned(alice, "upgradeTo(address)")
	k.Code = append(k.Code, 0xf4)
	k.Storage[slot] = common.BytesToHash(one[:])
	e := contract(t, k)
	e.chain.Contracts[one] = fakechain.New()
	e.chain.Contracts[one].Code = []byte{1}
	e.expect(e.cycle())
	e.chain.Contracts[one].Code = []byte{2}
	e.expect(e.next(), "upgrade high: The code at the implementation "+one.Hex()+" was replaced")
	k.Code = append(k.Code, 0)
	e.expect(e.next(), "upgrade high: The code at the address of the contract itself was replaced")
	e.expect(e.next())
}

// An event about new code has the read that proves it, and no empty fields
func TestEvidenceOfAnUpgrade(t *testing.T) {
	slot := common.HexToHash("0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc")
	k := fakechain.New()
	k.Owned(alice, "upgradeTo(address)")
	k.Code = append(k.Code, 0xf4)
	k.Storage[slot] = common.BytesToHash(one[:])
	e := contract(t, k)
	e.chain.Contracts[one], e.chain.Contracts[two] = fakechain.New(), fakechain.New()
	e.cycle()
	k.Storage[slot] = common.BytesToHash(two[:])
	got := e.next()
	e.expect(got, "upgrade high: "+two.Hex())
	raw, _ := json.Marshal(got[0])
	if !strings.Contains(string(raw), common.BytesToHash(two[:]).Hex()) || strings.Contains(string(raw), "null") {
		t.Errorf("%s", raw)
	}
	seen := map[string]bool{}
	for _, proof := range got[0].Evidence {
		one, _ := json.Marshal(proof)
		if seen[string(one)] {
			t.Errorf("twice: %s", one)
		}
		seen[string(one)] = true
	}
}

var slot1967 = common.HexToHash("0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc")

// dirty has a bit above the address. Proxies ignore it and run the code at the address.
func dirty(a common.Address) common.Hash {
	h := common.BytesToHash(a[:])
	h[0] = 1
	return h
}

// proxyOf has a proxy that names its slot in the code, as real ones do
func proxyOf(slot common.Hash, code common.Address) *fakechain.Contract {
	k := fakechain.New()
	k.Code = append(append(append(append(k.Code, forwards...), 0x7f), slot[:]...), 0x54, 0xf4)
	k.Storage[slot] = common.BytesToHash(code[:])
	return k
}

func TestAddressWithExtraBits(t *testing.T) {
	parts := func(e *env) {
		for _, a := range []common.Address{one, two} {
			e.chain.Contracts[a] = &fakechain.Contract{Code: []byte{0}}
		}
	}
	unnamed := fakechain.New()
	unnamed.Code = append(unnamed.Code, 0xf4)
	unnamed.Storage[slot1967] = common.BytesToHash(one[:])
	for name, c := range map[string]struct {
		k    *fakechain.Contract
		slot common.Hash
	}{"a Safe": {safe(one, alice, bob), common.Hash{}}, "a proxy": {proxyOf(slot1967, one), slot1967}, "a proxy that does not name its slot": {unnamed, slot1967}} {
		t.Run(name+" with rights", func(t *testing.T) {
			e := setup(t, defaults())
			parts(e)
			e.chain.Contracts[vault] = c.k
			e.token().Owned(vault, "mint(address,uint256)")
			e.expect(e.cycle())
			c.k.Storage[c.slot] = dirty(two)
			got := e.next()
			e.expect(got, "signer-change high: runs code of: "+two.Hex()+", was "+one.Hex())
			if raw, _ := json.Marshal(got[0].Evidence); !strings.Contains(string(raw), dirty(two).Hex()) {
				t.Errorf("the read that proves it is missing: %s", raw)
			}
			e.expect(e.next())
		})
	}
	t.Run("a Safe as the target", func(t *testing.T) {
		k := safe(one, alice, bob)
		e := contract(t, k)
		parts(e)
		e.expect(e.cycle())
		k.Storage[common.Hash{}] = dirty(two)
		e.expect(e.next(), "signer-change high: runs code of: "+two.Hex()+", was "+one.Hex())
	})
	t.Run("a proxy as the target", func(t *testing.T) {
		k := proxyOf(slot1967, one)
		k.Owned(alice, "upgradeTo(address)")
		e := contract(t, k)
		parts(e)
		e.expect(e.cycle())
		k.Storage[slot1967] = dirty(two)
		if got := e.next(); !has(got, "The code was replaced: the contract now runs code of "+two.Hex()+", before "+one.Hex()) {
			t.Error(summary(got))
		}
		e.expect(e.next())
	})
}

// The new code writes the old address where the program would look first
func TestDecoy(t *testing.T) {
	zos := crypto.Keccak256Hash([]byte("org.zeppelinos.proxy.implementation"))
	custom := crypto.Keccak256Hash([]byte("my.own.implementation.slot"))
	three := common.Address{19: 0x83}
	for name, slot := range map[string]common.Hash{"known design": zos, "unknown design": custom} {
		for _, holder := range []bool{false, true} {
			if holder && slot == custom {
				continue // a limitation in the README
			}
			t.Run(fmt.Sprint(name, ", an address with rights: ", holder), func(t *testing.T) {
				e := setup(t, defaults())
				k := proxyOf(slot, one)
				if holder {
					e.token().Owned(vault, "mint(address,uint256)")
					e.chain.Contracts[vault] = k
				} else {
					k.Calls = e.token().Calls
					k.Owned(alice, "mint(address,uint256)")
					e.chain.Contracts[token] = k
				}
				for _, a := range []common.Address{one, two, three} {
					e.chain.Contracts[a] = &fakechain.Contract{Code: []byte{0}}
				}
				e.expect(e.cycle())
				k.Storage[slot1967] = common.BytesToHash(one[:])
				for _, a := range []common.Address{two, three} {
					k.Storage[slot] = common.BytesToHash(a[:])
					if got := e.next(); !has(got, a.Hex()) {
						t.Errorf("no event names the new code: %s", summary(got))
					}
					e.expect(e.next())
				}
			})
		}
	}
}

var (
	implementationSlot = common.HexToHash("0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc")
	adminSlot          = common.HexToHash("0xb53127684a568b3173ae13b9f8a6016e243e63b6e8ee1178d6a717850b5d6103")
	authoritySlot      = common.HexToHash("0x821f3e4d3d679f19eacc940c87acf846ea6eae24a63058ea750304437a62aafc")
)

// A proxy with an admin runs a contract whose owner can also replace the code
func TestTwoWaysToUpgrade(t *testing.T) {
	const upgradeCall = "upgradeToAndCall(address,bytes)"
	for name, start := range map[string]func(*testing.T, *fakechain.Contract) *env{"contract": contract, "token": func(t *testing.T, k *fakechain.Contract) *env {
		e := setup(t, only(config.Upgrade))
		e.chain.Contracts[token] = k
		return e
	}} {
		t.Run(name, func(t *testing.T) {
			k, logic := fakechain.Token(), fakechain.Token()
			k.Owned(alice, upgradeCall)
			logic.Owned(alice, upgradeCall)
			k.Code = append(k.Code, 0xf4)
			k.Storage[implementationSlot], k.Storage[adminSlot] = common.BytesToHash(one[:]), common.BytesToHash(vault[:])
			e := start(t, k)
			e.chain.Contracts[one] = logic
			e.expect(e.cycle())
			e.expect(e.next())
			k.Owned(bob, upgradeCall)
			got := e.next()
			if !has(got, "Rights to upgrade", "New: "+bob.Hex(), "Gone: "+alice.Hex()) {
				t.Error(summary(got))
			}
			e.expect(e.next())
		})
	}
}

// The holder of the right to upgrade is known, so no note says that it is not
func TestAdminOfProxyIsNamed(t *testing.T) {
	for via, start := range map[string]func(k *fakechain.Contract, admin common.Address) *fakechain.Contract{
		"proxy admin slot": func(k *fakechain.Contract, admin common.Address) *fakechain.Contract {
			k.Storage[implementationSlot], k.Storage[adminSlot] = common.BytesToHash(two[:]), common.BytesToHash(admin[:])
			return fakechain.New()
		},
		"implementation authority": func(k *fakechain.Contract, admin common.Address) *fakechain.Contract {
			k.Storage[authoritySlot] = common.BytesToHash(admin[:])
			authority := fakechain.New()
			authority.Set("getTokenImplementation()", fakechain.Address(two))
			return authority
		},
	} {
		t.Run(via, func(t *testing.T) {
			k := fakechain.New()
			k.Code = []byte{0xf4}
			e := contract(t, k)
			logic := fakechain.New()
			logic.Owned(alice, "sweep()")
			k.Owned(alice, "sweep()")
			e.chain.Contracts[one], e.chain.Contracts[two] = start(k, one), logic
			res, err := e.w.Cycle(context.Background())
			if err != nil || len(res.Events) != 0 || len(res.Notes) != 0 {
				t.Fatal(res.Notes, res.Events, err)
			}
			e.chain.Contracts[vault] = start(k, vault)
			if got := e.next(); !has(got, "New: "+vault.Hex()+" ("+via+")") {
				t.Error(summary(got))
			}
		})
	}
}

// The key of an account can name other code at any time (EIP-7702)
func TestAccountWithCode(t *testing.T) {
	runs := func(a common.Address) []byte { return append([]byte{0xef, 0x01, 0x00}, a[:]...) }
	k, logic := fakechain.New(), fakechain.New()
	k.Owned(alice, "sweep()")
	logic.Owned(alice, "sweep()")
	k.Code = runs(one)
	e := contract(t, k)
	e.chain.Contracts[one], e.chain.Contracts[two] = logic, logic
	res, err := e.w.Cycle(context.Background())
	if err != nil || len(res.Events) != 0 || len(res.Notes) != 0 {
		t.Fatal(res.Notes, res.Events, err)
	}
	e.expect(e.next())
	k.Code = runs(two)
	if got := e.next(); !has(got, "The code was upgraded to "+two.Hex()) {
		t.Error(summary(got))
	}
	e.expect(e.next())
}

// The code behind a proxy becomes an account whose key can name other code
func TestImplementationIsAccount(t *testing.T) {
	k, logic := fakechain.New(), fakechain.New()
	k.Code = []byte{0xf4}
	k.Storage[implementationSlot], k.Storage[adminSlot] = common.BytesToHash(one[:]), common.BytesToHash(alice[:])
	e := contract(t, k)
	e.chain.Contracts[one], e.chain.Contracts[two] = logic, fakechain.New()
	e.expect(e.cycle())
	logic.Code = append([]byte{0xef, 0x01, 0x00}, two[:]...)
	if got := e.next(); !has(got, "Rights to upgrade", "New: "+one.Hex()+" (key of an account") {
		t.Error(summary(got))
	}
	e.expect(e.next())
}

// The diamond uses up what one check keeps, so its long list of functions is cut
func TestListOfFunctionsIsCut(t *testing.T) {
	var functions []string
	for i := range 200 {
		functions = append(functions, fmt.Sprintf("f%d()", i))
	}
	k := fakechain.New()
	k.Owned(alice, cutCall)
	k.Code = append(k.Code, 0xf4)
	k.Set("facets()", facetList(part{one, functions}))
	k.Set("hasRole(bytes32,address)", fakechain.Uint(0))
	k.Set("getRoleAdmin(bytes32)", fakechain.Uint(0))
	k.Set("getRoleMemberCount(bytes32)", fakechain.Uint(50))
	for _, name := range []string{"MINTER_ROLE", "BURNER_ROLE", "PAUSER_ROLE", "UPGRADER_ROLE", "FREEZER_ROLE"} {
		h := crypto.Keccak256Hash([]byte(name))
		k.Set(name+"()", h[:])
	}
	k.Set("getRoleMember(bytes32,uint256)", []byte{1})
	e := contract(t, k)
	e.chain.Contracts[one], e.chain.Contracts[two] = fakechain.New(), fakechain.New()
	e.cycle()
	e.expect(e.next())

	k.Set("facets()", facetList(part{two, functions}))
	k.Set("getRoleMember(bytes32,uint256)", make([]byte, 128<<10))
	if got := e.next(); !has(got, "The answers of "+token.Hex()+" are too long") || has(got, "readable list") {
		t.Error(summary(got))
	}
	k.Set("getRoleMember(bytes32,uint256)", []byte{1})
	if got := e.next(); !has(got, "Parts of the code were replaced") || !has(got, "can be read again") {
		t.Error(summary(got))
	}
}

// The list still looks like one of a diamond, but its addresses cannot be read
func TestListOfFunctionsIsUnreadable(t *testing.T) {
	list := func(facet common.Address, extra byte) []byte {
		out := facetList(part{facet, []string{"deposit(uint256)"}})
		out[3*32] = extra // the first byte of the address
		return out
	}
	k := fakechain.New()
	k.Owned(alice, cutCall)
	k.Code = append(k.Code, 0xf4)
	k.Set("facets()", list(one, 0))
	e := contract(t, k)
	e.chain.Contracts[one], e.chain.Contracts[two] = fakechain.New(), fakechain.New()
	e.expect(e.cycle())
	k.Set("facets()", list(two, 1))
	e.expect(e.next(), "upgrade high: no longer gives a readable list of its functions")
	e.chain.Latest, e.chain.Finalized = e.chain.Latest+10, e.chain.Finalized+10
	res, err := e.w.Cycle(context.Background())
	if err != nil || len(res.Events) != 0 || !strings.Contains(strings.Join(res.Notes, ""), "list of functions the contract gives could not be read") {
		t.Error(res.Events, res.Notes, err)
	}
	k.Set("facets()", list(two, 0))
	e.expect(e.next(), "upgrade high: Parts of the code were replaced")
}
