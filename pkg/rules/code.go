package rules

import (
	"bytes"
	"math/big"
	"slices"
	"strings"

	"github.com/devlab-rwa/rwa-inspect/pkg/collect"
	"github.com/devlab-rwa/rwa-inspect/pkg/detect"
	"github.com/devlab-rwa/rwa-inspect/pkg/report"
	"github.com/devlab-rwa/rwa-watch/pkg/diff"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto"
)

// code reads what the target runs, with more detail than the report
func (r *run) code() (diff.Code, []report.Evidence) {
	c := diff.CodeOf(r.Report)
	own, e := r.Reader.Code(r.address)
	evidence := append(slices.Clone(r.Report.Upgradeability.Evidence), e)
	c.Hash = e.Output
	list := [][]byte{own}
	if c.Implementation != "" {
		code, e := r.Reader.Code(common.HexToAddress(c.Implementation))
		evidence, c.ImplementationHash = append(evidence, e), e.Output
		if c.Pattern == detect.Clone {
			list = append(list, code)
		}
	}
	places, reads := r.places(r.address, own)
	c.Runs, evidence = strings.Join(places, ", "), append(evidence, reads...)
	// New code can pretend to be a known proxy, so slots that were compared once stay compared
	compared := r.Memory.Code != nil && r.Memory.Code.Slots != nil
	switch {
	case c.Pattern == detect.Diamond:
		reply := r.Reader.Call(r.address, "facets()")
		evidence, c.Facets = append(evidence, reply.Evidence), facets(reply.Output)
		c.Unread = c.Facets == nil
	case (c.Status == report.Undetermined || compared) && slices.ContainsFunc(list, detect.Forwards): // others only use a library
		c.Slots = map[string]string{}
		for _, slot := range slots(list...) {
			a, e := r.target(r.address, slot)
			if a == (common.Address{}) {
				continue
			}
			if code, _ := r.Reader.Code(a); len(code) > 0 {
				evidence, c.Slots[slot.Hex()] = append(evidence, e), a.Hex()
			}
		}
	}
	seen := map[report.Evidence]bool{}
	return c, slices.DeleteFunc(evidence, func(e report.Evidence) bool {
		again := seen[e]
		seen[e] = true
		return again
	})
}

// facets decodes (address facet, bytes4[] selectors)[] into the functions of each contract
func facets(out []byte) map[string]string {
	word := func(at uint64) (uint64, bool) {
		if at > uint64(len(out)) || uint64(len(out))-at < 32 {
			return 0, false
		}
		return collect.AsUint64(out[at : at+32])
	}
	start, ok := word(0)
	count, ok2 := word(32)
	if !ok || !ok2 || start != 32 || count > 256 {
		return nil
	}
	found := map[string]string{}
	for i := range count {
		at, ok := word(64 + 32*i)
		if !ok || at > uint64(len(out)) {
			return nil
		}
		at += 64
		offset, ok := word(at + 32)
		if !ok || offset > uint64(len(out)) {
			return nil
		}
		facet, ok := collect.AsAddress(out[at : at+32])
		n, ok2 := word(at + offset)
		if first := at + offset + 32; !ok || !ok2 || n > 4096 || first+32*n > uint64(len(out)) {
			return nil
		}
		list := strings.Fields(found[facet.Hex()])
		for j := range n {
			list = append(list, common.Bytes2Hex(out[at+offset+32+32*j:][:4]))
		}
		slices.Sort(list)
		found[facet.Hex()] = strings.Join(list, " ")
	}
	return found
}

const maxSlots = 40

// slots names the places where a proxy of an unknown design can keep the address of its code: the
// first ones, and the constants in the code
func slots(codes ...[]byte) []common.Hash {
	var list []common.Hash
	for i := range int64(5) {
		list = append(list, common.BigToHash(big.NewInt(i)))
	}
	const push1, push32 = 0x60, 0x7f
	for _, code := range codes {
		for i := 0; i < len(code); i++ {
			if code[i] < push1 || code[i] > push32 {
				continue
			}
			n := int(code[i]-push1) + 1
			if n == 32 && i+n < len(code) {
				if h := common.BytesToHash(code[i+1 : i+1+n]); len(list) < maxSlots && !slices.Contains(list, h) {
					list = append(list, h)
				}
			}
			i += n
		}
	}
	return list
}

func eip1967(name string) common.Hash {
	return common.BigToHash(new(big.Int).Sub(crypto.Keccak256Hash([]byte("eip1967.proxy."+name)).Big(), common.Big1))
}

var (
	implementationSlot = eip1967("implementation")
	beaconSlot         = eip1967("beacon")
	// Where proxies of known designs keep the address of their code
	codeSlots = []common.Hash{implementationSlot, beaconSlot, crypto.Keccak256Hash([]byte("org.zeppelinos.proxy.implementation")), crypto.Keccak256Hash([]byte("PROXIABLE"))}
)

// target reads an address from a slot as proxies do: they ignore the first 12 bytes
func (r *run) target(a common.Address, slot common.Hash) (common.Address, report.Evidence) {
	value, e := r.Reader.Storage(a, slot)
	return common.BytesToAddress(value[:]), e
}

// places lists the contracts in the known slots that the code of a proxy names. That code stays the
// same, so an address in any other slot is not used, whoever wrote it there.
func (r *run) places(a common.Address, code []byte) (list []string, evidence []report.Evidence) {
	for _, slot := range codeSlots {
		if !bytes.Contains(code, slot[:]) {
			continue
		}
		target, e := r.target(a, slot)
		evidence = append(evidence, e)
		if target == (common.Address{}) {
			continue
		}
		list = append(list, target.Hex())
		if slot == beaconSlot {
			implementation, e, ok := r.Reader.Address(target, "implementation()")
			if evidence = append(evidence, e); ok {
				list = append(list, implementation.Hex())
			}
		}
	}
	return list, evidence
}

func (r *run) wasSafe(address string) bool {
	old := r.Memory.Signers[address]
	return old.WasSafe || old.Kind == string(report.Safe)
}

// runs is the contract whose code an address with rights uses, empty if it uses its own
func (r *run) runs(address, kind string) string {
	a := common.HexToAddress(address)
	code, _ := r.Reader.Code(a)
	if !detect.Delegates(code) {
		return ""
	}
	if kind == string(report.Safe) || r.wasSafe(address) {
		target, e := r.target(a, common.Hash{}) // a Safe keeps it in the first slot
		r.proofs[address] = []report.Evidence{e}
		return target.Hex()
	}
	list, evidence := r.places(a, code)
	if len(list) == 0 {
		p := detect.FindProxy(r.Reader, a, "owner()")
		target := p.Implementation
		if evidence = append(evidence, p.Evidence...); target == (common.Address{}) {
			var e report.Evidence
			target, e = r.target(a, implementationSlot)
			evidence = append(evidence, e)
		}
		if target == (common.Address{}) {
			return "unknown"
		}
		list = []string{target.Hex()}
	}
	r.proofs[address] = evidence
	return strings.Join(list, ", ")
}
