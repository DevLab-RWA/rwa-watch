package adapter

import (
	"math/big"

	"github.com/devlab-rwa/rwa-inspect/pkg/collect"
	"github.com/devlab-rwa/rwa-inspect/pkg/detect"
	"github.com/devlab-rwa/rwa-inspect/pkg/report"
	"github.com/ethereum/go-ethereum/common"
)

// Platform is the adapter of rwa-platform-evm tokens
type Platform struct{}

func (Platform) Name() string { return "DevLab platform" }

func (Platform) Open(r *collect.Reader, rep *report.Report) (*Token, bool) {
	if !detect.Has(rep.Standards, detect.Platform) {
		return nil, false
	}
	part := map[string]common.Address{}
	for _, d := range rep.Dependencies {
		part[d.Kind] = common.HexToAddress(d.Address)
	}
	t := &Token{
		Supply: &Supply{
			Contract: part["supply_controller"],
			Minted:   "Minted(bytes32,bytes32,address,uint256,uint256,address)",
			Burned:   "Burned(bytes32,bytes32,address,uint256,uint256,address)",
			MintedAt: 3, BurnedAt: 3,
		},
		Auditor: &Auditor{
			Contract:  part["supply_controller"],
			Scheduled: "AuditorChangeScheduled(address,address,uint48)",
			Changed:   "AuditorChanged(address,address,address)",
			Cancelled: "AuditorChangeCancelled(address)",
		},
		Allowlist: &Allowlist{Registry: part["compliance_registry"], Changed: "StatusChanged(address,uint8,uint8,uint64,uint64,address)", Decode: statusChanged},
	}
	escrow, _, ok := r.Address(common.HexToAddress(rep.Subject.Address), "redemptionEscrow()")
	if ok && escrow != (common.Address{}) {
		timeout, _ := collect.AsUint64(r.Call(escrow, "redemptionTimeout()").Output)
		t.Redemptions = &Redemptions{
			Contract: escrow, Timeout: timeout,
			Next: func() (uint64, bool) { return collect.AsUint64(r.Call(escrow, "nextId()").Output) },
			Get: func(id uint64) (Request, bool) {
				return redemption(r.Call(escrow, "getRedemption(uint256)", id).Output)
			},
		}
	}
	return t, true
}

func words(data []byte, count int) ([][]byte, bool) {
	if len(data) != 32*count {
		return nil, false
	}
	list := make([][]byte, count)
	for i := range list {
		list[i] = data[32*i : 32*i+32]
	}
	return list, true
}

func redemption(out []byte) (Request, bool) {
	const pending = 1
	w, ok := words(out, 8)
	if !ok {
		return Request{}, false
	}
	who, ok1 := collect.AsAddress(w[0])
	created, ok2 := collect.AsUint64(w[3])
	status, ok3 := collect.AsUint64(w[4])
	return Request{Beneficiary: who, Amount: new(big.Int).SetBytes(w[1]), CreatedAt: created, Waiting: status == pending}, ok1 && ok2 && ok3
}

func statusChanged(l collect.Log) (common.Address, Entry, bool) {
	const allowed = 1
	w, ok := words(l.Data, 4)
	if !ok || len(l.Topics) != 3 {
		return common.Address{}, Entry{}, false
	}
	account, ok1 := collect.AsAddress(l.Topics[1][:])
	status, ok2 := collect.AsUint64(w[1])
	until, ok3 := collect.AsUint64(w[3])
	return account, Entry{Allowed: status == allowed, Until: until}, ok1 && ok2 && ok3
}
