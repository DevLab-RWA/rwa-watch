package rules

import (
	"fmt"
	"math/big"
	"strings"

	"github.com/devlab-rwa/rwa-inspect/pkg/collect"
	"github.com/devlab-rwa/rwa-inspect/pkg/report"
	"github.com/devlab-rwa/rwa-watch/pkg/config"
	"github.com/devlab-rwa/rwa-watch/pkg/event"
	"github.com/ethereum/go-ethereum/common"
)

// enforcement maps events of known token designs to what they mean
var enforcement = map[string]struct {
	severity event.Severity
	text     func(r *run, l found) string
}{
	"Paused(address)":   {event.High, func(_ *run, l found) string { return "Transfers are paused by " + l.address(0) + "." }},
	"Pause()":           {event.High, func(*run, found) string { return "Transfers are paused." }},
	"Unpaused(address)": {event.Medium, func(_ *run, l found) string { return "Transfers are allowed again by " + l.address(0) + "." }},
	"Unpause()":         {event.Medium, func(*run, found) string { return "Transfers are allowed again." }},
	"Frozen(address,uint256)": {event.Medium, func(r *run, l found) string {
		return "Frozen amount of " + l.address(0) + " is now " + r.amount(l.number(1)) + "."
	}},
	"ForcedTransfer(address,address,uint256)": {event.High, func(r *run, l found) string {
		return "Forced transfer of " + r.amount(l.number(2)) + " from " + l.address(0) + " to " + l.address(1) + "."
	}},
	"AddressFrozen(address,bool,address)": {event.Medium, func(_ *run, l found) string {
		if l.number(1).Sign() == 0 {
			return "Address " + l.address(0) + " is no longer frozen."
		}
		return "Address " + l.address(0) + " is frozen by " + l.address(2) + "."
	}},
	"TokensFrozen(address,uint256)": {event.Medium, func(r *run, l found) string {
		return r.amount(l.number(1)) + " of " + l.address(0) + " are frozen."
	}},
	"TokensUnfrozen(address,uint256)": {event.Medium, func(r *run, l found) string {
		return r.amount(l.number(1)) + " of " + l.address(0) + " are no longer frozen."
	}},
	"RecoverySuccess(address,address,address)": {event.High, func(_ *run, l found) string {
		return "All tokens of " + l.address(0) + " were moved to " + l.address(1) + " as a wallet recovery."
	}},
	"Blacklisted(address)":      {event.Medium, func(_ *run, l found) string { return "Address " + l.address(0) + " is blocked." }},
	"UnBlacklisted(address)":    {event.Medium, func(_ *run, l found) string { return "Address " + l.address(0) + " is no longer blocked." }},
	"AddedBlackList(address)":   {event.Medium, func(_ *run, l found) string { return "Address " + l.address(0) + " is blocked." }},
	"RemovedBlackList(address)": {event.Medium, func(_ *run, l found) string { return "Address " + l.address(0) + " is no longer blocked." }},
	"DestroyedBlackFunds(address,uint256)": {event.High, func(r *run, l found) string {
		return r.amount(l.number(1)) + " of the blocked address " + l.address(0) + " were destroyed."
	}},
}

func (r *run) enforcement(config.Params) {
	seen := false
	for _, l := range r.logs {
		if l.account != r.address {
			continue
		}
		for signature, e := range enforcement {
			if l.is(signature) {
				seen = seen || signature == "Paused(address)" || signature == "Pause()" || signature == "Unpaused(address)" || signature == "Unpause()"
				name, _, _ := strings.Cut(signature, "(")
				r.emit(finding{rule: config.Enforcement, kind: name, severity: e.severity, summary: e.text(r, l), after: map[string]any{"event": signature}, log: &l})
			}
		}
	}
	now, before := r.Report.Subject.Paused, r.Memory.Paused
	if now != nil && before != nil && *now != *before && !seen {
		f := finding{rule: config.Enforcement, key: "paused", severity: event.High, summary: "Transfers are paused.",
			before: map[string]any{"paused": *before}, after: map[string]any{"paused": *now}}
		if !*now {
			f.severity, f.summary = event.Medium, "Transfers are allowed again."
		}
		r.emit(f)
	}
	if now != nil {
		r.Memory.Paused = now
	}
}

func (r *run) supplyAttestation(config.Params) {
	s := r.token.Supply
	if s == nil {
		r.note(config.SupplyAttestation, "applies only to DevLab platform tokens")
		return
	}
	if !r.Compare {
		return
	}
	type change struct {
		block  uint64
		burn   bool
		amount string
	}
	approved, sum := map[change]int{}, new(big.Int)
	for _, l := range r.logs {
		burn := l.is(s.Burned)
		if l.account != s.Contract || !burn && !l.is(s.Minted) {
			continue
		}
		n := l.number(s.MintedAt)
		if burn {
			n = l.number(s.BurnedAt)
		}
		switch {
		case r.late(l): // the supply of the last check already had it
		case burn:
			sum.Sub(sum, n)
		default:
			sum.Add(sum, n)
		}
		approved[change{l.Block, burn, n.String()}]++
	}
	alone := false
	for _, l := range r.logs {
		if l.account != r.address || !l.is(transfer) || len(l.words()) != 3 {
			continue
		}
		from, to, n := l.words()[0], l.words()[1], l.number(2)
		burn := to == common.Hash{}
		if burn == (from == common.Hash{}) || n.Sign() == 0 {
			continue
		}
		c := change{l.Block, burn, n.String()}
		if approved[c] > 0 {
			approved[c]--
			continue
		}
		alone = true
		word := "minted"
		if burn {
			word = "burned"
		}
		r.emit(finding{rule: config.SupplyAttestation, kind: word, severity: event.High, log: &l, after: map[string]any{"amount": n.String()},
			summary: r.amount(n) + " were " + word + " without an event that shows the auditor's approval."})
	}
	before, ok := new(big.Int).SetString(r.Memory.Supply, 10)
	after, ok2 := new(big.Int).SetString(r.Report.Subject.TotalSupply, 10)
	if want := new(big.Int); ok && ok2 && !alone && want.Add(before, sum).Cmp(after) != 0 {
		r.emit(finding{rule: config.SupplyAttestation, key: "sum", severity: event.High,
			before: map[string]any{"totalSupply": before.String(), "approved": sum.String()}, after: map[string]any{"totalSupply": after.String()},
			summary: fmt.Sprintf("The supply is %s, but approved mints and burns give %s.", r.amount(after), r.amount(want))})
	}
}

// price is an answer of a Chainlink-style feed
type price struct {
	answer   *big.Int
	decimals uint64
	at       uint64
	evidence []report.Evidence
}

func (r *run) feed(address common.Address) (price, bool) {
	round, decimals := r.Reader.Call(address, "latestRoundData()"), r.Reader.Call(address, "decimals()")
	p := price{evidence: []report.Evidence{round.Evidence, decimals.Evidence}}
	d, ok := collect.AsUint64(decimals.Output)
	if !round.OK() || !decimals.OK() || len(round.Output) != 160 || !ok || d > 36 {
		return p, false
	}
	at, ok := collect.AsUint64(round.Output[96:128])
	p.answer, p.decimals, p.at = new(big.Int).SetBytes(round.Output[32:64]), d, at
	// A negative answer has the highest bit set
	return p, ok && p.answer.Sign() > 0 && p.answer.BitLen() < 256
}

func scaled(n *big.Int, decimals uint64) *big.Int {
	return new(big.Int).Mul(n, new(big.Int).Exp(big.NewInt(10), new(big.Int).SetUint64(decimals), nil))
}

func (p price) String() string {
	s := new(big.Rat).SetFrac(p.answer, scaled(big.NewInt(1), p.decimals))
	return s.FloatString(int(min(p.decimals, 8)))
}

// broken reports a feed that gives no usable answer as a condition
func (r *run) broken(rule string, address common.Address, p price) {
	r.conditions(rule, []finding{{key: "broken" + address.Hex(), severity: event.Medium, evidence: p.evidence,
		summary: "The feed " + address.Hex() + " gives no usable answer, so this rule cannot check the token."}})
}

func (r *run) supplyReserve(c config.Params) {
	feed := common.HexToAddress(c.ReserveFeed)
	p, ok := r.feed(feed)
	if !ok {
		r.broken(config.SupplyReserve, feed, p)
		return
	}
	supply, ok := new(big.Int).SetString(r.Report.Subject.TotalSupply, 10)
	if !ok || r.Report.Subject.Decimals == nil {
		r.note(config.SupplyReserve, "the token does not name its decimals")
		return
	}
	var active []finding
	if scaled(supply, p.decimals).Cmp(scaled(p.answer, uint64(*r.Report.Subject.Decimals))) > 0 {
		active = append(active, finding{key: "over", severity: event.High, evidence: p.evidence,
			after:   map[string]any{"totalSupply": supply.String(), "reserve": p.String(), "reserveUpdatedAt": stamp(p.at)},
			summary: fmt.Sprintf("The supply of %s is above the reserve of %s that the feed %s reports.", r.amount(supply), p, feed.Hex())})
	}
	r.conditions(config.SupplyReserve, active)
}
