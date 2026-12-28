// Package rules turns what changed on chain into events
package rules

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"math/big"
	"slices"
	"strings"
	"time"

	"github.com/devlab-rwa/rwa-inspect/pkg/collect"
	"github.com/devlab-rwa/rwa-inspect/pkg/report"
	"github.com/devlab-rwa/rwa-watch/pkg/adapter"
	"github.com/devlab-rwa/rwa-watch/pkg/config"
	"github.com/devlab-rwa/rwa-watch/pkg/contract"
	"github.com/devlab-rwa/rwa-watch/pkg/diff"
	"github.com/devlab-rwa/rwa-watch/pkg/event"
	"github.com/ethereum/go-ethereum/common"
)

// Memory is what rules keep between cycles. A nil part means there is nothing to compare with yet.
type Memory struct {
	Rights      map[string]diff.Right  `json:"rights"`
	Signers     map[string]diff.Signer `json:"signers"`
	Code        *diff.Code             `json:"code,omitempty"`
	Paused      *bool                  `json:"paused,omitempty"`
	Pending     map[string]string      `json:"pending"`
	Supply      string                 `json:"supply,omitempty"`
	Disclosure  *Document              `json:"disclosure,omitempty"`
	Redemptions *Redemptions           `json:"redemptions,omitempty"`
	Allowlist   *Allowlist             `json:"allowlist,omitempty"`
	// Active are the conditions already reported, by rule
	Active map[string][]string `json:"active,omitempty"`
	// Contracts are read for events
	Contracts map[string][]string `json:"contracts,omitempty"`
	Recent    map[string]Recent   `json:"recent,omitempty"`
	// Silent are contracts whose answers could not be read
	Silent []string `json:"silent,omitempty"`
}

// Document is a published disclosure
type Document struct {
	URI  string `json:"uri"`
	Hash string `json:"hash,omitempty"`
}

// Redemptions are the requests that still wait
type Redemptions struct {
	Next uint64   `json:"next"`
	Open []uint64 `json:"open"`
}

// Allowlist is the registry as its events describe it
type Allowlist struct {
	Registry string                   `json:"registry"`
	Entries  map[string]adapter.Entry `json:"entries"`
	Changed  uint64                   `json:"changed"` // block of the last change
}

// Clone returns a deep copy
func (m Memory) Clone() (Memory, error) {
	raw, err := json.Marshal(m)
	if err != nil {
		return m, err
	}
	var c Memory
	return c, json.Unmarshal(raw, &c)
}

// Input is one cycle
type Input struct {
	Target  *config.Target
	Backend collect.Backend
	Reader  *collect.Reader
	Report  *report.Report
	Head    collect.Header
	// From is the last block already checked. Without Compare there is none.
	From    uint64
	Compare bool
	// Tail is how many blocks up to From are read again
	Tail   uint64
	Memory *Memory
	// Silent tells that the answers of a contract could not be read in this check
	Silent func(address string) bool
	// Fetch downloads a disclosure document
	Fetch func(ctx context.Context, uri string) ([]byte, error)
}

// Result holds the events and the reasons why rules could not run
type Result struct {
	Events []event.Event
	Notes  []string
}

type found struct {
	account common.Address // the contract that emitted the log
	collect.Log
}

// late tells that the node gave the log only after its block was checked. The comparison has seen its effect.
func (r *run) late(l found) bool { return l.Block <= r.From }

type run struct {
	Input
	ctx     context.Context
	token   *adapter.Token
	address common.Address
	logs    []found
	headers map[uint64]collect.Header
	changes []diff.Change // rights that changed in this cycle
	result  Result
	sources map[string]string            // rule by event
	waiting map[string][]finding         // by rule
	proofs  map[string][]report.Evidence // reads that show whose code an address runs
	err     error
}

const (
	maxPerRule  = 50
	maxListed   = 500  // of the findings above that limit
	maxEvidence = 8192 // characters of one answer
)

// Run compares the token with the memory and updates the memory
func Run(ctx context.Context, in Input) (Result, error) {
	r := &run{Input: in, ctx: ctx, token: adapter.Open(in.Reader, in.Report), address: common.HexToAddress(in.Report.Subject.Address),
		headers: map[uint64]collect.Header{in.Head.Number: in.Head}, sources: map[string]string{}, waiting: map[string][]finding{}, proofs: map[string][]report.Evidence{}}
	if r.Memory.Active == nil {
		r.Memory.Active = map[string][]string{}
	}
	plan := r.plan()
	if in.Compare {
		if err := r.read(plan); err != nil {
			return Result{}, err
		}
	}
	r.Memory.Contracts = map[string][]string{}
	for account, signatures := range plan {
		r.Memory.Contracts[account.Hex()] = signatures
	}
	if a := r.token.Allowlist; a == nil || !r.on(config.AllowlistFreshness) || r.Memory.Allowlist != nil && r.Memory.Allowlist.Registry != a.Registry.Hex() {
		r.Memory.Allowlist = nil // the events in between were not read
	}
	for _, rule := range []struct {
		name string
		run  func(config.Params)
	}{
		{config.RoleChange, r.roleChange},
		{config.Upgrade, r.upgrade},
		{config.SignerChange, r.signerChange},
		{config.Enforcement, r.enforcement},
		{config.AuditorChange, r.auditorChange},
		{config.SupplyAttestation, r.supplyAttestation},
		{config.SupplyReserve, r.supplyReserve},
		{config.OracleStale, r.oracleStale},
		{config.OracleDeviation, r.oracleDeviation},
		{config.RedemptionSLA, r.redemptionSLA},
		{config.AllowlistFreshness, r.allowlistFreshness},
		{config.DisclosureChange, r.disclosureChange},
	} {
		if p, on := in.Target.Rules[rule.name]; on {
			rule.run(p)
		} else {
			delete(r.Memory.Active, rule.name)
		}
		if r.err == nil {
			r.err = in.Reader.Err()
		}
		if r.err != nil {
			return Result{}, fmt.Errorf("%s: %w", rule.name, r.err)
		}
	}
	r.Memory.Supply = in.Report.Subject.TotalSupply
	for _, rule := range config.Rules {
		if r.publish(rule.Name); r.err != nil {
			return Result{}, fmt.Errorf("%s: %w", rule.Name, r.err)
		}
	}
	slices.SortStableFunc(r.result.Events, func(a, b event.Event) int { return cmp.Compare(a.Block, b.Block) })
	return r.result, nil
}

func (r *run) on(rule string) bool { _, ok := r.Target.Rules[rule]; return ok }

func (r *run) note(rule, format string, args ...any) {
	r.result.Notes = append(r.result.Notes, rule+": "+fmt.Sprintf(format, args...))
}

type finding struct {
	rule, key     string
	kind          string // groups findings when there are too many
	compared      bool   // from the comparison of two checks, whose number is limited by the report
	severity      event.Severity
	summary       string
	before, after map[string]any
	evidence      []report.Evidence
	log           *found
}

func (r *run) emit(f finding) { r.waiting[f.rule] = append(r.waiting[f.rule], f) }

// publish makes events of the findings of a rule. The ones above the limit are only counted.
func (r *run) publish(rule string) {
	shown, rest := choose(r.waiting[rule])
	for _, f := range shown {
		r.event(f)
	}
	if len(rest) == 0 {
		return
	}
	counts := map[string]int{}
	var kinds []string
	for _, f := range rest {
		if counts[f.kind]++; counts[f.kind] == 1 {
			kinds = append(kinds, f.kind)
		}
	}
	slices.SortStableFunc(kinds, func(a, b string) int { return cmp.Compare(counts[b], counts[a]) })
	for i, k := range kinds {
		kinds[i] = fmt.Sprintf("%s (%d)", event.Clean(cmp.Or(k, "other"), 80), counts[k])
	}
	if n := len(kinds); n > 10 {
		kinds = append(kinds[:10], fmt.Sprintf("%d more kinds", n-10))
	}
	list := make([]string, 0, min(len(rest), maxListed))
	for _, f := range rest[:cap(list)] {
		text := event.Clean(f.summary, 300)
		if f.log != nil {
			text = fmt.Sprintf("block %d: %s", f.log.Block, text)
		}
		list = append(list, text)
	}
	r.event(finding{rule: rule, key: "more", severity: event.High, after: map[string]any{"notShown": len(rest), "kinds": kinds, "changes": list},
		summary: fmt.Sprintf("%d more changes happened up to this block; look at the contract. Not shown: %s.", len(rest), strings.Join(kinds, ", "))})
}

// choose keeps every finding of the comparison and up to maxPerRule others. It takes those from
// every kind in turn, important kinds first, so that many small changes do not hide a different one.
func choose(list []finding) (shown, rest []finding) {
	others := 0
	for _, f := range list {
		if !f.compared {
			others++
		}
	}
	if others <= maxPerRule {
		return list, nil
	}
	type group struct {
		severity event.Severity
		kind     string
	}
	members := map[group][]int{}
	var order []group
	for i, f := range list {
		if f.compared {
			continue
		}
		g := group{f.severity, f.kind}
		if members[g] == nil {
			order = append(order, g)
		}
		members[g] = append(members[g], i)
	}
	rank := map[event.Severity]int{event.High: 0, event.Medium: 1, event.Info: 2}
	slices.SortStableFunc(order, func(a, b group) int { return cmp.Compare(rank[a.severity], rank[b.severity]) })
	keep := map[int]bool{}
	for turn := 0; len(keep) < maxPerRule; turn++ {
		for _, g := range order {
			if turn < len(members[g]) && len(keep) < maxPerRule {
				keep[members[g][turn]] = true
			}
		}
	}
	for i, f := range list {
		if f.compared || keep[i] {
			shown = append(shown, f)
		} else {
			rest = append(rest, f)
		}
	}
	return shown, rest
}

func (r *run) event(f finding) {
	at := r.Head
	if f.log != nil {
		var err error
		if at, err = r.header(f.log.Block); err != nil {
			r.err = err
			return
		}
		f.key = fmt.Sprint(f.key, f.log.account.Hex(), f.log.Index)
		f.evidence = append(f.evidence, collect.LogEvidence(f.log.account, f.log.Log))
	}
	if f.before == nil {
		f.before = map[string]any{}
	}
	if f.after == nil {
		f.after = map[string]any{}
	}
	evidence := []report.Evidence{}
	for _, e := range f.evidence {
		if len(e.Input) <= maxEvidence && len(e.Output) <= maxEvidence && len(evidence) < 20 {
			evidence = append(evidence, e)
		}
	}
	subject := event.Subject{ChainID: r.Report.Subject.ChainID, Address: r.address.Hex()}
	r.result.Events = append(r.result.Events, event.Event{
		Schema: event.Schema, ID: event.ID(subject, r.Target.Name, f.rule, f.key, at.Number, at.Hash), Target: r.Target.Name,
		Rule: f.rule, Severity: f.severity, Subject: subject, Block: at.Number,
		ObservedAt: stamp(at.Time), Summary: event.Clean(f.summary, 2000), Before: f.before, After: f.after,
		Evidence: evidence,
	})
}

func stamp(t uint64) string { return time.Unix(int64(min(t, 1<<40)), 0).UTC().Format(time.RFC3339) }

func (r *run) header(block uint64) (collect.Header, error) {
	if h, ok := r.headers[block]; ok {
		return h, nil
	}
	h, err := r.Backend.Header(r.ctx, fmt.Sprintf("0x%x", block))
	if err == nil {
		r.headers[block] = h
	}
	return h, err
}

// conditions reports each condition once, until it ends and starts again
func (r *run) conditions(rule string, active []finding) {
	var keys []string
	for _, f := range active {
		f.rule = rule
		keys = append(keys, f.key)
		if !slices.Contains(r.Memory.Active[rule], f.key) {
			r.emit(f)
		}
	}
	r.Memory.Active[rule] = keys
}

// Events that show a change of rights
const (
	roleGranted   = "RoleGranted(bytes32,address,address)"
	roleRevoked   = "RoleRevoked(bytes32,address,address)"
	newOwner      = "OwnershipTransferred(address,address)"
	minterSet     = "MinterConfigured(address,uint256)"
	minterRemoved = "MinterRemoved(address)"
	agentAdded    = "AgentAdded(address)"
	agentRemoved  = "AgentRemoved(address)"
	transfer      = "Transfer(address,address,uint256)"

	upgraded       = "Upgraded(address)"
	adminChanged   = "AdminChanged(address,address)"
	beaconUpgraded = "BeaconUpgraded(address)"
	diamondCut     = "DiamondCut((address,uint8,bytes4[])[],address,bytes)"
	disclosureSet  = "DisclosureURIUpdated(string)"
)

// plan names the events to read from each contract
func (r *run) plan() map[common.Address][]string {
	plan := map[common.Address][]string{}
	add := func(rule string, account common.Address, signatures ...string) {
		if account == (common.Address{}) {
			return
		}
		for _, s := range signatures {
			r.sources[s] = rule
			if !slices.Contains(plan[account], s) {
				plan[account] = append(plan[account], s)
			}
		}
	}
	if r.on(config.RoleChange) {
		contracts := []string{r.address.Hex()}
		for _, c := range r.Report.Controls {
			contracts = append(contracts, c.Contract)
		}
		for _, d := range r.Report.Dependencies {
			if d.Kind != "oracle" {
				contracts = append(contracts, d.Address)
			}
		}
		if r.token.Redemptions != nil {
			contracts = append(contracts, r.token.Redemptions.Contract.Hex())
		}
		for _, c := range contracts {
			add(config.RoleChange, common.HexToAddress(c), roleGranted, roleRevoked, newOwner)
		}
		add(config.RoleChange, r.address, minterSet, minterRemoved, agentAdded, agentRemoved)
	}
	if r.on(config.Upgrade) {
		add(config.Upgrade, r.address, upgraded, adminChanged, beaconUpgraded, diamondCut)
	}
	if r.on(config.Enforcement) {
		for signature := range enforcement {
			add(config.Enforcement, r.address, signature)
		}
	}
	if a := r.token.Auditor; a != nil && r.on(config.AuditorChange) {
		add(config.AuditorChange, a.Contract, a.Scheduled, a.Changed, a.Cancelled)
	}
	if s := r.token.Supply; s != nil && r.on(config.SupplyAttestation) {
		add(config.SupplyAttestation, s.Contract, s.Minted, s.Burned)
		add(config.SupplyAttestation, r.address, transfer)
	}
	if a := r.token.Allowlist; a != nil && r.on(config.AllowlistFreshness) {
		add(config.AllowlistFreshness, a.Registry, a.Changed)
	}
	if r.on(config.DisclosureChange) {
		add(config.DisclosureChange, r.address, disclosureSet)
	}
	for _, list := range plan {
		slices.Sort(list)
	}
	return plan
}

// is compares the first topic of a log
func (f found) is(signature string) bool { return len(f.Topics) > 0 && f.Topics[0] == topic(signature) }

// words joins indexed and other arguments; the events used here have only fixed-size ones
func (f found) words() []common.Hash {
	list := slices.Clone(f.Topics[1:])
	for i := 0; i+32 <= len(f.Data); i += 32 {
		list = append(list, common.BytesToHash(f.Data[i:i+32]))
	}
	return list
}

func (f found) address(i int) string {
	if w := f.words(); i < len(w) {
		return common.BytesToAddress(w[i][:]).Hex()
	}
	return "unknown"
}

func (f found) number(i int) *big.Int {
	if w := f.words(); i < len(w) {
		return w[i].Big()
	}
	return new(big.Int)
}

// amount writes a number of smallest units in tokens
func (r *run) amount(n *big.Int) string {
	s, decimals := n.String(), 0
	if r.Report.Subject.Decimals != nil {
		decimals = int(*r.Report.Subject.Decimals)
	}
	if decimals > 0 {
		s = strings.Repeat("0", max(0, decimals+1-len(s))) + s
		s = strings.TrimSuffix(strings.TrimRight(s[:len(s)-decimals]+"."+s[len(s)-decimals:], "0"), ".")
	}
	return s + " " + event.Clean(r.Report.Subject.Symbol, 20)
}

func roleName(hash common.Hash, list []report.Role) string {
	for _, r := range list {
		if r.Hash == hash.Hex() && r.Name != "" {
			return event.Clean(r.Name, 80)
		}
	}
	return contract.RoleName(hash)
}
