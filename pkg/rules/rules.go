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
	"github.com/devlab-rwa/rwa-inspect/pkg/detect"
	"github.com/devlab-rwa/rwa-inspect/pkg/report"
	"github.com/devlab-rwa/rwa-watch/pkg/adapter"
	"github.com/devlab-rwa/rwa-watch/pkg/config"
	"github.com/devlab-rwa/rwa-watch/pkg/diff"
	"github.com/devlab-rwa/rwa-watch/pkg/event"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto"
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
	Memory  *Memory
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

type run struct {
	Input
	ctx     context.Context
	token   *adapter.Token
	address common.Address
	logs    []found
	headers map[uint64]collect.Header
	changes []diff.Change // rights that changed in this cycle
	result  Result
	counts  map[string]int
	err     error
}

const (
	maxPerRule  = 50
	maxEvidence = 8192 // characters of one answer
)

// Run compares the token with the memory and updates the memory
func Run(ctx context.Context, in Input) (Result, error) {
	r := &run{Input: in, ctx: ctx, token: adapter.Open(in.Reader, in.Report), address: common.HexToAddress(in.Report.Subject.Address),
		headers: map[uint64]collect.Header{in.Head.Number: in.Head}, counts: map[string]int{}}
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
		if more := r.counts[rule.Name] - maxPerRule; more > 0 {
			r.counts[rule.Name] = 0
			r.emit(finding{rule: rule.Name, key: "more", severity: event.High, summary: fmt.Sprintf("%d more changes of this kind happened up to this block; look at the contract.", more)})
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
	severity      event.Severity
	summary       string
	before, after map[string]any
	evidence      []report.Evidence
	log           *found
}

func (r *run) emit(f finding) {
	if r.counts[f.rule]++; r.counts[f.rule] > maxPerRule {
		return
	}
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
	disclosureSet  = "DisclosureURIUpdated(string)"
)

// plan names the events to read from each contract
func (r *run) plan() map[common.Address][]string {
	plan := map[common.Address][]string{}
	add := func(account common.Address, signatures ...string) {
		if account == (common.Address{}) {
			return
		}
		for _, s := range signatures {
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
			add(common.HexToAddress(c), roleGranted, roleRevoked, newOwner)
		}
		add(r.address, minterSet, minterRemoved, agentAdded, agentRemoved)
	}
	if r.on(config.Upgrade) {
		add(r.address, upgraded, adminChanged, beaconUpgraded)
	}
	if r.on(config.Enforcement) {
		for signature := range enforcement {
			add(r.address, signature)
		}
	}
	if a := r.token.Auditor; a != nil && r.on(config.AuditorChange) {
		add(a.Contract, a.Scheduled, a.Changed, a.Cancelled)
	}
	if s := r.token.Supply; s != nil && r.on(config.SupplyAttestation) {
		add(s.Contract, s.Minted, s.Burned)
		add(r.address, transfer)
	}
	if a := r.token.Allowlist; a != nil && r.on(config.AllowlistFreshness) {
		add(a.Registry, a.Changed)
	}
	if r.on(config.DisclosureChange) {
		add(r.address, disclosureSet)
	}
	for _, list := range plan {
		slices.Sort(list)
	}
	return plan
}

// read loads the events since the last cycle, also from contracts the token used before
func (r *run) read(plan map[common.Address][]string) error {
	accounts := map[common.Address][]string{}
	for a, s := range r.Memory.Contracts {
		accounts[common.HexToAddress(a)] = s
	}
	for a, s := range plan {
		accounts[a] = s
	}
	for account, signatures := range accounts {
		list, err := Logs(r.ctx, r.Backend, account, signatures, r.From+1, r.Head.Number)
		if err != nil {
			return err
		}
		for _, l := range list {
			r.logs = append(r.logs, found{account, l})
		}
	}
	slices.SortFunc(r.logs, func(a, b found) int {
		return cmp.Or(cmp.Compare(a.Block, b.Block), cmp.Compare(a.Index, b.Index))
	})
	return nil
}

// Watched tells whether anything happened that needs a full cycle now. Transfers alone do not.
func Watched(ctx context.Context, backend collect.Backend, contracts map[string][]string, from, to uint64) (bool, error) {
	first, err := First(ctx, backend, contracts, from, to)
	return first != 0, err
}

// First is the earliest block with such an event, 0 if there is none
func First(ctx context.Context, backend collect.Backend, contracts map[string][]string, from, to uint64) (first uint64, err error) {
	for account, signatures := range contracts {
		signatures = slices.DeleteFunc(slices.Clone(signatures), func(s string) bool { return s == transfer })
		list, err := Logs(ctx, backend, common.HexToAddress(account), signatures, from, to)
		if err != nil {
			return 0, err
		}
		for _, l := range list {
			if first == 0 || l.Block < first {
				first = l.Block
			}
		}
	}
	return first, nil
}

const maxLogRequests = 3000

// Pauses before asking a busy node again, so that a long read does not start anew
var logPauses = []time.Duration{15 * time.Second, 30 * time.Second, time.Minute}

// Logs reads events in ranges the node accepts. Unlike a report, a rule cannot work with a part.
func Logs(ctx context.Context, backend collect.Backend, account common.Address, signatures []string, from, to uint64) ([]collect.Log, error) {
	topics := make([]common.Hash, len(signatures))
	for i, s := range signatures {
		topics[i] = topic(s)
	}
	var all []collect.Log
	if len(topics) == 0 || from > to {
		return nil, nil
	}
	size, failures := to-from+1, 0
	for range maxLogRequests {
		size = min(size, to-from+1)
		list, err := backend.Logs(ctx, account, topics, from, from+size-1)
		switch {
		case err == nil:
			all, failures = append(all, list...), 0
			if from += size; from > to {
				return all, nil
			}
		case ctx.Err() != nil:
			return nil, ctx.Err()
		case !isRange(err) && failures < len(logPauses):
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(logPauses[failures]):
			}
			failures++
		case size == 1 || !isRange(err):
			return nil, fmt.Errorf("the node does not give the events of block %d: %w", from, err)
		default:
			size = shorter(size)
		}
	}
	return nil, fmt.Errorf("blocks %d to %d still have to be read, and the node gives them in pieces that are too small", from, to)
}

func topic(signature string) common.Hash { return crypto.Keccak256Hash([]byte(signature)) }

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
	return detect.RoleLabel(hash, "")
}
