package rules

import (
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/devlab-rwa/rwa-inspect/pkg/collect"
	"github.com/devlab-rwa/rwa-inspect/pkg/detect"
	"github.com/devlab-rwa/rwa-inspect/pkg/report"
	"github.com/devlab-rwa/rwa-watch/pkg/config"
	"github.com/devlab-rwa/rwa-watch/pkg/contract"
	"github.com/devlab-rwa/rwa-watch/pkg/diff"
	"github.com/devlab-rwa/rwa-watch/pkg/event"
	"github.com/ethereum/go-ethereum/common"
)

func asMap(v any) map[string]any {
	raw, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	m := map[string]any{}
	if err := json.Unmarshal(raw, &m); err != nil {
		panic(err)
	}
	return m
}

func (r *run) change(rule string, c diff.Change) {
	severity := event.High
	if c.Lost && len(c.Added) == 0 || c.Cleared {
		severity = event.Medium
	}
	kind := strings.Join(c.Subjects, ", ")
	if role, ok := strings.CutPrefix(kind, contract.UseRole); ok {
		kind = roleKind(role)
	}
	if c.Back {
		severity = event.Info
	}
	r.emit(finding{rule: rule, kind: kind, compared: true, key: fmt.Sprint(c.Subjects, c.Contract, c.Summary), severity: severity, summary: c.Summary,
		before: asMap(c.Before), after: asMap(c.After), evidence: r.evidence(c)})
}

// roleKind puts roles without a known name together: anyone who manages roles can invent many
func roleKind(name string) string {
	if strings.HasPrefix(name, "0x") {
		return "role without a known name"
	}
	return name
}

// evidence takes the reads behind the new answer from the report
func (r *run) evidence(c diff.Change) []report.Evidence {
	if len(c.Evidence) > 0 {
		return c.Evidence
	}
	var list []report.Evidence
	for _, control := range r.Report.Controls {
		if slices.Contains(c.Subjects, string(control.Action)) && control.Contract == c.Contract {
			list = append(list, control.Evidence...)
		}
	}
	if len(list) > 0 {
		return list
	}
	seen := map[report.Evidence]bool{}
	for _, control := range r.Report.Controls {
		for _, e := range control.Evidence {
			if e.To == c.Contract && !seen[e] {
				seen[e] = true
				list = append(list, e)
			}
		}
	}
	if len(list) == 0 {
		list = append(list, r.Report.Upgradeability.Evidence...)
	}
	return list
}

// rights reads the report. What a contract without answers does not say is unclear, not gone.
func (r *run) rights() map[string]diff.Right {
	now := diff.Rights(r.Report)
	for key, old := range r.Memory.Rights {
		if !r.silent(old.Contract) {
			continue
		}
		right, ok := now[key]
		if !ok || right.Status != report.Confirmed {
			now[key] = diff.Right{Action: old.Action, Contract: old.Contract, Status: report.Undetermined, Reason: "the contract gives no answers that can be read"}
			continue
		}
		for _, g := range old.Grants {
			if !slices.Contains(right.Grants, g) {
				right.Grants = append(right.Grants, g)
			}
		}
		now[key] = right
	}
	return now
}

func (r *run) silent(address string) bool { return r.Silent != nil && r.Silent(address) }

func (r *run) roleChange(config.Params) {
	now := r.rights()
	if r.Memory.Rights == nil {
		r.Memory.Rights = now
	} else {
		r.changes, r.Memory.Rights = diff.CompareRights(r.Memory.Rights, now)
		for _, c := range r.changes {
			switch {
			case c.Upgrade && r.on(config.Upgrade):
			case r.on(config.AuditorChange) && byAuditor(c):
			default:
				r.change(config.RoleChange, c)
			}
		}
	}
	r.pending()
	r.roleLogs()
}

// byAuditor is a new auditor, which auditor-change reports
func byAuditor(c diff.Change) bool {
	list := slices.Concat(c.Added, c.Removed)
	return len(list) > 0 && !slices.ContainsFunc(list, func(g diff.Grant) bool { return g.Mechanism != string(report.ByAuditor) })
}

// pending reports an admin transfer when it is scheduled
func (r *run) pending() {
	now := map[string]string{}
	for _, role := range r.Report.Roles {
		if role.Pending == nil {
			continue
		}
		key, next := role.Contract+"|"+role.Hash, fmt.Sprint(role.Pending.Address, "|", role.Pending.EffectiveAt)
		now[key] = next
		if r.Memory.Pending != nil && r.Memory.Pending[key] != next {
			r.emit(finding{rule: config.RoleChange, key: "pending" + key + next, severity: event.Medium,
				summary: fmt.Sprintf("A transfer of %s on %s to %s is scheduled. It can be accepted from %s.",
					roleName(common.HexToHash(role.Hash), r.Report.Roles), role.Contract, role.Pending.Address, stamp(role.Pending.EffectiveAt)),
				after: asMap(role.Pending), evidence: role.Evidence})
		}
	}
	r.Memory.Pending = now
}

// roleLogs reports what the comparison cannot see: rights given and taken back between two
// cycles, and roles the report could not connect with a function
func (r *run) roleLogs() {
	covered := func(l found, who string, by func(diff.Grant) bool) bool {
		return slices.ContainsFunc(r.changes, func(c diff.Change) bool {
			return c.Contract == l.account.Hex() && slices.ContainsFunc(slices.Concat(c.Added, c.Removed), func(g diff.Grant) bool { return g.Holder == who && by(g) })
		})
	}
	mechanism := func(m report.Mechanism) func(diff.Grant) bool {
		return func(g diff.Grant) bool { return g.Mechanism == string(m) }
	}
	minter := func(g diff.Grant) bool { return g.Via == "isMinter(address)" }
	holds := func(l found, who string, by func(diff.Grant) bool) bool {
		for _, right := range r.Memory.Rights {
			if right.Contract == l.account.Hex() && slices.ContainsFunc(right.Grants, func(g diff.Grant) bool { return g.Holder == who && by(g) }) {
				return true
			}
		}
		return false
	}
	type group struct {
		kind  string
		last  found
		words []string
		list  []report.Evidence
	}
	groups := map[string]*group{}
	var order []string
	for _, l := range r.logs {
		var who, what, text string
		by := minter
		switch {
		case l.is(roleGranted), l.is(roleRevoked):
			if len(l.Topics) != 4 {
				continue
			}
			who, what = l.address(1), roleName(l.Topics[1], r.Report.Roles)
			text = "granted"
			by = func(g diff.Grant) bool { return g.Via == what || g.Via == detect.RoleLabel(l.Topics[1], "") }
			if l.is(roleRevoked) {
				text = "revoked"
			}
		case l.is(newOwner):
			who, what, text = l.address(1), "ownership", "transferred from "+l.address(0)
			if by = mechanism(report.ByOwner); covered(l, l.address(0), by) {
				continue
			}
		case l.is(minterSet):
			who, what, text = l.address(0), "minter", "allowed to mint up to "+r.amount(l.number(1))
		case l.is(minterRemoved):
			who, what, text = l.address(0), "minter", "removed"
		case l.is(agentAdded):
			who, what, text = l.address(0), "agent", "added"
			by = mechanism(report.ByAgent)
		case l.is(agentRemoved):
			who, what, text = l.address(0), "agent", "removed"
			by = mechanism(report.ByAgent)
		default:
			continue
		}
		if covered(l, who, by) {
			continue
		}
		if r.late(l) && (l.is(roleGranted) || l.is(newOwner) || l.is(agentAdded)) && holds(l, who, by) {
			continue
		}
		key := l.account.Hex() + who + what
		if groups[key] == nil {
			groups[key] = &group{kind: roleKind(what)}
			order = append(order, key)
		}
		g := groups[key]
		if len(g.words) > 0 {
			g.list = append(g.list, collect.LogEvidence(g.last.account, g.last.Log))
		}
		g.last, g.words = l, append(g.words, text)
		if len(g.words) == 1 {
			g.words[0] = fmt.Sprintf("%s on %s for %s: %s", what, l.account.Hex(), who, text)
		}
	}
	for _, key := range order {
		g := groups[key]
		if len(g.words) > 10 {
			g.words = append(g.words[:10], fmt.Sprintf("%d more", len(g.words)-10))
		}
		severity := event.High
		if g.last.is(minterSet) {
			severity = event.Medium
		}
		text := strings.Join(g.words, ", then ")
		r.emit(finding{rule: config.RoleChange, kind: g.kind, key: "log", severity: severity, summary: strings.ToUpper(text[:1]) + text[1:] + ".",
			after: map[string]any{"steps": g.words}, evidence: g.list, log: &g.last})
	}
}

func (r *run) upgrade(config.Params) {
	now, evidence := r.code()
	before, parts := now, false
	if r.Memory.Code != nil {
		before = *r.Memory.Code
		if r.silent(r.address.Hex()) {
			now.Linked = maps.Clone(before.Linked)
		}
		old := before
		if contract.IsSafe(r.Report) && r.on(config.SignerChange) {
			old.Slots = nil // signer-change reports the code of a Safe
		}
		for _, c := range diff.CompareCode(old, now) {
			c.Evidence = evidence
			if len(c.Subjects) > 0 { // a linked contract
				c.Evidence = nil
			}
			r.change(config.Upgrade, c)
		}
		parts = before.Facets != nil && now.Facets != nil && !maps.Equal(before.Facets, now.Facets)
		if now.Unread && !before.Unread && !r.silent(r.address.Hex()) {
			r.emit(finding{rule: config.Upgrade, kind: "facets", key: "unread", severity: event.High, evidence: evidence,
				summary: "The contract no longer gives a readable list of its functions, so replaced parts of its code cannot be seen until it does."})
		}
		// An answer that is missing once does not lose what was known
		if now.Facets == nil {
			now.Facets = before.Facets
		}
		if now.Slots == nil {
			now.Slots = before.Slots
		}
	}
	r.Memory.Code = &now
	r.cuts(before.Facets != nil && r.Report.Upgradeability.Pattern == detect.Diamond, parts)
	changes := r.changes
	if !r.on(config.RoleChange) {
		rights := r.rights()
		if r.Memory.Rights != nil {
			changes, r.Memory.Rights = diff.CompareRights(r.Memory.Rights, rights)
		} else {
			r.Memory.Rights = rights
		}
	}
	for _, c := range changes {
		if c.Upgrade {
			r.change(config.Upgrade, c)
		}
	}
	// Steps between two cycles that the comparison does not show
	for _, l := range r.logs {
		if l.account != r.address {
			continue
		}
		f := finding{rule: config.Upgrade, severity: event.High, log: &l}
		switch to := l.address(0); {
		case l.is(upgraded):
			if to == now.Implementation && (to != before.Implementation || r.late(l)) {
				continue
			}
			f.kind, f.summary, f.after = "Upgraded", "The code was upgraded to "+to+".", map[string]any{"implementation": to}
		case l.is(beaconUpgraded):
			if to == now.Beacon && (to != before.Beacon || r.late(l)) {
				continue
			}
			f.kind, f.summary, f.after = "BeaconUpgraded", "The code now comes from the beacon "+to+".", map[string]any{"beacon": to}
		case l.is(adminChanged):
			to = l.address(1)
			if slices.ContainsFunc(changes, func(c diff.Change) bool { return c.Upgrade && slices.Contains(c.Accounts(), to) }) {
				continue
			}
			f.kind, f.summary, f.before, f.after = "AdminChanged", "The proxy admin is now "+to+", was "+l.address(0)+".", map[string]any{"admin": l.address(0)}, map[string]any{"admin": to}
		default:
			continue
		}
		r.emit(f)
	}
}

// cuts reports changes of a diamond that the comparison does not show
func (r *run) cuts(known, shown bool) {
	var cuts []found
	for _, l := range r.logs {
		if l.account == r.address && l.is(diamondCut) && !r.late(l) {
			cuts = append(cuts, l)
		}
	}
	n := len(cuts)
	if n == 0 || n == 1 && shown {
		return
	}
	text := "diamondCut was called, but the list of functions and their code is the same as before or could not be read. The call itself can have run other code."
	switch {
	case n > 1:
		text = fmt.Sprintf("diamondCut, which replaces parts of the code, was called %d times since the last check. Only the result is compared, not the steps.", n)
	case !known:
		text = "diamondCut was called, which replaces parts of the code."
	}
	r.emit(finding{rule: config.Upgrade, kind: "DiamondCut", severity: event.High, summary: text, after: map[string]any{"event": diamondCut}, log: &cuts[n-1]})
}

func (r *run) signerChange(config.Params) {
	now := diff.Signers(r.Report, func(address string) []string {
		reply := r.Reader.Call(common.HexToAddress(address), "getOwners()")
		list, _ := collect.AsAddresses(reply.Output, 0)
		owners := make([]string, len(list))
		for i, a := range list {
			owners[i] = a.Hex()
		}
		return owners
	}, r.runs)
	if r.Memory.Signers == nil {
		r.Memory.Signers = now
		return
	}
	for address, old := range r.Memory.Signers {
		signer, ok := now[address]
		if !ok {
			continue
		}
		if r.silent(address) {
			old.Code = signer.Code // from the storage, not from an answer
			signer = old
		} else {
			signer.WasSafe = signer.Kind != string(report.Safe) && r.wasSafe(address)
		}
		now[address] = signer
	}
	var changes []diff.Change
	changes, r.Memory.Signers = diff.CompareSigners(r.Memory.Signers, now, r.Report)
	for _, c := range changes {
		c.Evidence = slices.Concat(r.proofs[c.Contract], r.evidence(c))
		r.change(config.SignerChange, c)
	}
}

func (r *run) auditorChange(config.Params) {
	a := r.token.Auditor
	if a == nil {
		r.note(config.AuditorChange, "applies only to DevLab platform tokens")
		return
	}
	for _, l := range r.logs {
		if l.account != a.Contract {
			continue
		}
		f := finding{rule: config.AuditorChange, severity: event.High, log: &l}
		switch {
		case l.is(a.Scheduled):
			at := stamp(l.number(2).Uint64())
			f.before, f.after = map[string]any{"auditor": l.address(0)}, map[string]any{"pending": l.address(1), "effectiveAt": at}
			f.summary = fmt.Sprintf("A new auditor is scheduled: %s instead of %s, possible from %s. The auditor's signature allows minting.", l.address(1), l.address(0), at)
		case l.is(a.Changed):
			f.before, f.after = map[string]any{"auditor": l.address(0)}, map[string]any{"auditor": l.address(1)}
			f.summary = fmt.Sprintf("The auditor is now %s instead of %s.", l.address(1), l.address(0))
		case l.is(a.Cancelled):
			f.severity, f.before = event.Medium, map[string]any{"pending": l.address(0)}
			f.summary = "The scheduled change of the auditor to " + l.address(0) + " was cancelled."
		default:
			continue
		}
		r.emit(f)
	}
}
