// Package diff compares what two rwa-inspect reports say about the powers over a token
package diff

import (
	"cmp"
	"crypto/sha256"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/devlab-rwa/rwa-inspect/pkg/report"
	"github.com/devlab-rwa/rwa-watch/pkg/contract"
)

// Grant is one way an address can use a function
type Grant struct {
	Holder    string `json:"holder,omitempty"`
	Mechanism string `json:"mechanism,omitempty"`
	Via       string `json:"via,omitempty"`
}

// Right is the answer about one function
type Right struct {
	Action   string        `json:"action"`
	Contract string        `json:"contract"`
	Status   report.Status `json:"status"`
	Grants   []Grant       `json:"grants"`
	Reason   string        `json:"reason,omitempty"`
	// Partial means that the node or a pause kept the tool from a full answer
	Partial bool `json:"partial,omitempty"`
	// Gap means that members known only from events can be missing
	Gap bool `json:"gap,omitempty"`
	// Paused means that a pause can hide the answer
	Paused bool `json:"paused,omitempty"`
	// Last are the holders before the answer became unclear
	Last []Grant `json:"last,omitempty"`
}

// Signer is what stands behind an address with a right
type Signer struct {
	Kind        string   `json:"kind"`
	Threshold   *uint64  `json:"threshold,omitempty"`
	Owners      []string `json:"owners,omitempty"`
	Modules     []string `json:"modules,omitempty"`
	Delay       *uint64  `json:"delaySeconds,omitempty"`
	DelegatedTo string   `json:"delegatedTo,omitempty"`
	Code        string   `json:"code,omitempty"`    // the contract whose code it runs
	WasSafe     bool     `json:"wasSafe,omitempty"` // it no longer answers like a Safe
	Controllers []string `json:"controllers,omitempty"`
	// These lists were never read in full
	ControllersUnknown bool `json:"controllersUnknown,omitempty"`
	ModulesUnknown     bool `json:"modulesUnknown,omitempty"`
}

// Code is what the token or contract runs
type Code struct {
	Status         report.Status     `json:"status"`
	Pattern        string            `json:"pattern,omitempty"`
	Implementation string            `json:"implementation,omitempty"`
	Beacon         string            `json:"beacon,omitempty"`
	Linked         map[string]string `json:"linked,omitempty"` // address by getter
	// Hashes of the code at the address itself and at the implementation
	Hash               string `json:"hash,omitempty"`
	ImplementationHash string `json:"implementationHash,omitempty"`
	// Facets are the functions of each contract a diamond consists of
	Facets map[string]string `json:"facets,omitzero"`
	// Unread is true when the diamond gave no readable list of them
	Unread bool `json:"unread,omitempty"`
	// Runs are the contracts in the slots that the code of the proxy names
	Runs string `json:"runs,omitempty"`
	// Slots are contracts named in the storage of a proxy of an unknown design
	Slots map[string]string `json:"slots,omitzero"`
}

// Change is one difference
type Change struct {
	Upgrade       bool // about the right to upgrade
	Lost          bool // an answer that was known is not known now
	Cleared       bool // an answer that was not known is known now
	Back          bool // the same answer as before it was not known
	Subjects      []string
	Contract      string
	Before, After any
	Added         []Grant
	Removed       []Grant
	Summary       string
	Evidence      []report.Evidence
}

// Accounts lists the addresses a change is about
func (c Change) Accounts() []string {
	var list []string
	for _, g := range slices.Concat(c.Added, c.Removed) {
		list = append(list, g.Holder)
	}
	return list
}

// byNode tells an answer the node did not give from an answer the contract hides
func byNode(reason string) bool {
	return strings.Contains(reason, "the node did not give") || strings.Contains(reason, "the node returned no role events")
}

// fromEvents tells that the member was found through the event history
func fromEvents(g Grant) bool {
	return g.Mechanism == string(report.ByRole) || g.Mechanism == string(report.ByAgent) || g.Via == "isMinter(address)"
}

func unread(reason string) bool {
	return strings.Contains(reason, "could not be read") || strings.Contains(reason, "could not read")
}

// Rights turns the controls of a report into one entry for each function
func Rights(r *report.Report) map[string]Right {
	rights := map[string]Right{}
	gap := func(contract string) bool {
		return slices.ContainsFunc(r.Limitations, func(l string) bool { return byNode(l) && strings.Contains(l, contract) })
	}
	for _, c := range r.Controls {
		functions := c.Functions
		if len(functions) == 0 {
			if c.Action != report.Upgrade && c.Status != report.Undetermined {
				continue
			}
			functions = []string{""}
		}
		for _, f := range functions {
			key := string(c.Action) + "|" + c.Contract + "|" + f
			right, seen := rights[key]
			if !seen {
				right = Right{Action: string(c.Action), Contract: c.Contract, Status: c.Status, Reason: c.Reason}
			} else if c.Status == report.Undetermined {
				right.Status, right.Reason = c.Status, c.Reason
			}
			for _, h := range c.Holders {
				right.Grants = append(right.Grants, Grant{h.Address, string(c.Mechanism), c.Via})
			}
			if len(c.Holders) == 0 && c.Mechanism != "" && c.Status == report.Confirmed {
				right.Grants = append(right.Grants, Grant{"", string(c.Mechanism), c.Via})
			}
			slices.SortFunc(right.Grants, compareGrants)
			right.Grants = slices.Compact(right.Grants)
			// While a token is paused, test calls of other functions fail for everyone
			paused := r.Subject.Paused != nil && *r.Subject.Paused
			right.Gap, right.Paused = gap(c.Contract), paused
			right.Partial = right.Status == report.Undetermined && (paused || right.Gap || byNode(right.Reason))
			rights[key] = right
		}
	}
	return rights
}

func compareGrants(a, b Grant) int {
	return cmp.Or(cmp.Compare(a.Holder, b.Holder), cmp.Compare(a.Mechanism, b.Mechanism), cmp.Compare(a.Via, b.Via))
}

func without(a, b []Grant) []Grant {
	return slices.DeleteFunc(slices.Clone(a), func(g Grant) bool { return slices.Contains(b, g) })
}

// missing is the answer about a function the report does not name
func missing(key string, rights map[string]Right) Right {
	action, rest, _ := strings.Cut(key, "|")
	address, _, _ := strings.Cut(rest, "|")
	r := Right{Action: action, Contract: address, Status: report.NotFound}
	for k, other := range rights {
		if strings.HasPrefix(action, contract.UseRole) && other.Contract == address && other.Gap {
			// Most roles are known only from events
			return Right{Action: action, Contract: address, Status: report.Undetermined, Reason: "the node did not give the full event history", Partial: true, Gap: true}
		}
		if other.Action == action && strings.HasSuffix(k, "|") && other.Status == report.Undetermined && unread(other.Reason) {
			r.Status, r.Reason = report.Undetermined, other.Reason
		}
	}
	return r
}

// itself tells that the target is a Safe or timelock, which the report names as its own holder
func itself(action, address string, g Grant) bool {
	return action == string(contract.Control) && g.Holder == address
}

// otherSwitch tells that the report has the opposite function. It names only the one that can be
// called now: pause() of an active token and unpause() of a paused one.
func otherSwitch(key string, rights map[string]Right) bool {
	prefix, function, _ := cutLast(key)
	other := map[string]string{"pause()": "unpause()", "unpause()": "pause()"}[function]
	_, ok := rights[prefix+other]
	return other != "" && ok
}

func cutLast(key string) (prefix, function string, ok bool) {
	i := strings.LastIndex(key, "|")
	return key[:i+1], key[i+1:], i >= 0
}

// CompareRights returns the changes and what is known now. An answer the node failed to give
// keeps the earlier one.
func CompareRights(before, after map[string]Right) ([]Change, map[string]Right) {
	keys := slices.Collect(maps.Keys(before))
	for k := range after {
		if _, ok := before[k]; !ok {
			keys = append(keys, k)
		}
	}
	slices.Sort(keys)

	known := maps.Clone(after)
	for k, r := range before {
		if _, ok := after[k]; !ok && otherSwitch(k, after) {
			known[k] = r
		}
	}
	groups := map[string]*Change{}
	var order []string
	for _, k := range keys {
		_, function, _ := cutLast(k)
		b, ok := before[k]
		if !ok {
			b = missing(k, before)
		}
		a, ok := after[k]
		if !ok {
			a = missing(k, after)
		}
		if function == "" && b.Action != string(report.Upgrade) {
			continue // a general note, not a function
		}
		_, had := before[k]
		_, has := after[k]
		if !had && otherSwitch(k, before) || !has && otherSwitch(k, after) {
			continue
		}
		if !had && len(a.Grants) == 1 && itself(a.Action, a.Contract, a.Grants[0]) {
			continue // a Safe or timelock as the target itself: version 1.1.0 did not record it
		}
		fresh := b.Status == report.NotFound && len(a.Grants) == 0
		if a.Partial && !a.Paused && (fresh || b.Gap && b.Status == report.Confirmed) {
			a.Partial, a.Gap = false, a.Gap && !fresh // a gap that was there before does not explain this
			known[k] = a
		}
		if a.Gap && !b.Gap {
			// Without events the same holder can be found in another way
			a.Grants = slices.DeleteFunc(slices.Clone(a.Grants), func(g Grant) bool {
				return !slices.Contains(b.Grants, g) && slices.ContainsFunc(b.Grants, func(o Grant) bool { return o.Holder == g.Holder && fromEvents(o) })
			})
		}
		c := Change{Upgrade: b.Action == string(report.Upgrade), Contract: b.Contract, Added: without(a.Grants, b.Grants)}
		if b.Gap {
			c.Added = slices.DeleteFunc(c.Added, fromEvents)
		}
		switch {
		case a.Partial:
			if b.Partial {
				c.Added = nil // both lists are partial
			}
			merged := b
			merged.Grants = slices.Concat(b.Grants, without(a.Grants, b.Grants))
			slices.SortFunc(merged.Grants, compareGrants)
			if b.Status == report.NotFound {
				merged.Status, merged.Reason = a.Status, a.Reason
			}
			known[k] = merged
			if b.Status == report.NotFound && len(merged.Grants) == 0 {
				delete(known, k) // a new function: its holders are news once they are clear
			}
		case a.Status == report.Undetermined:
			c.Lost = b.Status != report.Undetermined
			unclear := a
			if unclear.Last = b.Last; b.Status == report.Confirmed {
				unclear.Last = b.Grants
			}
			known[k] = unclear
		case b.Partial:
			c.Added = nil
		case b.Status == report.Undetermined && len(b.Last) > 0:
			c.Added, c.Removed = otherHolders(c.Added, b.Last), otherHolders(b.Last, a.Grants)
			if a.Gap {
				c.Removed = slices.DeleteFunc(c.Removed, fromEvents)
			}
			c.Back = len(c.Added) == 0 && len(c.Removed) == 0
		case b.Status == report.Undetermined:
			c.Cleared = len(c.Added) > 0
		default:
			c.Removed = without(b.Grants, a.Grants)
			if b.Gap && !a.Gap {
				// With events the same holder can be found in another way
				c.Removed = slices.DeleteFunc(c.Removed, func(g Grant) bool {
					return slices.ContainsFunc(a.Grants, func(o Grant) bool { return o.Holder == g.Holder && fromEvents(o) })
				})
			}
			if a.Gap {
				kept := slices.DeleteFunc(slices.Clone(c.Removed), func(g Grant) bool { return !fromEvents(g) })
				c.Removed = slices.DeleteFunc(c.Removed, fromEvents)
				merged := a
				merged.Grants, merged.Gap = slices.Concat(a.Grants, kept), b.Gap
				slices.SortFunc(merged.Grants, compareGrants)
				known[k] = merged
			}
		}
		if len(c.Added) == 0 && len(c.Removed) == 0 && !c.Lost && !c.Back {
			continue
		}
		c.Before, c.After = view(b), view(a)
		id := fmt.Sprint(c.Upgrade, c.Lost, c.Cleared, c.Back, c.Contract, c.Added, c.Removed, b.Status, b.Grants, a.Status, a.Grants)
		if groups[id] == nil {
			groups[id] = &c
			order = append(order, id)
		}
		if g := groups[id]; !slices.Contains(g.Subjects, b.Action) {
			g.Subjects = append(g.Subjects, b.Action)
		}
	}
	var list []Change
	for _, id := range order {
		c := *groups[id]
		c.Summary = c.describe()
		list = append(list, c)
	}
	return list, known
}

func view(r Right) map[string]any {
	grants := r.Grants
	if grants == nil {
		grants = []Grant{}
	}
	v := map[string]any{"status": r.Status, "grants": grants}
	if r.Reason != "" {
		v["reason"] = r.Reason
	}
	return v
}

func (g Grant) String() string {
	who := g.Holder
	switch {
	case g.Mechanism == string(report.ByAnyone):
		return "anyone"
	case g.Mechanism == string(report.BySelf):
		return "holders for their own tokens"
	case who == "":
		who = "nobody"
	case who == "0x0000000000000000000000000000000000000000":
		who = "nobody (renounced)"
	}
	if g.Via != "" {
		who += " (" + g.Via + ")"
	}
	return who
}

func names(list []Grant) string {
	var s []string
	for _, g := range list {
		s = append(s, g.String())
	}
	return strings.Join(s, ", ")
}

func (c Change) describe() string {
	list := slices.Clone(c.Subjects)
	for i, s := range list {
		if slices.Contains(report.Actions, report.Action(s)) {
			list[i] = strings.ReplaceAll(s, "_", " ")
		}
	}
	subjects := strings.Join(list, ", ")
	if c.Back {
		return "It is clear again who has rights to " + subjects + ": the same addresses as before."
	}
	if c.Cleared {
		return "It is now clear who has rights to " + subjects + ": " + names(c.Added) + ". Before, the tool could not tell, so this may not be a change."
	}
	if b, _ := c.Before.(map[string]any); c.Lost && len(c.Added) == 0 && b["status"] == report.NotFound {
		return "There is a new function to " + subjects + ", and it is not clear who can call it."
	}
	if len(c.Added) == 0 && slices.ContainsFunc(c.Removed, func(g Grant) bool { return itself(subjects, c.Contract, g) }) {
		return "The contract was a Safe, another wallet with several owners or a timelock, and no longer answers like one. Its code may have been replaced."
	}
	parts := []string{"Rights to " + subjects + " changed."}
	if len(c.Added) > 0 {
		parts = append(parts, "New: "+names(c.Added)+".")
	}
	if len(c.Removed) > 0 {
		parts = append(parts, "Gone: "+names(c.Removed)+".")
	}
	if c.Lost {
		parts = append(parts, "It is no longer clear who has them.")
	}
	return strings.Join(parts, " ")
}

func otherHolders(list, than []Grant) []Grant {
	return slices.DeleteFunc(slices.Clone(list), func(g Grant) bool {
		return slices.ContainsFunc(than, func(o Grant) bool { return o.Holder == g.Holder })
	})
}

// Signers lists every address behind the rights. Owners are read separately because a report has
// only their number. runs names the contract whose code an address uses.
func Signers(r *report.Report, owners func(address string) []string, runs func(address, kind string) string) map[string]Signer {
	found := map[string]Signer{}
	var walk func(h report.Holder)
	walk = func(h report.Holder) {
		s := Signer{Kind: string(h.Kind), Threshold: h.Threshold, Modules: short(h.Modules), Delay: h.DelaySeconds, DelegatedTo: h.DelegatedTo}
		for _, c := range h.Controllers {
			s.Controllers = append(s.Controllers, c.Address)
			walk(c)
		}
		slices.Sort(s.Controllers)
		if old, ok := found[h.Address]; ok && len(old.Controllers) >= len(s.Controllers) {
			return // the same address deeper in a tree can be shown without controllers
		}
		if h.Owners != nil {
			s.Owners = short(owners(h.Address))
		}
		if h.Kind != report.EOA {
			s.Code = runs(h.Address, s.Kind)
		}
		s.ControllersUnknown, s.ModulesUnknown = incomplete(r, h.Address)
		found[h.Address] = s
	}
	for _, c := range r.Controls {
		for _, h := range c.Holders {
			if h.Kind != report.Renounced {
				walk(h)
			}
		}
	}
	return found
}

const maxList = 200

// short sorts a list and replaces the end of a very long one with its hash
func short(list []string) []string {
	list = slices.Sorted(slices.Values(list))
	if len(list) <= maxList {
		return list
	}
	sum := sha256.Sum256([]byte(strings.Join(list, ",")))
	return append(slices.Clone(list[:maxList]), fmt.Sprintf("%d more, all together sha256:%x", len(list)-maxList, sum))
}

// incomplete tells that the report could not list everything behind an address
func incomplete(r *report.Report, address string) (controllers, modules bool) {
	for _, l := range r.Limitations {
		about := strings.Contains(l, address)
		controllers = controllers || about && (byNode(l) || strings.Contains(l, "longer than the tool follows")) || strings.Contains(l, "without their controllers")
		modules = modules || about && strings.Contains(l, "modules")
	}
	return controllers, modules
}

// CompareSigners returns the changes behind addresses that kept their rights
func CompareSigners(before, after map[string]Signer, r *report.Report) ([]Change, map[string]Signer) {
	known := maps.Clone(after)
	for _, right := range Rights(r) {
		if right.Partial || right.Gap {
			// The report can miss holders that still have their rights
			known = maps.Clone(before)
			maps.Copy(known, after)
			break
		}
	}
	var list []Change
	for _, address := range slices.Sorted(maps.Keys(after)) {
		b, ok := before[address]
		if !ok {
			continue
		}
		a := after[address]
		noControllers, noModules := incomplete(r, address)
		// The first full list is a baseline, not a change
		if noControllers {
			a.Controllers, a.ControllersUnknown = b.Controllers, b.ControllersUnknown
		} else if b.ControllersUnknown {
			b.Controllers = a.Controllers
		}
		if noModules {
			a.Modules, a.ModulesUnknown = b.Modules, b.ModulesUnknown
		} else if b.ModulesUnknown {
			b.Modules = a.Modules
		}
		if len(a.Owners) == 0 && a.Kind == b.Kind {
			a.Owners = b.Owners
		}
		known[address] = a
		var parts []string
		field := func(name string, x, y any) {
			if fmt.Sprint(x) != fmt.Sprint(y) {
				parts = append(parts, fmt.Sprintf("%s: %v, was %v", name, y, x))
			}
		}
		number := func(n *uint64) string {
			if n == nil {
				return "none"
			}
			return fmt.Sprint(*n)
		}
		text := func(s string) string { return cmp.Or(s, "none") }
		field("type", b.Kind, a.Kind)
		field("threshold", number(b.Threshold), number(a.Threshold))
		field("delay in seconds", number(b.Delay), number(a.Delay))
		field("runs code of", text(b.DelegatedTo), text(a.DelegatedTo))
		if b.Code != "" { // version 1.1.0 did not record it
			field("runs code of", b.Code, text(a.Code))
		}
		for _, f := range []struct {
			name string
			x, y []string
		}{{"owners", b.Owners, a.Owners}, {"modules", b.Modules, a.Modules}, {"controllers", b.Controllers, a.Controllers}} {
			var changes []string
			for _, v := range f.y {
				if !slices.Contains(f.x, v) {
					changes = append(changes, "added "+v)
				}
			}
			for _, v := range f.x {
				if !slices.Contains(f.y, v) {
					changes = append(changes, "removed "+v)
				}
			}
			if len(changes) > 0 {
				parts = append(parts, f.name+": "+strings.Join(changes, ", "))
			}
		}
		if len(parts) > 0 {
			list = append(list, Change{Subjects: []string{address}, Contract: address, Before: b, After: a,
				Summary: "Control of " + address + ", an address with rights, changed. " + strings.Join(parts, "; ") + "."})
		}
	}
	return list, known
}

// CodeOf reads the proxy and the contracts the token depends on
func CodeOf(r *report.Report) Code {
	c := Code{Status: r.Upgradeability.Status, Pattern: r.Upgradeability.Pattern, Implementation: r.Upgradeability.Implementation,
		Beacon: r.Upgradeability.Beacon, Linked: map[string]string{}}
	for _, d := range r.Dependencies {
		c.Linked[d.Via] = d.Address
	}
	return c
}

// CompareCode returns changes of the implementation and of linked contracts. A link that is gone
// stays in after with an empty address.
func CompareCode(before, after Code) []Change {
	var list []Change
	b, a := before, after
	for _, c := range []*Code{&b, &a} {
		c.Linked, c.Facets, c.Slots, c.Hash, c.ImplementationHash, c.Runs, c.Unread = nil, nil, nil, "", "", "", false
	}
	if fmt.Sprint(b) != fmt.Sprint(a) {
		c := Change{Before: b, After: a, Summary: "The code changed."}
		switch {
		case a.Implementation != b.Implementation && a.Implementation != "":
			c.Summary = "The code was upgraded to " + a.Implementation + "; before, it was " + cmp.Or(b.Implementation, "no known implementation") + "."
		case a.Status == report.Undetermined:
			c.Lost, c.Summary = true, "It is no longer clear whether the code can be upgraded."
		}
		list = append(list, c)
	}
	replaced := func(x, y, where string) {
		if x != "" && x != y {
			list = append(list, Change{Before: map[string]string{"codeHash": x}, After: map[string]string{"codeHash": y}, Summary: "The code at " + where + " was replaced, although the address is the same."})
		}
	}
	replaced(before.Hash, after.Hash, "the address of the contract itself")
	if before.Implementation == after.Implementation {
		replaced(before.ImplementationHash, after.ImplementationHash, "the implementation "+after.Implementation)
	}
	if x, y := strings.Split(before.Runs, ", "), strings.Split(after.Runs, ", "); before.Runs != "" && slices.ContainsFunc(y, func(a string) bool {
		return a != "" && a != after.Implementation && a != after.Beacon && !slices.Contains(x, a)
	}) {
		list = append(list, Change{Before: map[string]string{"runs": before.Runs}, After: map[string]string{"runs": after.Runs},
			Summary: "The code was replaced: the contract now runs code of " + after.Runs + ", before " + before.Runs + "."})
	}
	if text := compareFacets(before.Facets, after.Facets); text != "" {
		list = append(list, Change{Before: before.Facets, After: after.Facets, Summary: "Parts of the code were replaced. " + text})
	}
	if before.Slots != nil && after.Slots != nil {
		for _, slot := range union(before.Slots, after.Slots) {
			if x, y := before.Slots[slot], after.Slots[slot]; x != y {
				list = append(list, Change{Before: map[string]string{slot: x}, After: map[string]string{slot: y}, Summary: "The code may have been replaced: storage slot " + cmp.Or(strings.TrimLeft(strings.TrimPrefix(slot, "0x"), "0"), "0") +
					" now names the contract " + cmp.Or(y, "none") + ", before " + cmp.Or(x, "none") + ". The contract runs code of another one in a way the tool does not know."})
			}
		}
	}
	for via := range before.Linked {
		if after.Linked[via] == "" {
			after.Linked[via] = ""
		}
	}
	for _, via := range slices.Sorted(maps.Keys(after.Linked)) {
		if old, ok := before.Linked[via]; ok && old != after.Linked[via] {
			list = append(list, Change{Subjects: []string{via}, Before: map[string]string{via: old}, After: map[string]string{via: after.Linked[via]},
				Summary: "A contract the token depends on changed: " + via + " is " + cmp.Or(after.Linked[via], "not set") + ", was " + cmp.Or(old, "not set") + "."})
		}
	}
	return list
}

func union(a, b map[string]string) []string {
	both := maps.Clone(a)
	maps.Copy(both, b)
	return slices.Sorted(maps.Keys(both))
}

// compareFacets names the functions that run other code. Without an earlier list there is nothing to compare.
func compareFacets(before, after map[string]string) string {
	if before == nil || after == nil {
		return ""
	}
	owners := func(facets map[string]string) map[string]string {
		m := map[string]string{}
		for facet, functions := range facets {
			for _, f := range strings.Fields(functions) {
				m[f] = facet
			}
		}
		return m
	}
	x, y := owners(before), owners(after)
	groups := map[[2]string][]string{}
	for _, f := range union(x, y) {
		if x[f] != y[f] {
			key := [2]string{x[f], y[f]}
			groups[key] = append(groups[key], "0x"+f)
		}
	}
	var parts []string
	for key, functions := range groups {
		n := len(functions)
		if n > 5 {
			functions = append(functions[:5], fmt.Sprintf("%d more", n-5))
		}
		text := "Functions " + strings.Join(functions, ", ")
		switch {
		case key[0] == "":
			text = "New functions " + strings.Join(functions, ", ") + " run code of " + key[1]
		case key[1] == "":
			text += " of " + key[0] + " were removed"
		default:
			text += " now run code of " + key[1] + ", before " + key[0]
		}
		parts = append(parts, text+".")
	}
	slices.Sort(parts)
	if n := len(parts); n > 8 {
		parts = append(parts[:8], fmt.Sprintf("%d more changes.", n-8))
	}
	return strings.Join(parts, " ")
}
