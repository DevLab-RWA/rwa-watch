package rules

import (
	"fmt"
	"maps"
	"math/big"
	"regexp"
	"slices"
	"strconv"
	"time"

	"github.com/devlab-rwa/rwa-inspect/pkg/collect"
	"github.com/devlab-rwa/rwa-inspect/pkg/report"
	"github.com/devlab-rwa/rwa-watch/pkg/adapter"
	"github.com/devlab-rwa/rwa-watch/pkg/config"
	"github.com/devlab-rwa/rwa-watch/pkg/event"
	"github.com/ethereum/go-ethereum/common"
)

func (r *run) now() time.Time { return time.Unix(int64(r.Head.Time), 0).UTC() }

// oracle is the feed from the settings or the first one the report found
func (r *run) oracle(name string) (common.Address, bool) {
	if name != "" {
		return common.HexToAddress(name), true
	}
	for _, d := range r.Report.Dependencies {
		if d.Kind == "oracle" {
			return common.HexToAddress(d.Address), true
		}
	}
	return common.Address{}, false
}

func (r *run) oracleStale(c config.Params) {
	feed, ok := r.oracle(c.Feed)
	if !ok {
		r.note(config.OracleStale, "no price feed was found; name it with feed")
		return
	}
	age := time.Duration(c.MaxAge)
	if age == 0 && !c.Days.Publishes() {
		for _, d := range r.Report.Dependencies {
			if d.Kind != "price_strategy" {
				continue
			}
			if n, ok := collect.AsUint64(r.Reader.Call(common.HexToAddress(d.Address), "maxAge()").Output); ok && n > 0 && n < 1<<31 {
				age = time.Duration(n) * time.Second
			}
		}
		if age == 0 {
			r.note(config.OracleStale, "set maxAge: the token does not say how old a price can be")
			return
		}
	}
	p, ok := r.feed(feed)
	if !ok || p.at > r.Head.Time && p.at-r.Head.Time > 3600 { // a time in the future would never be stale
		r.broken(config.OracleStale, feed, p)
		return
	}
	var due time.Time
	updated := time.Unix(int64(min(p.at, r.Head.Time)), 0)
	if c.Days.Publishes() {
		due = c.Days.NextPublication(updated).Add(time.Duration(c.Grace))
	} else {
		due = c.Days.After(updated, age)
	}
	var active []finding
	if r.now().After(due) {
		active = append(active, finding{key: fmt.Sprint(feed.Hex(), p.at), severity: event.Medium, evidence: p.evidence,
			after:   map[string]any{"updatedAt": stamp(p.at), "expectedBy": stamp(uint64(due.Unix())), "price": p.String()},
			summary: fmt.Sprintf("The price from %s is out of date: last update %s, the next one was expected by %s.", feed.Hex(), stamp(p.at), stamp(uint64(due.Unix())))})
	}
	r.conditions(config.OracleStale, active)
}

func (r *run) oracleDeviation(c config.Params) {
	feed, ok := r.oracle(c.Feed)
	if !ok {
		r.note(config.OracleDeviation, "no price feed was found; name it with feed")
		return
	}
	second := common.HexToAddress(c.SecondFeed)
	p, ok := r.feed(feed)
	if !ok {
		r.broken(config.OracleDeviation, feed, p)
		return
	}
	q, ok := r.feed(second)
	if !ok {
		r.broken(config.OracleDeviation, second, q)
		return
	}
	// |a - b| / b > limit, in whole numbers
	a, b := scaled(p.answer, q.decimals), scaled(q.answer, p.decimals)
	gap := new(big.Int).Abs(new(big.Int).Sub(a, b))
	var active []finding
	if new(big.Int).Mul(gap, big.NewInt(10_000)).Cmp(new(big.Int).Mul(b, new(big.Int).SetUint64(c.MaxDeviationBps))) > 0 {
		percent := new(big.Rat).SetFrac(new(big.Int).Mul(gap, big.NewInt(100)), b).FloatString(2)
		active = append(active, finding{key: "apart", severity: event.High, evidence: slices.Concat(p.evidence, q.evidence),
			after:   map[string]any{"price": p.String(), "secondPrice": q.String(), "deviationPercent": percent},
			summary: fmt.Sprintf("The price %s from %s differs by %s%% from %s, given by %s.", p, feed.Hex(), percent, q, second.Hex())})
	}
	r.conditions(config.OracleDeviation, active)
}

var isoDuration = regexp.MustCompile(`^P(?:(\d+)Y)?(?:(\d+)M)?(?:(\d+)W)?(?:(\d+)D)?(?:T(?:(\d+)H)?(?:(\d+)M)?(?:(\d+)S)?)?$`)

// addDuration adds an ISO 8601 duration to t
func addDuration(t time.Time, s string) (time.Time, bool) {
	m := isoDuration.FindStringSubmatch(s)
	if m == nil {
		return t, false
	}
	var n [7]int
	for i := range n {
		if m[i+1] != "" {
			v, err := strconv.Atoi(m[i+1])
			if err != nil || v > 1_000_000 {
				return t, false
			}
			n[i] = v
		}
	}
	return t.AddDate(n[0], n[1], 7*n[2]+n[3]).Add(time.Duration(n[4])*time.Hour + time.Duration(n[5])*time.Minute + time.Duration(n[6])*time.Second), true
}

const maxRequests = 2000 // redemption requests followed at a time

func (r *run) redemptionSLA(c config.Params) {
	source := r.token.Redemptions
	if source == nil {
		r.note(config.RedemptionSLA, "applies only to DevLab platform tokens")
		return
	}
	term := r.Target.Settlement
	due := func(created uint64) (time.Time, bool) {
		t := time.Unix(int64(min(created, 1<<40)), 0).UTC()
		switch {
		case term == nil:
			return t.Add(time.Duration(min(source.Timeout, 1<<32)) * time.Second), true
		case term.BusinessDays:
			end, ok := addDuration(time.Time{}, term.Duration)
			days := int(end.Sub(time.Time{}) / (24 * time.Hour))
			return c.Days.EndOfWorkday(t, min(days, 3650)), ok
		}
		return addDuration(t, term.Duration)
	}
	basis := "the disclosure"
	if term == nil {
		if source.Timeout == 0 {
			r.note(config.RedemptionSLA, "neither a disclosure nor the contract gives a term")
			return
		}
		basis = "the contract, because no disclosure with a term is set"
		r.note(config.RedemptionSLA, "the term is taken from %s", basis)
	}
	next, ok := source.Next()
	if !ok {
		r.note(config.RedemptionSLA, "the requests of %s could not be read", source.Contract.Hex())
		return
	}
	m := r.Memory.Redemptions
	if m == nil {
		m = &Redemptions{}
		r.Memory.Redemptions = m
	}
	ids := m.Open
	for ; m.Next < next && len(ids) < maxRequests; m.Next++ {
		ids = append(ids, m.Next)
	}
	if m.Next < next {
		r.note(config.RedemptionSLA, "%d requests are not read yet; the rule follows up to %d waiting ones", next-m.Next, maxRequests)
	}
	var open []uint64
	var active []finding
	for _, id := range ids {
		q, ok := source.Get(id)
		if !ok {
			open = append(open, id) // asked again next time
			continue
		}
		if !q.Waiting {
			continue
		}
		open = append(open, id)
		end, ok := due(q.CreatedAt)
		if ok && r.now().After(end) {
			active = append(active, finding{key: fmt.Sprint(id), severity: event.Medium,
				after: map[string]any{"id": id, "beneficiary": q.Beneficiary.Hex(), "amount": q.Amount.String(), "createdAt": stamp(q.CreatedAt), "dueAt": stamp(uint64(end.Unix()))},
				summary: fmt.Sprintf("Redemption request %d of %s by %s has waited since %s. It was due by %s, by the term from %s.",
					id, r.amount(q.Amount), q.Beneficiary.Hex(), stamp(q.CreatedAt), stamp(uint64(end.Unix())), basis),
				evidence: []report.Evidence{r.Reader.Call(source.Contract, "getRedemption(uint256)", id).Evidence}})
		}
	}
	m.Open = open
	r.conditions(config.RedemptionSLA, active)
}

func (r *run) allowlistFreshness(c config.Params) {
	source := r.token.Allowlist
	if source == nil {
		r.note(config.AllowlistFreshness, "applies only to DevLab platform tokens")
		return
	}
	apply := func(l collect.Log) {
		if account, entry, ok := source.Decode(l); ok {
			r.Memory.Allowlist.Entries[account.Hex()] = entry
			r.Memory.Allowlist.Changed = l.Block
		}
	}
	if r.Memory.Allowlist == nil {
		history, ok := r.Reader.Logs(source.Registry, source.Changed)
		if !ok {
			r.note(config.AllowlistFreshness, "off: the node did not give the full event history of the registry")
			return
		}
		r.Memory.Allowlist = &Allowlist{Registry: source.Registry.Hex(), Entries: map[string]adapter.Entry{}}
		for _, l := range history {
			apply(l)
		}
	} else {
		for _, l := range r.logs {
			if l.account == source.Registry && l.is(source.Changed) {
				apply(l.Log)
			}
		}
	}
	m := r.Memory.Allowlist
	if m.Entries == nil {
		m.Entries = map[string]adapter.Entry{}
	}
	var active []finding
	for _, account := range slices.Sorted(maps.Keys(m.Entries)) {
		e := m.Entries[account]
		if !e.Allowed || e.Until == 0 || e.Until >= r.Head.Time {
			continue
		}
		balance := r.Reader.Call(r.address, "balanceOf(address)", common.HexToAddress(account))
		if n, ok := collect.AsUint(balance.Output); ok && n.Sign() > 0 {
			active = append(active, finding{key: fmt.Sprint(account, e.Until), severity: event.Medium, evidence: []report.Evidence{balance.Evidence},
				after:   map[string]any{"account": account, "validUntil": stamp(e.Until), "balance": n.String()},
				summary: fmt.Sprintf("The approval of %s ended on %s, and it still holds %s.", account, stamp(e.Until), r.amount(n))})
		}
	}
	if c.MaxQuiet != 0 && m.Changed != 0 {
		h, err := r.header(m.Changed)
		if err != nil {
			r.err = err
			return
		}
		if end := time.Unix(int64(h.Time), 0).Add(time.Duration(c.MaxQuiet)); r.now().After(end) {
			active = append(active, finding{key: fmt.Sprint("quiet", m.Changed), severity: event.Info, after: map[string]any{"changedAt": stamp(h.Time)},
				summary: "The registry of approved holders has not changed since " + stamp(h.Time) + "."})
		}
	}
	r.conditions(config.AllowlistFreshness, active)
}

// shortLink replaces the end of a very long link with its hash
func shortLink(uri string) string {
	if len(uri) <= 2048 {
		return uri
	}
	return event.Clean(uri, 200) + " " + hash([]byte(uri))
}

func (r *run) disclosureChange(c config.Params) {
	d := r.Report.Disclosure
	var steps []found
	for _, l := range r.logs {
		if l.account == r.address && l.is(disclosureSet) {
			steps = append(steps, l)
		}
	}
	defer func() {
		for _, l := range steps {
			uri, ok := collect.AsString(l.Data)
			if uri = shortLink(uri); !ok {
				uri = "an address that could not be read"
			}
			r.emit(finding{rule: config.DisclosureChange, severity: event.Medium, log: &l, after: map[string]any{"uri": uri},
				summary: "The disclosure link of the token was set to " + event.Clean(uri, 300) + "."})
		}
	}()
	if d.Status == report.Undetermined {
		return
	}
	now, before := Document{URI: shortLink(d.URI)}, r.Memory.Disclosure
	steps = slices.DeleteFunc(steps, func(l found) bool {
		uri, _ := collect.AsString(l.Data)
		return r.late(l) && shortLink(uri) == now.URI
	})
	if n := len(steps); n > 0 && (before == nil || before.URI != now.URI) {
		steps = steps[:n-1] // the comparison below reports the last one
	}
	if c.Fetch && d.URI != "" && now.URI == d.URI {
		raw, err := r.Fetch(r.ctx, d.URI)
		if err != nil {
			r.note(config.DisclosureChange, "the document could not be downloaded: %v", err)
			if before != nil && before.URI == now.URI {
				now.Hash = before.Hash
			}
		} else {
			now.Hash = hash(raw)
		}
	}
	r.Memory.Disclosure = &now
	if before == nil || before.URI == now.URI && (before.Hash == now.Hash || before.Hash == "" || now.Hash == "") {
		return
	}
	show := func(s string) string {
		if s == "" {
			return "nothing"
		}
		return event.Clean(s, 300)
	}
	text := "The disclosure link of the token is now " + show(now.URI) + ", was " + show(before.URI) + "."
	if before.URI == now.URI {
		text = "The document at the disclosure link changed: " + now.Hash + ", was " + before.Hash + "."
	}
	r.emit(finding{rule: config.DisclosureChange, key: fmt.Sprint(*before, now), severity: event.Medium, summary: text,
		before: asMap(before), after: asMap(now), evidence: d.Evidence})
}
