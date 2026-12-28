// Package config reads the settings file
package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/devlab-rwa/rwa-disclosure/pkg/disclosure"
	"github.com/devlab-rwa/rwa-watch/pkg/calendar"
	"github.com/ethereum/go-ethereum/common"
	"go.yaml.in/yaml/v3"
)

// Rule names
const (
	RoleChange         = "role-change"
	SignerChange       = "signer-change"
	Upgrade            = "upgrade"
	Enforcement        = "enforcement"
	AuditorChange      = "auditor-change"
	SupplyAttestation  = "supply-attestation"
	SupplyReserve      = "supply-reserve"
	OracleStale        = "oracle-stale"
	OracleDeviation    = "oracle-deviation"
	RedemptionSLA      = "redemption-sla"
	AllowlistFreshness = "allowlist-freshness"
	DisclosureChange   = "disclosure-change"
)

// Types of a target
const (
	Token    = "token"
	Contract = "contract" // any other contract, for example a vault or a list of roles
)

// Rules lists every rule in the order it runs, with the settings it accepts
var Rules = []struct {
	Name     string
	Default  bool // on without being named in the file
	Params   []string
	Contract bool // works for contracts that are not tokens
}{
	{RoleChange, true, nil, true},
	{SignerChange, true, nil, true},
	{Upgrade, true, nil, true},
	{Enforcement, true, nil, false},
	{AuditorChange, true, nil, false},
	{SupplyAttestation, true, nil, false},
	{SupplyReserve, false, []string{"reserveFeed"}, false},
	{OracleStale, false, []string{"feed", "calendar", "maxAge", "grace"}, false},
	{OracleDeviation, false, []string{"feed", "secondFeed", "maxDeviationBps"}, false},
	{RedemptionSLA, true, []string{"calendar"}, false},
	{AllowlistFreshness, true, []string{"maxQuiet"}, false},
	{DisclosureChange, true, []string{"fetch"}, false},
}

// Duration is written as 90s, 10m, 24h or 5d
type Duration time.Duration

const maxDuration = 3650 * 24 * time.Hour

func (d *Duration) UnmarshalYAML(n *yaml.Node) error {
	v, err := time.ParseDuration(n.Value)
	if days, ok := strings.CutSuffix(n.Value, "d"); ok {
		var count uint64
		count, err = strconv.ParseUint(days, 10, 16)
		v = time.Duration(count) * 24 * time.Hour
	}
	if err != nil || v <= 0 || v > maxDuration {
		return fmt.Errorf("line %d: %q is not a duration such as 10m, 24h or 5d", n.Line, n.Value)
	}
	*d = Duration(v)
	return nil
}

// Params are the settings of one rule
type Params struct {
	Feed            string   `yaml:"feed"`
	SecondFeed      string   `yaml:"secondFeed"`
	ReserveFeed     string   `yaml:"reserveFeed"`
	MaxDeviationBps uint64   `yaml:"maxDeviationBps"`
	Calendar        string   `yaml:"calendar"`
	MaxAge          Duration `yaml:"maxAge"`
	Grace           Duration `yaml:"grace"`
	MaxQuiet        Duration `yaml:"maxQuiet"`
	Fetch           bool     `yaml:"fetch"`

	Days *calendar.Calendar `yaml:"-"`
}

// Recipient gets the events of a target
type Recipient struct {
	Type   string `yaml:"type"`
	Format string `yaml:"format"` // of stdout: text or json
	URL    string `yaml:"url"`
	Token  string `yaml:"token"`
	Chat   string `yaml:"chat"`
	Secret string `yaml:"secret"`
}

// Target is one token or other contract to watch
type Target struct {
	Name          string               `yaml:"name"`
	Type          string               `yaml:"type"`
	ChainID       uint64               `yaml:"chainId"`
	Address       string               `yaml:"address"`
	RPC           string               `yaml:"rpc"`
	Interval      Duration             `yaml:"interval"`
	Poll          Duration             `yaml:"poll"`
	Confirmations string               `yaml:"confirmations"`
	Disclosure    string               `yaml:"disclosure"`
	Notify        []string             `yaml:"notify"`
	RuleNodes     map[string]yaml.Node `yaml:"rules"`

	Rules      map[string]Params `yaml:"-"`
	Settlement *Settlement       `yaml:"-"`
	Token      common.Address    `yaml:"-"`
	Depth      *uint64           `yaml:"-"` // nil means the finalized block
}

// Settlement is the redemption term from a disclosure document
type Settlement struct {
	Duration     string
	BusinessDays bool
}

// Config is a checked settings file
type Config struct {
	State      string               `yaml:"state"`
	Metrics    string               `yaml:"metrics"`
	Recipients map[string]Recipient `yaml:"recipients"`
	Calendars  map[string]string    `yaml:"calendars"`
	Targets    []Target             `yaml:"targets"`
}

type loader struct {
	root   *yaml.Node
	dir    string
	getenv func(string) (string, bool)
	errs   []error
}

// Load reads and checks a file. Every problem is reported with its line.
func Load(path string, getenv func(string) (string, bool)) (*Config, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var root yaml.Node
	if err := yaml.Unmarshal(raw, &root); err != nil {
		return nil, err
	}
	var c Config
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	if err := dec.Decode(&c); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, errors.New("the file is empty")
		}
		return nil, err
	}
	if err := dec.Decode(new(yaml.Node)); !errors.Is(err, io.EOF) {
		return nil, errors.New("the file has more than one YAML document")
	}
	l := &loader{root: &root, dir: filepath.Dir(path), getenv: getenv}
	l.check(&c)
	return &c, errors.Join(l.errs...)
}

// line finds the line of a key; a missing key gives the line of its parent
func (l *loader) line(path ...any) int {
	n := l.root
	if n.Kind == yaml.DocumentNode {
		n = n.Content[0]
	}
	for _, p := range path {
		found := n
		switch p := p.(type) {
		case int:
			if n.Kind == yaml.SequenceNode && p < len(n.Content) {
				found = n.Content[p]
			}
		case string:
			for i := 0; n.Kind == yaml.MappingNode && i+1 < len(n.Content); i += 2 {
				if n.Content[i].Value == p {
					found = n.Content[i+1]
				}
			}
		}
		if found == n {
			break
		}
		n = found
	}
	return n.Line
}

func (l *loader) fail(path []any, format string, args ...any) {
	l.errs = append(l.errs, fmt.Errorf("line %d: %s", l.line(path...), fmt.Sprintf(format, args...)))
}

func at(path []any, more ...any) []any { return append(slices.Clone(path), more...) }

var variable = regexp.MustCompile(`\$\{([A-Za-z_][A-Za-z0-9_]*)\}`)

// expand puts environment variables in place of ${NAME}
func (l *loader) expand(s *string, path []any) bool {
	ok := true
	*s = variable.ReplaceAllStringFunc(*s, func(m string) string {
		name := m[2 : len(m)-1]
		v, set := l.getenv(name)
		if !set || v == "" {
			l.fail(path, "the environment variable %s is not set", name)
			ok = false
		}
		return strings.TrimSpace(v)
	})
	return ok
}

func (l *loader) file(name string) string {
	if filepath.IsAbs(name) {
		return name
	}
	return filepath.Join(l.dir, name)
}

func (l *loader) check(c *Config) {
	if c.State == "" {
		c.State = "rwa-watch.db"
	}
	c.State = l.file(c.State)
	for _, name := range slices.Sorted(maps.Keys(c.Recipients)) {
		r := c.Recipients[name]
		l.recipient(&r, []any{"recipients", name})
		c.Recipients[name] = r
	}
	if c.Recipients == nil {
		c.Recipients = map[string]Recipient{}
	}
	if _, ok := c.Recipients["stdout"]; !ok {
		c.Recipients["stdout"] = Recipient{Type: "stdout", Format: "text"}
	}
	calendars := map[string]*calendar.Calendar{}
	for _, name := range slices.Sorted(maps.Keys(c.Calendars)) {
		raw, err := os.ReadFile(l.file(c.Calendars[name]))
		if err == nil {
			calendars[name], err = calendar.Parse(raw)
		}
		if err != nil {
			l.fail([]any{"calendars", name}, "calendar %s: %v", name, err)
		}
	}
	if len(c.Targets) == 0 {
		l.fail([]any{"targets"}, "targets needs at least one token or contract")
	}
	seen := map[string]bool{}
	for i := range c.Targets {
		t := &c.Targets[i]
		l.target(t, c, calendars, []any{"targets", i})
		if seen[t.Name] {
			l.fail([]any{"targets", i, "name"}, "the name %q is used twice", t.Name)
		}
		seen[t.Name] = true
	}
}

func webURL(s string) bool {
	u, err := url.Parse(s)
	return err == nil && (u.Scheme == "https" || u.Scheme == "http") && u.Host != ""
}

func (l *loader) recipient(r *Recipient, path []any) {
	fields := []struct {
		name  string
		value *string
	}{{"format", &r.Format}, {"url", &r.URL}, {"token", &r.Token}, {"chat", &r.Chat}, {"secret", &r.Secret}}
	need := map[string][]string{"stdout": nil, "slack": {"url"}, "telegram": {"token", "chat"}, "webhook": {"url", "secret"}}
	want, ok := need[r.Type]
	if !ok {
		l.fail(at(path, "type"), "type must be stdout, slack, telegram or webhook")
		return
	}
	for _, f := range fields {
		p, used := at(path, f.name), slices.Contains(want, f.name) || f.name == "format" && r.Type == "stdout"
		switch {
		case *f.value != "" && !used:
			l.fail(p, "%s has no setting %s", r.Type, f.name)
		case f.name == "format":
		case *f.value == "" && used:
			l.fail(p, "%s needs %s", r.Type, f.name)
		case used:
			secret := f.name == "token" || f.name == "secret" || r.Type == "slack"
			if secret && !variable.MatchString(*f.value) {
				l.fail(p, "keep %s out of the file: write ${NAME} and set the environment variable NAME", f.name)
			} else if l.expand(f.value, p) && f.name == "url" && !webURL(*f.value) {
				l.fail(p, "url must start with https:// or http://")
			}
		}
	}
	if r.Type == "slack" && r.URL != "" && webURL(r.URL) && !strings.HasPrefix(r.URL, "https://") {
		l.fail(at(path, "url"), "the Slack url must start with https://")
	}
	if r.Format == "" {
		r.Format = "text"
	} else if r.Format != "text" && r.Format != "json" {
		l.fail(at(path, "format"), "format must be text or json")
	}
}

func (l *loader) address(s string, path []any) common.Address {
	a, err := disclosure.ParseAddress(s)
	if err != nil {
		l.fail(path, "%v", err)
	}
	return a
}

func (l *loader) target(t *Target, c *Config, calendars map[string]*calendar.Calendar, path []any) {
	t.Token = l.address(t.Address, at(path, "address"))
	if t.Name == "" {
		t.Name = t.Address
	}
	if t.Type == "" {
		t.Type = Token
	} else if t.Type != Token && t.Type != Contract {
		l.fail(at(path, "type"), "type must be token or contract")
	}
	if t.ChainID == 0 {
		l.fail(at(path, "chainId"), "chainId is required, for example 1 for Ethereum")
	}
	if l.expand(&t.RPC, at(path, "rpc")) && !webURL(t.RPC) {
		l.fail(at(path, "rpc"), "rpc must be the address of a node that starts with https:// or http://")
	}
	if t.Interval == 0 {
		t.Interval = Duration(time.Hour)
	}
	if t.Poll == 0 {
		t.Poll = min(Duration(5*time.Minute), t.Interval)
	}
	if time.Duration(t.Poll) < time.Second || t.Poll > t.Interval {
		l.fail(at(path, "poll"), "poll must be at least 1s and not longer than interval")
	}
	if t.Confirmations != "" && t.Confirmations != "finalized" {
		n, err := strconv.ParseUint(t.Confirmations, 10, 32)
		if err != nil {
			l.fail(at(path, "confirmations"), "confirmations must be finalized or a number of blocks")
		}
		t.Depth = &n
	}
	if len(t.Notify) == 0 {
		t.Notify = []string{"stdout"}
	}
	for i, name := range t.Notify {
		if _, ok := c.Recipients[name]; !ok {
			l.fail(at(path, "notify", i), "there is no recipient %q", name)
		} else if slices.Contains(t.Notify[:i], name) {
			l.fail(at(path, "notify", i), "recipient %q is named twice", name)
		}
	}
	if t.Disclosure != "" {
		if t.Type == Contract {
			l.fail(at(path, "disclosure"), "disclosure works only for tokens")
		} else if err := l.settlement(t); err != nil {
			l.fail(at(path, "disclosure"), "%v", err)
		}
	}
	l.rules(t, calendars, at(path, "rules"))
}

func (l *loader) settlement(t *Target) error {
	raw, err := os.ReadFile(l.file(t.Disclosure))
	if err != nil {
		return err
	}
	var doc *disclosure.Document
	if signed, err := disclosure.ParseSigned(raw); err == nil {
		doc = signed.Document
	} else if doc, err = disclosure.Parse(raw); err != nil {
		return fmt.Errorf("the disclosure is not valid: %w", err)
	}
	d := doc.Disclosure
	if d.Subject.ChainID != t.ChainID || common.HexToAddress(d.Subject.Token) != t.Token {
		return errors.New("the disclosure is about another token")
	}
	if s := d.Terms.Redemption.Settlement; s != nil {
		t.Settlement = &Settlement{s.MaxDuration, s.Calendar == "business-days"}
	}
	return nil
}

func (l *loader) rules(t *Target, calendars map[string]*calendar.Calendar, path []any) {
	t.Rules = map[string]Params{}
	for _, known := range Rules {
		n, named := t.RuleNodes[known.Name]
		delete(t.RuleNodes, known.Name)
		if !named && !known.Default || n.Kind == yaml.ScalarNode && (n.Value == "off" || n.Value == "false") {
			continue
		}
		var p Params
		rule := at(path, known.Name)
		if t.Type == Contract && !known.Contract {
			if named {
				l.fail(rule, "%s works only for tokens", known.Name)
			}
			continue
		}
		if on := n.Kind == 0 || n.Kind == yaml.ScalarNode && (n.Value == "on" || n.Value == "true" || n.Tag == "!!null"); !on {
			if n.Kind != yaml.MappingNode {
				l.fail(rule, "%s must be on, off or a list of settings", known.Name)
				continue
			}
			bad := false
			for i := 0; i < len(n.Content); i += 2 {
				if key := n.Content[i]; !slices.Contains(known.Params, key.Value) {
					l.errs = append(l.errs, fmt.Errorf("line %d: %s has no setting %s", key.Line, known.Name, key.Value))
					bad = true
				}
			}
			if bad {
				continue
			}
			if err := n.Decode(&p); err != nil {
				l.errs = append(l.errs, err)
				continue
			}
		}
		l.params(known.Name, &p, calendars, rule)
		t.Rules[known.Name] = p
	}
	for name, n := range t.RuleNodes {
		l.errs = append(l.errs, fmt.Errorf("line %d: there is no rule %s", n.Line, name))
	}
}

func (l *loader) params(rule string, p *Params, calendars map[string]*calendar.Calendar, path []any) {
	for name, s := range map[string]string{"feed": p.Feed, "secondFeed": p.SecondFeed, "reserveFeed": p.ReserveFeed} {
		if s != "" {
			l.address(s, at(path, name))
		}
	}
	name := p.Calendar
	if name == "" {
		name = map[string]string{OracleStale: "always-open", RedemptionSLA: "weekdays"}[rule]
	}
	if name != "" {
		days, ok := calendars[name]
		if !ok {
			days, ok = calendar.Builtin(name)
		}
		if !ok {
			l.fail(at(path, "calendar"), "there is no calendar %q; use always-open, weekdays or one from calendars", name)
		}
		p.Days = days
	}
	switch rule {
	case SupplyReserve:
		if p.ReserveFeed == "" {
			l.fail(path, "supply-reserve needs reserveFeed")
		}
	case OracleDeviation:
		if p.SecondFeed == "" || p.MaxDeviationBps == 0 {
			l.fail(path, "oracle-deviation needs secondFeed and maxDeviationBps; 100 is 1%%")
		}
	case OracleStale:
		if p.Days == nil {
			return
		}
		if p.Days.Publishes() && p.MaxAge != 0 {
			l.fail(at(path, "maxAge"), "this calendar has publishAt, so use grace instead of maxAge")
		} else if !p.Days.Publishes() && p.Grace != 0 {
			l.fail(at(path, "grace"), "grace needs a calendar with publishAt; use maxAge")
		}
		if p.Grace == 0 {
			p.Grace = Duration(time.Hour)
		}
	}
}
