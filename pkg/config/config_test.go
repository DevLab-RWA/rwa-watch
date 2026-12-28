package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func load(t *testing.T, text string) (*Config, error) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	return Load(path, func(name string) (string, bool) {
		v, ok := map[string]string{"KEY": "abc\n", "HOOK": "https://example.com/hook"}[name]
		return v, ok
	})
}

const target = `
targets:
  - name: gold
    chainId: 1
    address: "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48"
    rpc: https://node.example/${KEY}
`

func TestDefaults(t *testing.T) {
	c, err := load(t, target)
	if err != nil {
		t.Fatal(err)
	}
	g := c.Targets[0]
	if g.RPC != "https://node.example/abc" || time.Duration(g.Interval) != time.Hour || time.Duration(g.Poll) != 5*time.Minute || g.Depth != nil || g.Notify[0] != "stdout" {
		t.Errorf("%+v", g)
	}
	if len(g.Rules) != 9 {
		t.Errorf("%d rules", len(g.Rules))
	}
}

func TestSettings(t *testing.T) {
	c, err := load(t, target+`    interval: 1d
    poll: 30s
    confirmations: 12
    notify: [team]
    rules:
      enforcement: off
      upgrade: on
      oracle-stale: {calendar: weekdays, maxAge: 24h, feed: "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48"}
recipients:
  team: {type: webhook, url: "${HOOK}", secret: "${KEY}"}
`)
	if err != nil {
		t.Fatal(err)
	}
	g := c.Targets[0]
	if time.Duration(g.Interval) != 24*time.Hour || *g.Depth != 12 || c.Recipients["team"].Secret != "abc" {
		t.Errorf("%+v", g)
	}
	if _, on := g.Rules[Enforcement]; on || len(g.Rules) != 9 || g.Rules[OracleStale].Days == nil {
		t.Errorf("%+v", g.Rules)
	}
}

func TestContract(t *testing.T) {
	c, err := load(t, target+"    type: contract\n    rules: {enforcement: off, signer-change: off}\n")
	if err != nil {
		t.Fatal(err)
	}
	rules := c.Targets[0].Rules
	_, roles := rules[RoleChange]
	_, code := rules[Upgrade]
	if len(rules) != 2 || !roles || !code {
		t.Errorf("%+v", rules)
	}
}

func TestExample(t *testing.T) {
	if _, err := Load("../../config.example.yaml", func(string) (string, bool) { return "https://example.com/x", true }); err != nil {
		t.Error(err)
	}
}

func TestErrorsNameTheLine(t *testing.T) {
	for name, c := range map[string][2]string{
		"empty":               {"", "empty"},
		"no targets":          {"state: x.db\n", "at least one token"},
		"unknown key":         {"targts: []\n", "line 1: field targts not found"},
		"bad address":         {strings.Replace(target, "0xA0b8", "0xa0b8", 1), "line 5: "},
		"missing variable":    {strings.Replace(target, "KEY", "NOPE", 1), "line 6: the environment variable NOPE is not set"},
		"no chain":            {strings.Replace(target, "chainId: 1", "chainId: 0", 1), "line 4: chainId is required"},
		"bad duration":        {target + "    interval: soon\n", "line 7: \"soon\" is not a duration"},
		"poll over interval":  {target + "    interval: 1m\n    poll: 5m\n", "line 8: poll must be"},
		"confirmations":       {target + "    confirmations: safe\n", "line 7: confirmations must be"},
		"no recipient":        {target + "    notify: [team]\n", "line 7: there is no recipient \"team\""},
		"unknown rule":        {target + "    rules:\n      role-changes: on\n", "line 8: there is no rule role-changes"},
		"unknown setting":     {target + "    rules:\n      upgrade: {maxAge: 1h}\n", "line 8: upgrade has no setting maxAge"},
		"missing setting":     {target + "    rules:\n      supply-reserve: on\n", "line 8: supply-reserve needs reserveFeed"},
		"unknown calendar":    {target + "    rules:\n      oracle-stale:\n        calendar: nyse\n", "line 9: there is no calendar \"nyse\""},
		"secret in the file":  {target + "recipients:\n  t: {type: telegram, token: \"1:a\", chat: \"5\"}\n", "line 8: keep token out of the file"},
		"slack in the file":   {target + "recipients:\n  t: {type: slack, url: \"https://hooks.slack.com/x\"}\n", "line 8: keep url out of the file"},
		"webhook, no secret":  {target + "recipients:\n  t: {type: webhook, url: \"${HOOK}\"}\n", "webhook needs secret"},
		"unknown type":        {target + "recipients:\n  t: {type: mail}\n", "line 8: type must be"},
		"setting of another":  {target + "recipients:\n  t: {type: stdout, chat: a}\n", "line 8: stdout has no setting chat"},
		"name used twice":     {target + strings.TrimPrefix(target, "\ntargets:\n"), "used twice"},
		"missing disclosure":  {target + "    disclosure: none.json\n", "line 7: "},
		"grace, no publish":   {target + "    rules:\n      oracle-stale: {grace: 1h}\n", "line 8: grace needs"},
		"unknown target type": {target + "    type: vault\n", "line 7: type must be token or contract"},
		"rule for tokens":     {target + "    type: contract\n    rules:\n      enforcement: on\n", "line 9: enforcement works only for tokens"},
		"terms of a contract": {target + "    type: contract\n    disclosure: a.json\n", "line 8: disclosure works only for tokens"},
		"two documents":       {target + "---\na: 1\n", "more than one"},
	} {
		if _, err := load(t, c[0]); err == nil || !strings.Contains(err.Error(), c[1]) {
			t.Errorf("%s: %v", name, err)
		} else if strings.Contains(err.Error(), "abc") {
			t.Errorf("%s shows the key: %v", name, err)
		}
	}
}

func FuzzLoad(f *testing.F) {
	f.Add(target)
	f.Add("targets: [1, {rules: [a]}]\nrecipients: {a: }\n")
	f.Fuzz(func(t *testing.T, text string) { _, _ = load(t, text) })
}
