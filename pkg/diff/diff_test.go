package diff

import (
	"fmt"
	"strings"
	"testing"

	"github.com/devlab-rwa/rwa-inspect/pkg/report"
	"github.com/devlab-rwa/rwa-watch/pkg/contract"
)

const byNodeReason = "the node did not give the full event history"

func control(action report.Action, status report.Status, reason string, functions []string, via string, holders ...string) report.Control {
	c := report.Control{Action: action, Status: status, Contract: "0xT", Functions: functions, Reason: reason, Via: via}
	if via != "" {
		c.Mechanism = report.ByRole
	}
	for _, h := range holders {
		c.Holders = append(c.Holders, report.Holder{Address: h, Kind: report.EOA})
	}
	return c
}

func rights(c ...report.Control) map[string]Right { return Rights(&report.Report{Controls: c}) }

func TestCompareRights(t *testing.T) {
	mint := []string{"mint(address,uint256)"}
	known := func(holders ...string) report.Control {
		return control(report.Mint, report.Confirmed, "", mint, "MINTER", holders...)
	}
	partial := func(holders ...string) report.Control {
		return control(report.Mint, report.Undetermined, byNodeReason, mint, "MINTER", holders...)
	}
	hidden := control(report.Mint, report.Undetermined, "who can call it was not found", mint, "")
	none := control(report.Mint, report.NotFound, "", nil, "")
	unread := control(report.Mint, report.Undetermined, "the list of functions could not be read from the code", nil, "")
	for name, c := range map[string]struct {
		before, after report.Control
		want          string
	}{
		"same":                       {known("a"), known("a"), ""},
		"added":                      {known("a"), known("a", "b"), "New: b (MINTER)."},
		"removed":                    {known("a", "b"), known("a"), "Gone: b (MINTER)."},
		"function removed":           {known("a"), none, "Gone: a (MINTER)."},
		"function added":             {none, known("a"), "New: a (MINTER)."},
		"function added, unclear":    {none, hidden, "There is a new function to mint, and it is not clear"},
		"code cannot be read":        {known("a"), unread, "no longer clear"},
		"hidden now":                 {known("a"), hidden, "no longer clear"},
		"still hidden":               {hidden, hidden, ""},
		"found after being hidden":   {hidden, known("a"), "now clear who has rights to mint: a (MINTER)"},
		"node gave less":             {known("a", "b"), partial("a"), ""},
		"node gave less, one is new": {known("a"), partial("c"), "New: c (MINTER)."},
		"node gave more":             {partial("a"), known("a", "b"), ""},
		"both partial":               {partial("a"), partial("b"), ""},
	} {
		list, _ := CompareRights(rights(c.before), rights(c.after))
		got := ""
		if len(list) > 0 {
			got = list[0].Summary
		}
		if len(list) > 1 || c.want == "" && got != "" || !strings.Contains(got, c.want) {
			t.Errorf("%s: %+v", name, list)
		}
	}

	// A gap must not hide a change that happens during it
	_, memory := CompareRights(rights(known("a", "b")), rights(partial("a")))
	list, _ := CompareRights(memory, rights(known("a")))
	if len(list) != 1 || !strings.Contains(list[0].Summary, "Gone: b") {
		t.Errorf("%+v", list)
	}
	if list, _ := CompareRights(memory, rights(known("a", "b"))); len(list) != 0 {
		t.Errorf("%+v", list)
	}
}

func TestPauseHidesRights(t *testing.T) {
	mint := []string{"mint(address,uint256)"}
	yes := true
	active := rights(control(report.Mint, report.Confirmed, "", mint, "MINTER", "a"))
	paused := Rights(&report.Report{Subject: report.Subject{Paused: &yes},
		Controls: []report.Control{control(report.Mint, report.Undetermined, "who can call it was not found", mint, "")}})
	list, memory := CompareRights(active, paused)
	if len(list) != 0 {
		t.Errorf("%+v", list)
	}
	if list, _ := CompareRights(memory, active); len(list) != 0 {
		t.Errorf("%+v", list)
	}
	if list, _ := CompareRights(paused, active); len(list) != 0 {
		t.Errorf("%+v", list)
	}
}

func TestPauseSwitch(t *testing.T) {
	active := func(holder string) map[string]Right {
		return rights(control(report.Pause, report.Confirmed, "", []string{"pause()"}, "PAUSER", holder))
	}
	paused := rights(control(report.Pause, report.Confirmed, "", []string{"unpause()"}, "ADMIN", "b"))
	list, memory := CompareRights(active("a"), paused)
	if len(list) != 0 {
		t.Errorf("%+v", list)
	}
	if list, _ := CompareRights(memory, active("a")); len(list) != 0 {
		t.Errorf("%+v", list)
	}
	if list, _ := CompareRights(memory, active("c")); len(list) != 1 {
		t.Errorf("%+v", list)
	}
	if list, _ := CompareRights(memory, rights(control(report.Pause, report.NotFound, "", nil, ""))); len(list) != 2 {
		t.Errorf("%+v", list)
	}
}

func TestOneEventForOneCause(t *testing.T) {
	report := func(owner string) map[string]Right {
		return rights(control(report.Mint, report.Confirmed, "", []string{"mint(address,uint256)", "mint(uint256)"}, "owner()", owner),
			control(report.Pause, report.Confirmed, "", []string{"pause()"}, "owner()", owner))
	}
	list, _ := CompareRights(report("a"), report("b"))
	if len(list) != 1 || !strings.HasPrefix(list[0].Summary, "Rights to mint, pause changed.") {
		t.Errorf("%+v", list)
	}
}

func TestTargetThatControlsItself(t *testing.T) {
	c := control(contract.Control, report.Confirmed, "", []string{"getOwners()"}, "getOwners()", "0xT")
	list, memory := CompareRights(rights(), rights(c))
	if len(list) != 0 || len(memory) != 1 {
		t.Errorf("%+v %+v", list, memory)
	}
	if list, _ = CompareRights(memory, rights()); len(list) != 1 {
		t.Errorf("%+v", list)
	}
}

func TestCompareSigners(t *testing.T) {
	delay := func(n uint64, limits ...string) (*report.Report, map[string]Signer) {
		lock := report.Holder{Address: "0xL", Kind: report.Timelock, DelaySeconds: &n}
		if len(limits) == 0 {
			lock.Controllers = []report.Holder{{Address: "0xP", Kind: report.EOA}}
		}
		c := control(report.Mint, report.Confirmed, "", []string{"mint()"}, "owner()")
		c.Holders = []report.Holder{lock}
		r := &report.Report{Controls: []report.Control{c}, Limitations: limits}
		return r, Signers(r, func(string) []string { return nil }, func(string, string) string { return "" })
	}
	_, before := delay(100)
	r, after := delay(5)
	list, _ := CompareSigners(before, after, r)
	if len(list) != 1 || !strings.Contains(list[0].Summary, "delay in seconds: 5, was 100") {
		t.Errorf("%+v", list)
	}
	r, after = delay(100, "the node did not give the full event history of 0xL, so role members could not be listed")
	list, known := CompareSigners(before, after, r)
	if len(list) != 0 || len(known["0xL"].Controllers) != 1 {
		t.Errorf("%+v %+v", list, known)
	}
}

func TestFirstFullListIsNoChange(t *testing.T) {
	r := &report.Report{}
	before := map[string]Signer{"t": {Kind: "timelock", ControllersUnknown: true, ModulesUnknown: true}}
	full := map[string]Signer{"t": {Kind: "timelock", Controllers: []string{"b"}, Modules: []string{"m"}}}
	list, known := CompareSigners(before, full, r)
	if len(list) != 0 || known["t"].ControllersUnknown || len(known["t"].Controllers) != 1 {
		t.Errorf("%+v %+v", list, known)
	}
	if list, _ := CompareSigners(known, map[string]Signer{"t": {Kind: "timelock", Controllers: []string{"c"}, Modules: []string{"m"}}}, r); len(list) != 1 {
		t.Errorf("%+v", list)
	}
}

func TestShort(t *testing.T) {
	var long []string
	for i := range 40_000 {
		long = append(long, fmt.Sprint(i))
	}
	a := short(long)
	long[39_999] = "new"
	if b := short(long); len(a) != maxList+1 || a[maxList] == b[maxList] || len(short(long[:5])) != 5 {
		t.Errorf("%d %q %q", len(a), a[maxList], b[maxList])
	}
}

func TestCompareCode(t *testing.T) {
	before := Code{Status: report.Confirmed, Implementation: "0x1", Linked: map[string]string{"compliance()": "0xa", "x()": "0xb"}}
	after := Code{Status: report.Confirmed, Implementation: "0x1", Linked: map[string]string{"compliance()": "0xc", "y()": "0xd"}}
	list := CompareCode(before, after)
	if len(list) != 2 || !strings.Contains(list[0].Summary, "compliance() is 0xc, was 0xa") || !strings.Contains(list[1].Summary, "x() is not set, was 0xb") {
		t.Errorf("%+v", list)
	}
}
