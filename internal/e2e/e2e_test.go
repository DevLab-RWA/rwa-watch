// Package e2e runs the program against rwa-platform-evm on a local Anvil node
package e2e

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/devlab-rwa/rwa-watch/pkg/event"
	"github.com/devlab-rwa/rwa-watch/pkg/sink"
	"github.com/devlab-rwa/rwa-watch/schema"
)

// Anvil accounts, which the node signs for
const (
	admin    = "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266"
	operator = "0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC"
	bob      = "0x90F79bf6EB2c4f870365E785982E1f101E93b906"
	carol    = "0x15d34AAf54267DB7D7c367839AAf71A00a2C6A65"
)

var (
	listening = regexp.MustCompile(`Listening on (127\.0\.0\.1:[0-9]+)`)
	deployed  = regexp.MustCompile("Deployed to: (0x[0-9a-fA-F]{40})")
)

type world struct {
	t             *testing.T
	url, dir, bin string
	at            map[string]string
}

func command(t *testing.T, dir string, env []string, name string, args ...string) string {
	t.Helper()
	cmd := exec.Command(name, args...)
	cmd.Dir, cmd.Env = dir, append(os.Environ(), env...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%s %s: %v\n%s", name, strings.Join(args, " "), err, out)
	}
	return strings.TrimSpace(string(out))
}

func start(t *testing.T) *world {
	platform, err := filepath.Abs("../../.deps/rwa-platform-evm/contracts")
	if err != nil {
		t.Fatal(err)
	}
	_, err = os.Stat(filepath.Join(platform, "lib", "openzeppelin-contracts"))
	for _, tool := range []string{"anvil", "forge", "cast"} {
		if err == nil {
			_, err = exec.LookPath(tool)
		}
	}
	if err != nil {
		if os.Getenv("REQUIRE_E2E") != "" {
			t.Fatal(err)
		}
		t.Skip("run make e2e")
	}
	w := &world{t: t, dir: t.TempDir(), at: map[string]string{}}
	w.bin = filepath.Join(w.dir, "rwa-watch")
	command(t, "../..", nil, "go", "build", "-o", w.bin, "./cmd/rwa-watch")

	cmd := exec.Command("anvil", "--port", "0", "--chain-id", "31337", "--hardfork", "cancun", "--gas-limit", "1000000000")
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait() })
	address := make(chan string, 1)
	go func() {
		for s := bufio.NewScanner(out); s.Scan(); {
			if m := listening.FindStringSubmatch(s.Text()); m != nil {
				address <- m[1]
			}
		}
	}()
	select {
	case a := <-address:
		w.url = "http://" + a
	case <-time.After(30 * time.Second):
		t.Fatal("anvil did not start")
	}
	for _, name := range []string{"Auditor", "Feed"} {
		out := command(t, "contracts", nil, "forge", "create", "Samples.sol:"+name, "--rpc-url", w.url, "--broadcast", "--unlocked", "--from", admin)
		w.at[name] = deployed.FindStringSubmatch(out)[1]
	}
	log := command(t, platform, []string{"AUDITOR=" + w.at["Auditor"], "COMPLIANCE_OPERATOR=" + operator, "AUDITOR_CHANGE_DELAY=3600"},
		"forge", "script", "script/Deploy.s.sol:Deploy", "--rpc-url", w.url, "--broadcast", "--slow", "--non-interactive", "-vv")
	for _, name := range []string{"token", "compliance", "supplyController", "vault", "redemptionEscrow", "quoteToken"} {
		m := regexp.MustCompile("(?m)^ *" + name + " +(0x[0-9a-fA-F]{40})").FindStringSubmatch(log)
		if m == nil {
			t.Fatalf("no %s in\n%s", name, log)
		}
		w.at[name] = m[1]
	}
	return w
}

func (w *world) cast(args ...string) string {
	w.t.Helper()
	return command(w.t, "", nil, "cast", append(args, "--rpc-url", w.url)...)
}

func (w *world) send(from, contract, signature string, args ...string) {
	w.t.Helper()
	w.cast(append([]string{"send", "--unlocked", "--from", from, w.at[contract], signature}, args...)...)
}

func (w *world) config(name, more string) string {
	w.t.Helper()
	return w.settings(name, "token", more)
}

// settings watches one of the deployed contracts
func (w *world) settings(name, contract, more string) string {
	w.t.Helper()
	path := filepath.Join(w.dir, name+".yaml")
	text := fmt.Sprintf("state: %s.db\ntargets:\n  - name: gold\n    chainId: 31337\n    address: %q\n    rpc: %s\n    confirmations: 0\n%s", name, w.at[contract], w.url, more)
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		w.t.Fatal(err)
	}
	return path
}

func parse(t *testing.T, out string) []event.Event {
	t.Helper()
	var list []event.Event
	for line := range strings.Lines(out) {
		if err := schema.ValidateEvent([]byte(line)); err != nil {
			t.Errorf("%s: %v", line, err)
		}
		var e event.Event
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			t.Fatal(err)
		}
		list = append(list, e)
	}
	return list
}

func (w *world) run(args ...string) ([]event.Event, int) {
	w.t.Helper()
	cmd := exec.Command(w.bin, args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	var exit *exec.ExitError
	if err != nil && !errors.As(err, &exit) || cmd.ProcessState.ExitCode() == 2 {
		w.t.Fatalf("%v: %v\n%s", args, err, stderr.String())
	}
	return parse(w.t, stdout.String()), cmd.ProcessState.ExitCode()
}

// once expects these events, written as rule and a part of the summary
func (w *world) once(step, config string, want ...string) []event.Event {
	w.t.Helper()
	got, code := w.run("once", "--config", config, "--format", "json")
	var lines []string
	ok := len(got) == len(want) && code == min(len(want), 1)
	for i, e := range got {
		lines = append(lines, e.Rule+": "+e.Summary)
		if i < len(want) {
			rule, part, _ := strings.Cut(want[i], ": ")
			ok = ok && e.Rule == rule && strings.Contains(e.Summary, part)
		}
	}
	if !ok {
		w.t.Errorf("%s: exit status %d, events:\n%s\nwant:\n%s", step, code, strings.Join(lines, "\n"), strings.Join(want, "\n"))
	}
	return got
}

func TestPlatform(t *testing.T) {
	w := start(t)
	conf := w.config("all", "    rules:\n      oracle-stale: {feed: \""+w.at["Feed"]+"\", maxAge: 30d}\n")
	pauser := w.cast("call", w.at["token"], "PAUSER_ROLE()(bytes32)")
	first := w.cast("block-number")

	w.once("first check", conf)
	w.once("same block", conf)
	w.send(admin, "token", "grantRole(bytes32,address)", pauser, bob)
	w.once("role granted", conf, "role-change: Rights to pause changed. New: "+bob+" (PAUSER_ROLE).")
	w.once("repeated", conf)
	w.send(bob, "token", "pause()")
	w.send(bob, "token", "unpause()")
	w.send(admin, "token", "revokeRole(bytes32,address)", pauser, bob)
	w.once("paused, role revoked", conf, "enforcement: paused by "+bob, "enforcement: allowed again", "role-change: Gone: "+bob)
	other := w.settings("other", "supplyController", "    type: contract\n")
	w.once("first check of a contract", other)
	w.send(admin, "supplyController", "grantRole(bytes32,address)", pauser, carol)
	w.once("role in a contract", other, "role-change: PAUSER_ROLE on "+w.at["supplyController"]+" for "+carol+": granted.")
	w.once("the contract again", other)
	w.once("role without a known function", conf, "role-change: PAUSER_ROLE on "+w.at["supplyController"]+" for "+carol+": granted.")

	w.send(admin, "supplyController", "scheduleAuditorChange(address)", carol)
	w.once("auditor scheduled", conf, "auditor-change: scheduled: "+carol)
	w.send(admin, "supplyController", "cancelAuditorChange()")
	w.once("auditor cancelled", conf, "auditor-change: cancelled")

	// Bob gets an approval for ten days, buys tokens and asks for redemption
	digest := w.cast("call", w.at["supplyController"], "profileDigest()(bytes32)")
	now := func() uint64 {
		var n uint64
		fmt.Sscan(w.cast("block", "latest", "--field", "timestamp"), &n)
		return n
	}
	until := fmt.Sprint(now() + 10*86400)
	attestation := fmt.Sprintf("(%s,%s,%s,%s,1000000000000000000000,1,%s,%s)", w.at["Auditor"], digest, digest, digest, until, w.at["vault"])
	w.send(admin, "supplyController", "mint((address,bytes32,bytes32,bytes32,uint256,uint256,uint64,address),bytes)", attestation, "0x01")
	w.send(operator, "compliance", "setStatus(address,uint8,uint64)", bob, "1", until)
	w.send(admin, "quoteToken", "mint(address,uint256)", bob, "1000000000")
	w.send(bob, "quoteToken", "approve(address,uint256)", w.at["vault"], "1000000000")
	w.send(bob, "vault", "buy(uint256,uint256,address,uint64)", "20000000000000000000", "1000000000", bob, until)
	w.send(bob, "token", "approve(address,uint256)", w.at["redemptionEscrow"], "5000000000000000000")
	w.send(bob, "redemptionEscrow", "requestRedemption(uint256,uint256,uint64)", "5000000000000000000", "0", until)
	w.once("approved mint, purchase and request", conf)

	w.cast("rpc", "anvil_impersonateAccount", w.at["supplyController"])
	w.cast("rpc", "anvil_setBalance", w.at["supplyController"], "0xde0b6b3a7640000")
	w.send(w.at["supplyController"], "token", "controllerMint(address,uint256)", w.at["vault"], "7000000000000000000")
	w.once("mint without approval", conf, "supply-attestation: 7 GBT were minted without")

	w.send(admin, "token", "setFrozenTokens(address,uint256)", bob, "1500000000000000000")
	w.send(admin, "token", "setDisclosureURI(string)", "https://example.com/disclosure.json")
	w.once("frozen, disclosure", conf, "enforcement: Frozen amount of "+bob+" is now 1.5 GBT", "disclosure-change: now https://example.com/disclosure.json, was nothing")

	w.cast("rpc", "evm_increaseTime", "1000000") // 11.6 days
	w.cast("rpc", "evm_mine")
	w.once("approval ended", conf, "allowlist-freshness: The approval of "+bob+" ended")
	w.cast("rpc", "evm_increaseTime", "300000") // 15 days in total, the timeout is 14
	w.cast("rpc", "evm_mine")
	w.once("redemption waits", conf, "redemption-sla: Redemption request 0 of 5 GBT by "+bob)
	w.cast("rpc", "evm_increaseTime", "1500000") // more than 30 days
	w.cast("rpc", "evm_mine")
	w.once("old price", conf, "oracle-stale: out of date")
	w.once("nothing new", conf)

	// History gives the same changes as the live checks
	last := w.cast("block-number")
	got, code := w.run("replay", "--config", conf, "--from-block", first, "--to-block", last, "--step", "1000", "--format", "json")
	rules := map[string]int{}
	for _, e := range got {
		rules[e.Rule]++
	}
	want := map[string]int{"role-change": 3, "enforcement": 3, "auditor-change": 2, "supply-attestation": 1, "disclosure-change": 1, "allowlist-freshness": 1, "redemption-sla": 1, "oracle-stale": 1}
	if code != 1 || fmt.Sprint(rules) != fmt.Sprint(want) {
		t.Errorf("replay: exit status %d, %v, want %v", code, rules, want)
	}

	// A reorganization takes an event back
	snapshot := strings.Trim(w.cast("rpc", "evm_snapshot"), "\"")
	w.send(admin, "token", "grantRole(bytes32,address)", pauser, carol)
	sent := w.once("before the reorganization", conf, "role-change: New: "+carol)
	w.cast("rpc", "evm_revert", snapshot)
	w.cast("rpc", "evm_increaseTime", "60")
	w.cast("rpc", "evm_mine")
	back := w.once("after the reorganization", conf, "role-change: Withdrawn")
	if len(back) == 1 && len(sent) == 1 && back[0].Withdraws != sent[0].ID {
		t.Error("the wrong event was withdrawn")
	}
}

func TestService(t *testing.T) {
	w := start(t)
	received := make(chan event.Event, 10)
	const secret = "hook secret"
	hook := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if r.Header.Get(sink.HeaderSignature) != sink.Sign([]byte(secret), r.Header.Get(sink.HeaderTimestamp), body) {
			t.Error("wrong signature")
		}
		for _, e := range parse(t, string(body)) {
			received <- e
		}
	}))
	defer hook.Close()
	conf := w.config("service", "    interval: 1h\n    poll: 1s\n    notify: [hook]\nrecipients:\n  hook: {type: webhook, url: \""+hook.URL+"\", secret: \"${SECRET}\"}\n")
	serve := func() (stop func(), log *bytes.Buffer) {
		cmd := exec.Command(w.bin, "run", "--config", conf)
		cmd.Env = append(os.Environ(), "SECRET="+secret)
		pipe, err := cmd.StderrPipe()
		if err != nil {
			t.Fatal(err)
		}
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { cmd.Process.Kill() })
		log = &bytes.Buffer{}
		ready, ended := make(chan bool, 1), make(chan bool)
		go func() {
			for s := bufio.NewScanner(pipe); s.Scan(); {
				fmt.Fprintln(log, s.Text())
				if strings.Contains(s.Text(), " block ") {
					select {
					case ready <- true:
					default:
					}
				}
			}
			close(ended)
		}()
		select {
		case <-ready:
		case <-time.After(60 * time.Second):
			t.Fatal("the first check did not end")
		}
		return func() {
			cmd.Process.Signal(os.Interrupt)
			<-ended
			if err := cmd.Wait(); err != nil {
				t.Errorf("%v\n%s", err, log)
			}
		}, log
	}

	stop, _ := serve()
	if out, err := exec.Command(w.bin, "once", "--config", conf).CombinedOutput(); err == nil {
		t.Errorf("a second service started: %s", out)
	}
	pauser := w.cast("call", w.at["token"], "PAUSER_ROLE()(bytes32)")
	w.send(admin, "token", "grantRole(bytes32,address)", pauser, bob)
	select {
	case e := <-received:
		if e.Rule != "role-change" || !strings.Contains(e.Summary, bob) {
			t.Errorf("%+v", e)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("no event although the interval is an hour and poll is a second")
	}
	time.Sleep(time.Second)
	stop()
	w.cast("rpc", "evm_mine")
	stop, log := serve()
	time.Sleep(3 * time.Second)
	stop()
	if len(received) != 0 {
		t.Errorf("repeated after a restart: %+v\n%s", <-received, log)
	}
}
