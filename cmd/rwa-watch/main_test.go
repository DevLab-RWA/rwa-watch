package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"go.etcd.io/bbolt"
)

func call(args ...string) (int, string, string) {
	var stdout, stderr bytes.Buffer
	code := run(context.Background(), args, func(name string) (string, bool) { return "s3cret", name == "KEY" }, &stdout, &stderr)
	return code, stdout.String(), stderr.String()
}

func TestArguments(t *testing.T) {
	for _, c := range []struct {
		args string
		code int
		want string
	}{
		{"", 2, "Usage"},
		{"help", 0, "Usage"},
		{"once --help", 0, "Usage"},
		{"version", 0, "rwa-watch"},
		{"look", 2, "unknown command"},
		{"once", 2, "--config is required"},
		{"once --config none.yaml", 2, "none.yaml"},
		{"once --config a --format xml", 2, "--format"},
		{"run --config a --format json", 2, "not defined"},
		{"once --config a b", 2, "unexpected argument"},
	} {
		code, stdout, stderr := call(strings.Fields(c.args)...)
		if code != c.code || !strings.Contains(stdout+stderr, c.want) {
			t.Errorf("%q: %d %s%s", c.args, code, stdout, stderr)
		}
	}
}

func TestCheckNamesAMissingFolder(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	text := "state: none/x.db\ntargets:\n  - {name: a, chainId: 1, address: \"0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48\", rpc: \"https://127.0.0.1:1\"}\n"
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	var out bytes.Buffer
	if code := run(ctx, []string{"check", "--config", path}, os.LookupEnv, &out, &out); code != 2 || !strings.Contains(out.String(), "the folder for the state file does not exist") {
		t.Errorf("%d %s", code, out.String())
	}
}

func TestFailureHidesTheKey(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	text := "targets:\n  - {name: a, chainId: 1, address: \"0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48\", rpc: \"https://127.0.0.1:1/${KEY}\", confirmations: 0}\n"
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	var stdout, stderr bytes.Buffer
	code := run(ctx, []string{"once", "--config", path}, func(string) (string, bool) { return "s3cret", true }, &stdout, &stderr)
	if code != 2 || !strings.Contains(stderr.String(), "a: the check failed") || strings.Contains(stdout.String()+stderr.String(), "s3cret") {
		t.Errorf("%d %s%s", code, stdout.String(), stderr.String())
	}
	if code, _, stderr := call("replay", "--config", path, "--from-block", "5", "--to-block", "5"); code != 2 || !strings.Contains(stderr, "--from-block") {
		t.Errorf("%d %s", code, stderr)
	}
}

// node is a chain that stopped long ago. Its only contract runs other code in an unknown way.
func node(t *testing.T, asked ...func(method string)) (settings string) {
	word := "0x" + strings.Repeat("0", 64)
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var q struct {
			ID     json.RawMessage
			Method string
			Params []any
		}
		if err := json.NewDecoder(r.Body).Decode(&q); err != nil {
			t.Error(err)
		}
		for _, f := range asked {
			f(q.Method)
		}
		var result any
		switch q.Method {
		case "eth_chainId":
			result = "0x1"
		case "eth_getBlockByNumber":
			number, _ := q.Params[0].(string)
			if !strings.HasPrefix(number, "0x") {
				number = "0x64"
			}
			result = map[string]any{"number": number, "hash": word, "parentHash": word, "timestamp": "0x60000000"}
		case "eth_getCode":
			result = "0xf4"
		case "eth_getStorageAt":
			result = word
		case "eth_getLogs":
			result = []any{}
		default:
			result = "0x"
		}
		json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": q.ID, "result": result})
	}))
	t.Cleanup(s.Close)
	dir := t.TempDir()
	settings = filepath.Join(dir, "config.yaml")
	text := fmt.Sprintf("state: %q\ntargets:\n  - {name: a, type: contract, chainId: 1, address: \"0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48\", rpc: %q, poll: 1s}\n", filepath.Join(dir, "state.db"), s.URL)
	if err := os.WriteFile(settings, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	return settings
}

const (
	unclear = "it is not clear whether the code can be replaced"
	stuck   = "so the node may be stuck"
)

func TestReplayShowsANoteOnce(t *testing.T) {
	code, _, stderr := call("replay", "--config", node(t), "--from-block", "10", "--to-block", "50", "--step", "10")
	if code != 0 || strings.Count(stderr, "checked up to block") < 3 || strings.Count(stderr, unclear) != 1 {
		t.Errorf("%d %s", code, stderr)
	}
}

func TestStuckNode(t *testing.T) {
	settings := node(t)
	if code, _, stderr := call("once", "--config", settings); code != 0 || !strings.Contains(stderr, stuck) || !strings.Contains(stderr, unclear) {
		t.Errorf("%d %s", code, stderr)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	out, in := io.Pipe()
	go func() {
		run(ctx, []string{"run", "--config", settings}, os.LookupEnv, io.Discard, in)
		in.Close()
	}()
	raw := make([]byte, 0, 4096)
	for buf := make([]byte, 1024); ; {
		n, err := out.Read(buf)
		if raw = append(raw, buf[:n]...); err != nil {
			break
		}
		if strings.Contains(string(raw), "no new block since 100; ") {
			cancel()
		}
	}
	if !strings.Contains(string(raw), "no new block since 100; this block is from") || !strings.Contains(string(raw), stuck) {
		t.Errorf("%s", raw)
	}
}

// A second copy of the program may start as soon as this one ends
func TestStopWaitsForTheLastCheck(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var state string
	var once sync.Once
	closed := make(chan struct{})
	settings := node(t, func(method string) {
		if method != "eth_getCode" {
			return
		}
		once.Do(func() {
			time.Sleep(200 * time.Millisecond)
			// The check cannot save its result while the file is in use
			db, err := bbolt.Open(state, 0o600, nil)
			if err != nil {
				t.Error(err)
				cancel()
				close(closed)
				return
			}
			time.AfterFunc(500*time.Millisecond, cancel)
			time.AfterFunc(time.Second, func() {
				db.Close()
				close(closed)
			})
		})
	})
	state = filepath.Join(filepath.Dir(settings), "state.db")
	if code := run(ctx, []string{"run", "--config", settings}, os.LookupEnv, io.Discard, io.Discard); code != 0 {
		t.Error(code)
	}
	stack := make([]byte, 1<<20)
	if stack = stack[:runtime.Stack(stack, true)]; bytes.Contains(stack, []byte("(*Watcher).Run")) {
		t.Errorf("a check still runs:\n%s", stack)
	}
	<-closed
}
