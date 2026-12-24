package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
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
