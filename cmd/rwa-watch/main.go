// Command rwa-watch reports changes of tokens and the contracts around them
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime/debug"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/devlab-rwa/rwa-inspect/pkg/collect"
	"github.com/devlab-rwa/rwa-watch/pkg/config"
	"github.com/devlab-rwa/rwa-watch/pkg/event"
	"github.com/devlab-rwa/rwa-watch/pkg/sink"
	"github.com/devlab-rwa/rwa-watch/pkg/store"
	"github.com/devlab-rwa/rwa-watch/pkg/watch"
)

// Exit statuses
const (
	exitOK     = 0
	exitEvents = 1
	exitFailed = 2
)

// release is set by scripts/build-release.sh
var release string

const usage = `rwa-watch tells you when the rights, code, price or supply of a token change, or the rights and code of another contract.

Usage:
  rwa-watch check   --config <file> [--send-test]
  rwa-watch once    --config <file> [--format text|json]
  rwa-watch run     --config <file>
  rwa-watch replay  --config <file> --target <name> --from-block <n> --to-block <n> [--step <n>] [--format text|json]
  rwa-watch version

check   tests the settings and the nodes and lists undelivered events
once    checks every target one time and prints the events; the exit status is 1 if there are any
run     keeps checking and sends the events to the recipients
replay  shows what the rules would have reported in past blocks; needs an archive node
`

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	os.Exit(run(ctx, os.Args[1:], os.LookupEnv, os.Stdout, os.Stderr))
}

func version() string {
	if release != "" {
		return release
	}
	if info, ok := debug.ReadBuildInfo(); ok && info.Main.Version != "" {
		return info.Main.Version
	}
	return "unknown"
}

type app struct {
	config *config.Config
	store  *store.Store
	stdout io.Writer
	log    func(format string, args ...any)
	json   bool
}

func run(ctx context.Context, args []string, getenv func(string) (string, bool), stdout, stderr io.Writer) int {
	fail := func(err error) int {
		fmt.Fprintln(stderr, "Error:", err)
		return exitFailed
	}
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return exitFailed
	}
	command := args[0]
	switch command {
	case "help", "-h", "--help":
		fmt.Fprint(stdout, usage)
		return exitOK
	case "version", "--version":
		fmt.Fprintln(stdout, "rwa-watch", version())
		return exitOK
	case "check", "once", "run", "replay":
	default:
		return fail(fmt.Errorf("unknown command %q; run rwa-watch help", command))
	}

	flags := flag.NewFlagSet(command, flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	path := flags.String("config", "", "")
	format, target := new(string), new(string)
	sendTest := new(bool)
	var from, to, step uint64
	if command == "once" || command == "replay" {
		flags.StringVar(format, "format", "text", "")
	}
	if command == "check" {
		flags.BoolVar(sendTest, "send-test", false, "")
	}
	if command == "replay" {
		flags.StringVar(target, "target", "", "")
		flags.Uint64Var(&from, "from-block", 0, "")
		flags.Uint64Var(&to, "to-block", 0, "")
		flags.Uint64Var(&step, "step", 0, "")
	}
	if err := flags.Parse(args[1:]); errors.Is(err, flag.ErrHelp) {
		fmt.Fprint(stdout, usage)
		return exitOK
	} else if err != nil {
		return fail(fmt.Errorf("%w; run rwa-watch help", err))
	}
	switch {
	case flags.NArg() > 0:
		return fail(fmt.Errorf("unexpected argument %q; run rwa-watch help", flags.Arg(0)))
	case *path == "":
		return fail(errors.New("--config is required, for example --config config.yaml"))
	case *format != "" && *format != "text" && *format != "json":
		return fail(errors.New("--format must be text or json"))
	}
	c, err := config.Load(*path, getenv)
	if err != nil {
		return fail(fmt.Errorf("the settings in %s have problems:\n%w", *path, err))
	}
	a := &app{config: c, store: store.New(c.State), stdout: stdout, json: *format == "json"}
	var mu sync.Mutex
	a.log = func(format string, args ...any) {
		mu.Lock()
		defer mu.Unlock()
		fmt.Fprintf(stderr, "%s %s\n", time.Now().UTC().Format(time.RFC3339), event.Clean(fmt.Sprintf(format, args...), 2000))
	}

	switch command {
	case "check":
		return a.check(ctx, *sendTest)
	case "replay":
		return a.replay(ctx, *target, from, to, step, fail)
	}
	unlock, err := a.store.Lock()
	if err != nil {
		return fail(err)
	}
	defer unlock()
	if command == "once" {
		return a.once(ctx)
	}
	if err := a.serve(ctx); err != nil {
		return fail(err)
	}
	return exitOK
}

func (a *app) watcher(t config.Target, recipients []string) (*watch.Watcher, error) {
	backend, err := collect.NewHTTPBackend(t.RPC)
	if err != nil {
		return nil, err
	}
	return &watch.Watcher{Target: t, Backend: backend, State: a.store, Recipients: recipients, Version: version()}, nil
}

func (a *app) senders() (map[string]sink.Sender, error) {
	senders := map[string]sink.Sender{}
	for name, r := range a.config.Recipients {
		s, err := sink.New(r, a.stdout)
		if err != nil {
			return nil, err
		}
		senders[name] = s
	}
	return senders, nil
}

func (a *app) deliver(ctx context.Context, senders map[string]sink.Sender, m *watch.Metrics) (failed bool) {
	err := watch.Deliver(ctx, a.store, senders, time.Now(), func(d store.Delivery, err error) {
		if err != nil {
			failed = true
			m.Add("rwa_watch_delivery_failures_total", 1, "recipient", d.Recipient)
			a.log("%s: event %.8s was not delivered and stays in the queue: %v", d.Recipient, d.Event.ID, err)
		}
	})
	if err != nil && ctx.Err() == nil {
		failed = true
		a.log("delivery: %v", err)
	}
	return failed
}

// notes leaves out rules for other token designs; check names them
func notes(res watch.Result) []string {
	return slices.DeleteFunc(slices.Clone(res.Notes), func(n string) bool { return strings.Contains(n, "applies only to") })
}

func describe(res watch.Result) string {
	text := progress(res)
	if at := time.Unix(int64(res.Time), 0); time.Since(at) > watch.StaleAfter {
		text += "; this block is from " + at.UTC().Format(time.RFC3339) + ", so the node may be stuck"
	}
	return text
}

func progress(res watch.Result) string {
	switch {
	case res.Same:
		return fmt.Sprintf("no new block since %d", res.Block)
	case res.First:
		return fmt.Sprintf("first check at block %d; later checks are compared with it", res.Block)
	}
	return fmt.Sprintf("checked up to block %d, events: %d", res.Block, len(res.Events))
}

func (a *app) once(ctx context.Context) int {
	status := exitOK
	for _, t := range a.config.Targets {
		// Events are printed here, so recipients of the type stdout would repeat them
		recipients := slices.DeleteFunc(slices.Clone(t.Notify), func(name string) bool { return a.config.Recipients[name].Type == "stdout" })
		w, err := a.watcher(t, recipients)
		var res watch.Result
		if err == nil {
			a.log("%s: reading the chain, this can take a few minutes", t.Name)
			res, err = w.Cycle(ctx)
		}
		if err != nil {
			a.log("%s: the check failed: %v", t.Name, err)
			status = exitFailed
			continue
		}
		a.log("%s: %s", t.Name, describe(res))
		for _, n := range notes(res) {
			a.log("%s: %s", t.Name, n)
		}
		for _, e := range res.Events {
			if err := sink.Print(a.stdout, e, a.json); err != nil {
				a.log("printing an event: %v", err)
				status = exitFailed
			}
		}
		if len(res.Events) > 0 && status == exitOK {
			status = exitEvents
		}
	}
	senders, err := a.senders()
	if err != nil {
		a.log("%v", err)
		return exitFailed
	}
	if a.deliver(ctx, senders, &watch.Metrics{}) {
		status = exitFailed
	}
	return status
}

func (a *app) serve(ctx context.Context) error {
	senders, err := a.senders()
	if err != nil {
		return err
	}
	metrics := &watch.Metrics{}
	ctx, cancel := context.WithCancel(ctx)
	var wg sync.WaitGroup
	defer wg.Wait() // the state file stays locked until the last check ends
	defer cancel()
	if a.config.Metrics != "" {
		listener, err := net.Listen("tcp", a.config.Metrics)
		if err != nil {
			return fmt.Errorf("the metrics address: %w", err)
		}
		server := &http.Server{Handler: metrics, ReadHeaderTimeout: 5 * time.Second}
		wg.Go(func() { _ = server.Serve(listener) })
		defer server.Close()
		a.log("metrics are at http://%s/metrics", listener.Addr())
	}
	wake := make(chan struct{}, 1)
	for _, t := range a.config.Targets {
		w, err := a.watcher(t, t.Notify)
		if err != nil {
			return err
		}
		last := ""
		wg.Go(func() {
			w.Run(ctx, func(res watch.Result, err error) {
				if err != nil {
					metrics.Add("rwa_watch_check_failures_total", 1, "target", t.Name)
					a.log("%s: the check failed and will be repeated: %v", t.Name, err)
					return
				}
				metrics.Set("rwa_watch_last_success_timestamp_seconds", float64(time.Now().Unix()), "target", t.Name)
				metrics.Set("rwa_watch_last_block", float64(res.Block), "target", t.Name)
				metrics.Set("rwa_watch_last_block_timestamp_seconds", float64(res.Time), "target", t.Name)
				if !res.Same || time.Since(time.Unix(int64(res.Time), 0)) > watch.StaleAfter {
					a.log("%s: %s", t.Name, describe(res))
					list := notes(res)
					if now := strings.Join(list, "\n"); now != last {
						last = now
						for _, n := range list {
							a.log("%s: %s", t.Name, n)
						}
					}
				}
				for _, e := range res.Events {
					metrics.Add("rwa_watch_events_total", 1, "target", t.Name, "rule", e.Rule, "severity", string(e.Severity))
				}
				select {
				case wake <- struct{}{}:
				default:
				}
			})
		})
	}
	a.log("targets to watch: %d; press Ctrl+C to stop", len(a.config.Targets))
	for {
		a.deliver(ctx, senders, metrics)
		waiting := map[string]int{}
		if list, err := a.store.Undelivered(); err == nil {
			for _, d := range list {
				waiting[d.Recipient]++
			}
			for name := range a.config.Recipients {
				metrics.Set("rwa_watch_undelivered_events", float64(waiting[name]), "recipient", name)
			}
		}
		select {
		case <-ctx.Done():
			a.log("stopping")
			return nil
		case <-wake:
		case <-time.After(10 * time.Second):
		}
	}
}

func (a *app) check(ctx context.Context, sendTest bool) int {
	status := exitOK
	problem := func(format string, args ...any) {
		status = exitFailed
		fmt.Fprintf(a.stdout, "PROBLEM  "+format+"\n", args...)
	}
	fmt.Fprintln(a.stdout, "OK       the settings are valid")
	if info, err := os.Stat(filepath.Dir(a.config.State)); err != nil || !info.IsDir() {
		problem("the folder for the state file does not exist: %s", filepath.Dir(a.config.State))
	}
	for _, t := range a.config.Targets {
		w, err := a.watcher(t, nil)
		var res watch.Result
		if err == nil {
			a.log("%s: reading the chain, this can take a few minutes", t.Name)
			w.State = &watch.Memory{}
			res, err = w.Cycle(ctx)
		}
		if err != nil {
			problem("%s: %v", t.Name, err)
			continue
		}
		fmt.Fprintf(a.stdout, "OK       %s: read at block %d\n", t.Name, res.Block)
		for _, n := range res.Notes {
			fmt.Fprintf(a.stdout, "note     %s: %s\n", t.Name, event.Clean(n, 500))
		}
	}
	if sendTest {
		a.sendTest(ctx, problem)
	}
	list, err := a.store.Undelivered()
	if err != nil {
		problem("%v", err)
	}
	for _, d := range list {
		fmt.Fprintf(a.stdout, "waiting  %s: event %.8s, %d attempts, %s\n", d.Recipient, d.Event.ID, d.Attempts, event.Clean(d.Event.Summary+" "+d.Error, 300))
	}
	if len(list) == 0 && err == nil {
		fmt.Fprintln(a.stdout, "OK       no events wait for delivery")
	}
	return status
}

func (a *app) sendTest(ctx context.Context, problem func(string, ...any)) {
	senders, err := a.senders()
	if err != nil {
		problem("%v", err)
		return
	}
	done := map[string]bool{}
	for _, t := range a.config.Targets {
		for _, name := range t.Notify {
			if done[name] {
				continue
			}
			done[name] = true
			now := time.Now().UTC().Format(time.RFC3339)
			e := event.Event{Schema: event.Schema, ID: event.ID("test", name, now), Target: t.Name, Rule: "test", Severity: event.Info,
				Subject: event.Subject{ChainID: t.ChainID, Address: t.Token.Hex()}, ObservedAt: now, Summary: "This is a test message. Nothing happened.",
				Before: map[string]any{}, After: map[string]any{}, Evidence: event.None}
			if err := senders[name].Send(ctx, e); err != nil {
				problem("%s: %v", name, err)
			} else {
				fmt.Fprintf(a.stdout, "OK       %s: a test message was sent\n", name)
			}
		}
	}
}

func (a *app) replay(ctx context.Context, name string, from, to, step uint64, fail func(error) int) int {
	i := slices.IndexFunc(a.config.Targets, func(t config.Target) bool { return t.Name == name || name == "" && len(a.config.Targets) == 1 })
	switch {
	case i < 0:
		return fail(errors.New("--target must be the name of one of the targets"))
	case from == 0 || to <= from:
		return fail(errors.New("--from-block and --to-block are required, and the first must be smaller"))
	}
	if step == 0 {
		step = max(1, (to-from)/20)
	}
	w, err := a.watcher(a.config.Targets[i], nil)
	if err != nil {
		return fail(err)
	}
	w.State = &watch.Memory{}
	status, noted := exitOK, map[string]bool{}
	err = w.Replay(ctx, from, to, step, func(res watch.Result) {
		a.log("%s: %s", w.Target.Name, progress(res))
		for _, n := range notes(res) {
			if !noted[n] {
				noted[n] = true
				a.log("%s: %s", w.Target.Name, n)
			}
		}
		for _, e := range res.Events {
			status = exitEvents
			if err := sink.Print(a.stdout, e, a.json); err != nil {
				a.log("printing an event: %v", err)
			}
		}
	})
	if err != nil {
		return fail(err)
	}
	return status
}
