package watch

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/devlab-rwa/rwa-watch/pkg/config"
	"github.com/devlab-rwa/rwa-watch/pkg/store"
	"github.com/devlab-rwa/rwa-watch/schema"
	"github.com/ethereum/go-ethereum/common"
)

func TestFailedChecksAreReported(t *testing.T) {
	s := store.New(t.TempDir() + "/state.db")
	w := &Watcher{Target: config.Target{Name: "test", ChainID: 1, Token: common.Address{19: 1}}, State: s, Recipients: []string{"team"}}
	key := Key(w.Target)
	if _, err := s.Save(store.Commit{Key: key, Checkpoints: []store.Checkpoint{{Block: 7, Hash: "0x1"}}}); err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_800_000_000, 0)
	fresh := func() Result { return Result{Block: 8, Time: uint64(now.Unix())} }
	step := func(after time.Duration, res func() Result, failure error, want ...string) {
		t.Helper()
		now = now.Add(after)
		if err := w.blind(now, res(), failure); err != nil {
			t.Fatal(err)
		}
		list, err := s.Undelivered()
		if err != nil {
			t.Fatal(err)
		}
		if len(list) != len(want) {
			t.Fatalf("%d messages, want %d", len(list), len(want))
		}
		for i, d := range list {
			raw, _ := json.Marshal(d.Event)
			if err := schema.ValidateEvent(raw); err != nil || !strings.Contains(string(d.Event.Severity)+" "+d.Event.Summary, want[i]) || d.Event.Block != 7 {
				t.Errorf("%s %v", raw, err)
			}
			if err := s.Done(d); err != nil {
				t.Fatal(err)
			}
		}
	}
	down := errors.New("the node is down")
	none := func() Result { return Result{} }
	step(0, fresh, nil)
	step(time.Hour, none, down)
	step(2*time.Hour, none, down)
	step(time.Minute, fresh, nil) // it worked in between
	step(time.Hour, none, down)
	step(3*time.Hour, none, down, "high This target could not be checked since 2027-01-15T12:01:00Z. No change is reported until this works again. Reason: the node is down.")
	step(9*time.Hour, none, down)
	step(time.Hour, fresh, nil, "info This target is checked again")
	step(time.Hour, fresh, nil)
	// The node answers, but its newest block gets old
	old := fresh()
	stuck := func() Result { return old }
	step(5*time.Hour, stuck, nil)
	step(2*time.Hour, stuck, nil, "high This target could not be checked since")
	step(time.Hour, fresh, nil, "info This target is checked again")
	if points, err := s.Load(key); err != nil || len(points) != 1 || points[0].Block != 7 {
		t.Errorf("%+v %v", points, err)
	}
	// A reorganization does not withdraw such a message
	zero := uint64(0)
	if notices, err := s.Save(store.Commit{Key: key, Recipients: w.Recipients, Withdraw: &zero}); err != nil || len(notices) != 0 {
		t.Errorf("%+v %v", notices, err)
	}
}

// The very first check fails too, for example with a wrong node address
func TestTargetNeverChecked(t *testing.T) {
	s := store.New(t.TempDir() + "/state.db")
	w := &Watcher{Target: config.Target{Name: "test", ChainID: 1, Token: common.Address{19: 1}}, State: s, Recipients: []string{"team"}}
	now := time.Unix(1_800_000_000, 0)
	for _, after := range []time.Duration{0, 4 * time.Hour} {
		if err := w.blind(now.Add(after), Result{}, errors.New("wrong address")); err != nil {
			t.Fatal(err)
		}
	}
	list, err := s.Undelivered()
	if err != nil || len(list) != 1 {
		t.Fatalf("%+v %v", list, err)
	}
	raw, _ := json.Marshal(list[0].Event)
	if err := schema.ValidateEvent(raw); err != nil {
		t.Errorf("%s %v", raw, err)
	}
	if points, err := s.Load(Key(w.Target)); err != nil || len(points) != 0 {
		t.Errorf("%+v %v", points, err)
	}
}
