package watch_test

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/devlab-rwa/rwa-watch/pkg/event"
	"github.com/devlab-rwa/rwa-watch/pkg/sink"
	"github.com/devlab-rwa/rwa-watch/pkg/store"
	"github.com/devlab-rwa/rwa-watch/pkg/watch"
)

type recorder struct {
	got []string
	err error
}

func (r *recorder) Send(_ context.Context, e event.Event) error {
	if r.err == nil {
		r.got = append(r.got, e.ID)
	}
	return r.err
}

func TestDeliver(t *testing.T) {
	s := store.New(filepath.Join(t.TempDir(), "state.db"))
	if _, err := s.Save(store.Commit{Key: "k", Recipients: []string{"a", "b"}, Events: []event.Event{{ID: "1"}, {ID: "2"}}}); err != nil {
		t.Fatal(err)
	}
	a, b := &recorder{err: errors.New("down")}, &recorder{}
	now := time.Now()
	attempts := 0
	deliver := func(after time.Duration) {
		t.Helper()
		now = now.Add(after)
		if err := watch.Deliver(context.Background(), s, map[string]sink.Sender{"a": a, "b": b}, now, func(store.Delivery, error) { attempts++ }); err != nil {
			t.Fatal(err)
		}
	}
	deliver(0)
	if strings.Join(b.got, "") != "12" || attempts != 3 {
		t.Errorf("%v, %d attempts", b.got, attempts)
	}
	deliver(29 * time.Second)
	if attempts != 3 {
		t.Error("tried again too early")
	}
	deliver(time.Second)
	deliver(59 * time.Second)
	if attempts != 4 {
		t.Error("the pause does not grow")
	}
	list, err := s.Undelivered()
	if err != nil || len(list) != 2 || list[0].Attempts != 2 || list[0].Error != "down" {
		t.Errorf("%+v %v", list, err)
	}
	a.err = nil
	deliver(time.Hour)
	if list, err = s.Undelivered(); err != nil || len(list) != 0 || strings.Join(a.got, "") != "12" {
		t.Errorf("%+v %v %v", list, a.got, err)
	}
}

func TestLock(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.db")
	unlock, err := store.New(path).Lock()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.New(path).Lock(); !errors.Is(err, store.ErrLocked) {
		t.Error(err)
	}
	if list, err := store.New(path).Undelivered(); err != nil || list != nil {
		t.Error(list, err)
	}
	if err := unlock(); err != nil {
		t.Fatal(err)
	}
	if unlock, err = store.New(path).Lock(); err != nil {
		t.Fatal(err)
	}
	unlock()
}
