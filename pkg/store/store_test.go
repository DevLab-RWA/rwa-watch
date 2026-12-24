package store

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/devlab-rwa/rwa-watch/pkg/event"
)

func TestDamagedFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.db")
	s := New(path)
	save := func() error {
		_, err := s.Save(Commit{Key: "k", Checkpoints: []Checkpoint{{Block: 1}}, Recipients: []string{"a"}, Events: []event.Event{{ID: "1"}}})
		return err
	}
	if err := save(); err != nil {
		t.Fatal(err)
	}
	good, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	page := os.Getpagesize()
	for name, raw := range map[string][]byte{
		"text":    bytes.Repeat([]byte("x"), len(good)),
		"cut":     good[:100],
		"pages":   append(bytes.Clone(good[:2*page]), bytes.Repeat([]byte{0xff}, len(good)-2*page)...),
		"content": bytes.ReplaceAll(good, []byte("{\"block\""), []byte("}\"block\"")),
	} {
		if err := os.WriteFile(path, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := s.Load("k"); err == nil || !strings.Contains(err.Error(), "is damaged; delete it") {
			t.Errorf("%s: %v", name, err)
		}
	}
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if list, err := s.Load("k"); err != nil || list != nil {
		t.Errorf("%v %v", list, err)
	}
	if err := save(); err != nil {
		t.Error(err)
	}
}
