package watch

import (
	"github.com/devlab-rwa/rwa-watch/pkg/event"
	"github.com/devlab-rwa/rwa-watch/pkg/store"
)

// Memory is a State that is not saved
type Memory struct{ points []store.Checkpoint }

func (m *Memory) Load(string) ([]store.Checkpoint, error) { return m.points, nil }

func (m *Memory) Save(c store.Commit) ([]event.Event, error) {
	m.points = c.Checkpoints[max(0, len(c.Checkpoints)-2):]
	return c.Events, nil
}
