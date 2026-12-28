package rules

import (
	"context"
	"testing"
	"time"

	"github.com/devlab-rwa/rwa-inspect/pkg/collect"
	"github.com/ethereum/go-ethereum/common"
)

// busy gives 30000 events for each block, and only one block at a time
type busy struct{ collect.Backend }

func (busy) Logs(_ context.Context, _ common.Address, _ []common.Hash, from, to uint64) ([]collect.Log, error) {
	if from != to {
		return nil, collect.ErrTooManyLogs
	}
	return make([]collect.Log, 30_000), nil
}

func TestTooManyEventsInOneCheck(t *testing.T) {
	all, unread, err := Logs(context.Background(), busy{}, common.Address{19: 1}, []string{upgraded}, 1, 10)
	if err != nil || len(all) != 120_000 || len(unread) != 1 || unread[0].From != 5 || unread[0].To != 10 {
		t.Errorf("%d events, unread %+v, %v", len(all), unread, err)
	}
}

// lagging does not have the block for some time
type lagging struct {
	collect.Backend
	ready time.Time
}

func (l lagging) Logs(_ context.Context, a common.Address, _ []common.Hash, _, _ uint64) ([]collect.Log, error) {
	if a == (common.Address{19: 1}) && time.Now().Before(l.ready) {
		return nil, collect.ErrTooManyLogs
	}
	return make([]collect.Log, 1), nil
}

func TestServerWithoutTheNewestBlock(t *testing.T) {
	RefusalPauses = []time.Duration{20 * time.Millisecond, 100 * time.Millisecond}
	all, unread, err := Logs(context.Background(), lagging{ready: time.Now().Add(70 * time.Millisecond)}, common.Address{19: 1}, []string{upgraded, adminChanged}, 5, 5)
	if err != nil || len(all) != 2 || len(unread) != 0 {
		t.Errorf("%d events, unread %+v, %v", len(all), unread, err)
	}
}
