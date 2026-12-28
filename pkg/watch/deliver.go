package watch

import (
	"context"
	"errors"
	"time"

	"github.com/devlab-rwa/rwa-watch/pkg/sink"
	"github.com/devlab-rwa/rwa-watch/pkg/store"
)

const (
	firstPause = 30 * time.Second
	maxPause   = time.Hour
	// A message that failed so often no longer holds up the ones behind it
	patience = 5
)

// Queue holds messages until they are delivered. store.Store implements it.
type Queue interface {
	Undelivered() ([]store.Delivery, error)
	Queued(store.Delivery) (bool, error)
	Done(store.Delivery) error
	Retry(store.Delivery) error
}

// Deliver sends the messages that are due. A failed message is kept and tried again later;
// the ones behind it wait at first, so that a recipient gets events in order.
func Deliver(ctx context.Context, q Queue, senders map[string]sink.Sender, now time.Time, done func(store.Delivery, error)) error {
	list, err := q.Undelivered()
	if err != nil {
		return err
	}
	stuck, failures := map[string]bool{}, map[string]int{}
	for _, d := range list {
		s := senders[d.Recipient]
		if s == nil || stuck[d.Recipient] {
			continue
		}
		if d.Next.After(now) {
			stuck[d.Recipient] = d.Attempts < patience
			continue
		}
		if queued, err := q.Queued(d); err != nil {
			return err
		} else if !queued {
			continue // withdrawn in the meantime
		}
		err := s.Send(ctx, d.Event)
		if ctx.Err() != nil && err != nil {
			return ctx.Err()
		}
		done(d, err)
		if err == nil {
			if err := q.Done(d); err != nil {
				return err
			}
			continue
		}
		pause := maxPause
		if d.Attempts < 7 {
			pause = min(firstPause<<d.Attempts, maxPause)
		}
		var limit sink.LimitError
		if errors.As(err, &limit) {
			pause, stuck[d.Recipient] = limit.Wait, true
		} else {
			d.Attempts++
			failures[d.Recipient]++
			// After a second failure the recipient itself is the likely reason
			stuck[d.Recipient] = d.Attempts < patience || failures[d.Recipient] > 1
		}
		d.Next, d.Error = now.Add(pause), err.Error()
		if err := q.Retry(d); err != nil {
			return err
		}
	}
	return nil
}
