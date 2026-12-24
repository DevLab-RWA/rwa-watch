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
)

// Queue holds messages until they are delivered. store.Store implements it.
type Queue interface {
	Undelivered() ([]store.Delivery, error)
	Queued(store.Delivery) (bool, error)
	Done(store.Delivery) error
	Retry(store.Delivery) error
}

// Deliver sends the messages that are due. A failed message is kept and tried again later;
// the ones behind it wait, so that a recipient gets events in order.
func Deliver(ctx context.Context, q Queue, senders map[string]sink.Sender, now time.Time, done func(store.Delivery, error)) error {
	list, err := q.Undelivered()
	if err != nil {
		return err
	}
	stuck := map[string]bool{}
	for _, d := range list {
		s := senders[d.Recipient]
		if s == nil || stuck[d.Recipient] {
			continue
		}
		if d.Next.After(now) {
			stuck[d.Recipient] = true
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
		stuck[d.Recipient] = true
		pause := maxPause
		if d.Attempts < 7 {
			pause = min(firstPause<<d.Attempts, maxPause)
		}
		var limit sink.LimitError
		if errors.As(err, &limit) {
			pause = limit.Wait
		}
		d.Attempts++
		d.Next, d.Error = now.Add(pause), err.Error()
		if err := q.Retry(d); err != nil {
			return err
		}
	}
	return nil
}
