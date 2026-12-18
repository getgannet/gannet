package eventstreaming

import (
	"context"

	"github.com/netbirdio/netbird/management/server/activity"
)

// HookedEventStore wraps an activity.Store and forwards every persisted event
// to an asynchronous EventSink without blocking the store write path.
type HookedEventStore struct {
	base activity.Store
	sink EventSink
}

// NewHookedStore wraps base so that successfully saved audit events are enqueued to sink.
func NewHookedStore(base activity.Store, sink EventSink) activity.Store {
	if sink == nil {
		return base
	}
	return &HookedEventStore{
		base: base,
		sink: sink,
	}
}

// Save persists event via the underlying store and asynchronously enqueues the saved copy for streaming.
func (s *HookedEventStore) Save(ctx context.Context, event *activity.Event) (*activity.Event, error) {
	saved, err := s.base.Save(ctx, event)
	if err != nil {
		return nil, err
	}
	if s.sink != nil && saved != nil {
		s.sink.Enqueue(saved)
	}
	return saved, nil
}

// Get delegates event queries to the underlying store.
func (s *HookedEventStore) Get(ctx context.Context, accountID string, offset, limit int, descending bool) ([]*activity.Event, error) {
	return s.base.Get(ctx, accountID, offset, limit, descending)
}

// Close stops the streaming sink and closes the underlying store.
func (s *HookedEventStore) Close(ctx context.Context) error {
	if s.sink != nil {
		s.sink.Stop()
	}
	return s.base.Close(ctx)
}
