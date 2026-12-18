package manager

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netbirdio/netbird/management/internals/modules/notifications"
	"github.com/netbirdio/netbird/management/server/activity"
)

type recordingSender struct {
	mu       sync.Mutex
	sent     []recordedDelivery
	sendFunc func(ctx context.Context, ch *notifications.Channel, p *notifications.NotificationPayload) error
}

type recordedDelivery struct {
	channelID notifications.ChannelID
	payload   *notifications.NotificationPayload
}

func (s *recordingSender) Send(ctx context.Context, ch *notifications.Channel, p *notifications.NotificationPayload) error {
	if s.sendFunc != nil {
		if err := s.sendFunc(ctx, ch, p); err != nil {
			return err
		}
	}
	s.mu.Lock()
	s.sent = append(s.sent, recordedDelivery{channelID: ch.ID, payload: p})
	s.mu.Unlock()
	return nil
}

func (s *recordingSender) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.sent)
}

func (s *recordingSender) snapshot() []recordedDelivery {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]recordedDelivery, len(s.sent))
	copy(out, s.sent)
	return out
}

func TestWorker_AsyncMatchingAndFiltering(t *testing.T) {
	ctx := context.Background()
	repo, _, _ := newTestRepository(t)

	// Enabled channel subscribed to peer.pending.approval.
	require.NoError(t, repo.Create(ctx, &notifications.Channel{
		ID:         "ch-enabled",
		AccountID:  "acc-1",
		Type:       notifications.ChannelTypeWebhook,
		Enabled:    true,
		EventTypes: []notifications.EventType{notifications.EventPeerPendingApproval},
		Target: &notifications.ChannelTarget{
			Webhook: &notifications.WebhookTarget{URL: "https://hooks.example.com/ok"},
		},
	}))

	// Disabled channel subscribed to the same event must not receive deliveries.
	require.NoError(t, repo.Create(ctx, &notifications.Channel{
		ID:         "ch-disabled",
		AccountID:  "acc-1",
		Type:       notifications.ChannelTypeWebhook,
		Enabled:    false,
		EventTypes: []notifications.EventType{notifications.EventPeerPendingApproval},
		Target: &notifications.ChannelTarget{
			Webhook: &notifications.WebhookTarget{URL: "https://hooks.example.com/disabled"},
		},
	}))

	// Enabled channel for a different event must not receive deliveries.
	require.NoError(t, repo.Create(ctx, &notifications.Channel{
		ID:         "ch-other",
		AccountID:  "acc-1",
		Type:       notifications.ChannelTypeWebhook,
		Enabled:    true,
		EventTypes: []notifications.EventType{notifications.EventServiceUserCreate},
		Target: &notifications.ChannelTarget{
			Webhook: &notifications.WebhookTarget{URL: "https://hooks.example.com/other"},
		},
	}))

	sender := &recordingSender{}
	cfg := DefaultConfig()
	cfg.WorkerCount = 2
	cfg.DedupWindow = time.Minute
	w := NewWorker(repo, sender, cfg)
	t.Cleanup(w.Stop)

	ok := w.Enqueue(&activity.Event{
		ID:          1,
		Timestamp:   time.Now().UTC(),
		Activity:    activity.PeerAddedByUser,
		InitiatorID: "user-1",
		TargetID:    "peer-1",
		AccountID:   "acc-1",
		Meta:        map[string]any{"pending_approval": true},
	})
	require.True(t, ok)

	require.Eventually(t, func() bool {
		return sender.count() == 1
	}, 2*time.Second, 10*time.Millisecond)

	deliveries := sender.snapshot()
	assert.Equal(t, notifications.ChannelID("ch-enabled"), deliveries[0].channelID)
	assert.Equal(t, notifications.EventPeerPendingApproval, deliveries[0].payload.EventType)
}

func TestWorker_DeduplicationWindow(t *testing.T) {
	ctx := context.Background()
	repo, _, _ := newTestRepository(t)

	require.NoError(t, repo.Create(ctx, &notifications.Channel{
		ID:         "ch-dedup",
		AccountID:  "acc-1",
		Type:       notifications.ChannelTypeWebhook,
		Enabled:    true,
		EventTypes: []notifications.EventType{notifications.EventUserJoin},
		Target: &notifications.ChannelTarget{
			Webhook: &notifications.WebhookTarget{URL: "https://hooks.example.com/dedup"},
		},
	}))

	sender := &recordingSender{}
	var clockMu sync.Mutex
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)

	cfg := DefaultConfig()
	cfg.WorkerCount = 1
	cfg.DedupWindow = 30 * time.Second
	cfg.NowFunc = func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return now
	}
	w := NewWorker(repo, sender, cfg)
	t.Cleanup(w.Stop)

	ev := &activity.Event{
		Timestamp:   now,
		Activity:    activity.UserJoined,
		InitiatorID: "user-1",
		TargetID:    "user-1",
		AccountID:   "acc-1",
	}

	// Send the same event twice within the 30s dedup window.
	require.True(t, w.Enqueue(ev))
	require.Eventually(t, func() bool { return sender.count() == 1 }, 2*time.Second, 10*time.Millisecond)

	require.True(t, w.Enqueue(ev))
	time.Sleep(50 * time.Millisecond)
	assert.Equal(t, 1, sender.count(), "duplicate event within dedup window must be suppressed")

	// Advance clock past dedup window and resend.
	clockMu.Lock()
	now = now.Add(31 * time.Second)
	clockMu.Unlock()

	require.True(t, w.Enqueue(ev))
	require.Eventually(t, func() bool { return sender.count() == 2 }, 2*time.Second, 10*time.Millisecond)
}

func TestWorker_RetryWithExponentialBackoff(t *testing.T) {
	ctx := context.Background()
	repo, _, _ := newTestRepository(t)

	require.NoError(t, repo.Create(ctx, &notifications.Channel{
		ID:         "ch-retry",
		AccountID:  "acc-1",
		Type:       notifications.ChannelTypeWebhook,
		Enabled:    true,
		EventTypes: []notifications.EventType{notifications.EventUserJoin},
		Target: &notifications.ChannelTarget{
			Webhook: &notifications.WebhookTarget{URL: "https://hooks.example.com/retry"},
		},
	}))

	var attempts atomic.Int32
	var sleepMu sync.Mutex
	var sleeps []time.Duration

	sender := &recordingSender{
		sendFunc: func(_ context.Context, _ *notifications.Channel, _ *notifications.NotificationPayload) error {
			n := attempts.Add(1)
			if n < 3 {
				return newRetryableError(errors.New("temporary 503"))
			}
			return nil
		},
	}

	cfg := DefaultConfig()
	cfg.WorkerCount = 1
	cfg.MaxRetries = 4
	cfg.BaseRetryDelay = 100 * time.Millisecond
	cfg.DedupWindow = 0
	cfg.SleepFunc = func(_ context.Context, d time.Duration) error {
		sleepMu.Lock()
		sleeps = append(sleeps, d)
		sleepMu.Unlock()
		return nil
	}

	w := NewWorker(repo, sender, cfg)
	t.Cleanup(w.Stop)

	require.True(t, w.Enqueue(&activity.Event{
		Timestamp:   time.Now().UTC(),
		Activity:    activity.UserJoined,
		InitiatorID: "user-1",
		TargetID:    "user-1",
		AccountID:   "acc-1",
	}))

	require.Eventually(t, func() bool {
		return sender.count() == 1
	}, 2*time.Second, 10*time.Millisecond)

	assert.Equal(t, int32(3), attempts.Load(), "should succeed on third attempt")
	sleepMu.Lock()
	assert.Equal(t, []time.Duration{100 * time.Millisecond, 200 * time.Millisecond}, sleeps, "backoff must double between retries")
	sleepMu.Unlock()
}

func TestWorker_PermanentErrorDoesNotRetry(t *testing.T) {
	ctx := context.Background()
	repo, _, _ := newTestRepository(t)

	require.NoError(t, repo.Create(ctx, &notifications.Channel{
		ID:         "ch-perm",
		AccountID:  "acc-1",
		Type:       notifications.ChannelTypeWebhook,
		Enabled:    true,
		EventTypes: []notifications.EventType{notifications.EventUserJoin},
		Target: &notifications.ChannelTarget{
			Webhook: &notifications.WebhookTarget{URL: "https://hooks.example.com/perm"},
		},
	}))

	var attempts atomic.Int32
	sender := &recordingSender{
		sendFunc: func(_ context.Context, _ *notifications.Channel, _ *notifications.NotificationPayload) error {
			attempts.Add(1)
			return newPermanentError(errors.New("HTTP 400"))
		},
	}

	cfg := DefaultConfig()
	cfg.WorkerCount = 1
	cfg.MaxRetries = 4
	cfg.BaseRetryDelay = time.Millisecond
	cfg.DedupWindow = 0
	w := NewWorker(repo, sender, cfg)
	t.Cleanup(w.Stop)

	require.True(t, w.Enqueue(&activity.Event{
		Timestamp: time.Now().UTC(),
		Activity:  activity.UserJoined,
		AccountID: "acc-1",
	}))

	require.Eventually(t, func() bool { return attempts.Load() == 1 }, 2*time.Second, 10*time.Millisecond)
	time.Sleep(30 * time.Millisecond)
	assert.Equal(t, int32(1), attempts.Load(), "permanent errors must not be retried")
}

func TestWorker_StopIdempotentAndConcurrentEnqueueSafe(t *testing.T) {
	repo, _, _ := newTestRepository(t)
	sender := &recordingSender{}
	cfg := DefaultConfig()
	cfg.QueueSize = 16
	cfg.WorkerCount = 2

	w := NewWorker(repo, sender, cfg)

	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 25; j++ {
				w.Enqueue(&activity.Event{
					Timestamp: time.Now().UTC(),
					Activity:  activity.UserJoined,
					AccountID: "acc-1",
				})
			}
		}()
	}

	// Stop concurrently from multiple goroutines while producers enqueue.
	var stopWG sync.WaitGroup
	for i := 0; i < 3; i++ {
		stopWG.Add(1)
		go func() {
			defer stopWG.Done()
			w.Stop()
		}()
	}
	stopWG.Wait()
	wg.Wait()

	assert.False(t, w.Enqueue(&activity.Event{Activity: activity.UserJoined, AccountID: "acc-1"}), "stopped worker must reject new events")
}

func TestWorker_DedupMapStrictlyBoundedUnderBurst(t *testing.T) {
	repo, _, _ := newTestRepository(t)
	sender := &recordingSender{}

	var clockMu sync.Mutex
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)

	cfg := DefaultConfig()
	cfg.WorkerCount = 1
	cfg.DedupWindow = time.Hour
	cfg.MaxDedupEntries = 4
	cfg.NowFunc = func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return now
	}
	w := NewWorker(repo, sender, cfg)
	t.Cleanup(w.Stop)

	for i := 0; i < 10; i++ {
		clockMu.Lock()
		now = now.Add(time.Second)
		clockMu.Unlock()
		dup := w.isDuplicate(dedupKey{
			channelID: "ch-1",
			accountID: "acc-1",
			eventType: notifications.EventUserJoin,
			targetID:  string(rune('a' + i)),
		})
		assert.False(t, dup)
	}

	w.dedupMu.Lock()
	size := len(w.dedup)
	w.dedupMu.Unlock()
	assert.LessOrEqual(t, size, 4, "dedup map size must never exceed MaxDedupEntries")
}
