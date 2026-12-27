package manager

import (
	"context"
	"sync"
	"sync/atomic"
	"time"

	log "github.com/sirupsen/logrus"

	"github.com/netbirdio/netbird/management/internals/modules/notifications"
	"github.com/netbirdio/netbird/management/server/activity"
)

const defaultChannelCacheTTL = 30 * time.Second

type cachedChannels struct {
	items     []*notifications.Channel
	expiresAt time.Time
}

type dedupKey struct {
	channelID   notifications.ChannelID
	accountID   notifications.AccountID
	eventType   notifications.EventType
	initiatorID string
	targetID    string
}

// Worker consumes audit events asynchronously from a bounded queue, matches
// enabled notification channels, deduplicates identical alerts within a short
// window, and retries transient transport errors with exponential backoff.
type Worker struct {
	repo            notifications.Repository
	sender          Sender
	queue           chan *activity.Event
	dedupWindow     time.Duration
	maxDedupEntries int
	maxRetries      int
	baseRetryDelay  time.Duration
	attemptTimeout  time.Duration
	nowFn           func() time.Time
	sleepFn         func(ctx context.Context, d time.Duration) error

	dedupMu sync.Mutex
	dedup   map[dedupKey]time.Time

	cacheMu  sync.RWMutex
	cacheTTL time.Duration
	cache    map[notifications.AccountID]cachedChannels

	stopped  atomic.Bool
	stopOnce sync.Once
	cancel   context.CancelFunc
	wg       sync.WaitGroup
}

// NewWorker creates and starts an asynchronous notification worker.
func NewWorker(repo notifications.Repository, sender Sender, cfg Config) *Worker {
	cfg = cfg.withDefaults()
	ctx, cancel := context.WithCancel(context.Background())

	nowFn := cfg.NowFunc
	if nowFn == nil {
		nowFn = time.Now
	}
	sleepFn := cfg.SleepFunc
	if sleepFn == nil {
		sleepFn = sleepWithContext
	}

	w := &Worker{
		repo:            repo,
		sender:          sender,
		queue:           make(chan *activity.Event, cfg.QueueSize),
		dedupWindow:     cfg.DedupWindow,
		maxDedupEntries: cfg.MaxDedupEntries,
		maxRetries:      cfg.MaxRetries,
		baseRetryDelay:  cfg.BaseRetryDelay,
		attemptTimeout:  cfg.AttemptTimeout,
		nowFn:           nowFn,
		sleepFn:         sleepFn,
		dedup:           make(map[dedupKey]time.Time),
		cacheTTL:        defaultChannelCacheTTL,
		cache:           make(map[notifications.AccountID]cachedChannels),
		cancel:          cancel,
	}

	for i := 0; i < cfg.WorkerCount; i++ {
		w.wg.Add(1)
		go func(workerCtx context.Context, q <-chan *activity.Event) {
			defer w.wg.Done()
			w.run(workerCtx, q)
		}(ctx, w.queue)
	}

	return w
}

// Enqueue submits an activity event for asynchronous notification processing.
// It never blocks the caller; events are dropped when the worker is stopped or the queue is full.
func (w *Worker) Enqueue(event *activity.Event) bool {
	if event == nil || event.AccountID == "" {
		return false
	}
	if w.stopped.Load() {
		return false
	}

	eventCopy := event.Copy()
	select {
	case w.queue <- eventCopy:
		return true
	default:
		log.WithFields(log.Fields{
			"account_id": eventCopy.AccountID,
			"activity":   eventCopy.Activity.StringCode(),
		}).Warn("notification queue is full, dropping audit event")
		return false
	}
}

// Stop cancels all worker goroutines, waits for them to exit, and clears internal state.
// Stop is idempotent and concurrent callers wait until shutdown completes.
func (w *Worker) Stop() {
	w.stopOnce.Do(func() {
		w.stopped.Store(true)
		w.cancel()
		w.wg.Wait()

		w.dedupMu.Lock()
		clear(w.dedup)
		w.dedup = nil
		w.dedupMu.Unlock()

		w.cacheMu.Lock()
		clear(w.cache)
		w.cache = nil
		w.cacheMu.Unlock()
	})
}

// InvalidateAccount evicts cached notification channels for accountID.
func (w *Worker) InvalidateAccount(accountID notifications.AccountID) {
	if w == nil || accountID == "" {
		return
	}
	w.cacheMu.Lock()
	if w.cache != nil {
		delete(w.cache, accountID)
	}
	w.cacheMu.Unlock()
}

func (w *Worker) listEnabledChannels(ctx context.Context, accountID notifications.AccountID) ([]*notifications.Channel, error) {
	now := w.nowFn()
	w.cacheMu.RLock()
	if w.cache != nil {
		if entry, ok := w.cache[accountID]; ok && now.Before(entry.expiresAt) {
			items := entry.items
			w.cacheMu.RUnlock()
			return items, nil
		}
	}
	w.cacheMu.RUnlock()

	channels, err := w.repo.ListEnabledByAccount(ctx, accountID)
	if err != nil {
		return nil, err
	}

	w.cacheMu.Lock()
	if w.cache != nil && !w.stopped.Load() {
		w.cache[accountID] = cachedChannels{
			items:     channels,
			expiresAt: now.Add(w.cacheTTL),
		}
	}
	w.cacheMu.Unlock()
	return channels, nil
}

func (w *Worker) run(ctx context.Context, queue <-chan *activity.Event) {
	for {
		select {
		case <-ctx.Done():
			return
		case event := <-queue:
			w.processEvent(ctx, event)
		}
	}
}

func (w *Worker) processEvent(ctx context.Context, event *activity.Event) {
	matchedTypes := notifications.MatchEventTypes(event)
	if len(matchedTypes) == 0 {
		return
	}

	accountID := notifications.AccountID(event.AccountID)
	channels, err := w.listEnabledChannels(ctx, accountID)
	if err != nil {
		if ctx.Err() == nil {
			log.WithContext(ctx).WithField("account_id", accountID).Warnf("failed to load notification channels: %v", err)
		}
		return
	}
	if len(channels) == 0 {
		return
	}

	for _, ch := range channels {
		if !ch.Enabled || !ch.HasDeliveryTarget() {
			continue
		}
		matched, ok := firstSubscribedEventType(ch, matchedTypes)
		if !ok {
			continue
		}

		key := dedupKey{
			channelID:   ch.ID,
			accountID:   accountID,
			eventType:   matched,
			initiatorID: event.InitiatorID,
			targetID:    event.TargetID,
		}
		if w.isDuplicate(key) {
			continue
		}

		payload := notifications.NewPayload(event, matched)
		if err := w.deliverWithRetry(ctx, ch, payload); err != nil {
			if ctx.Err() == nil {
				log.WithContext(ctx).WithFields(log.Fields{
					"account_id":   accountID,
					"channel_id":   ch.ID,
					"channel_type": ch.Type,
					"event_type":   matched,
				}).Warnf("failed to deliver notification: %v", err)
			}
		}
	}
}

func firstSubscribedEventType(ch *notifications.Channel, matched []notifications.EventType) (notifications.EventType, bool) {
	for _, et := range matched {
		if ch.SubscribesTo(et) {
			return et, true
		}
	}
	return "", false
}

func (w *Worker) isDuplicate(key dedupKey) bool {
	if w.dedupWindow <= 0 {
		return false
	}

	now := w.nowFn()
	w.dedupMu.Lock()
	defer w.dedupMu.Unlock()

	if w.dedup == nil {
		return true
	}

	if lastSent, exists := w.dedup[key]; exists && now.Sub(lastSent) < w.dedupWindow {
		return true
	}

	if len(w.dedup) >= w.maxDedupEntries {
		for k, ts := range w.dedup {
			if now.Sub(ts) >= w.dedupWindow {
				delete(w.dedup, k)
			}
		}
		for len(w.dedup) >= w.maxDedupEntries {
			evictOldestDedupEntry(w.dedup)
		}
	}

	w.dedup[key] = now
	return false
}

func evictOldestDedupEntry(m map[dedupKey]time.Time) {
	var oldestKey dedupKey
	var oldestTime time.Time
	first := true
	for k, ts := range m {
		if first || ts.Before(oldestTime) {
			oldestKey = k
			oldestTime = ts
			first = false
		}
	}
	if !first {
		delete(m, oldestKey)
	}
}

func (w *Worker) deliverWithRetry(ctx context.Context, channel *notifications.Channel, payload *notifications.NotificationPayload) error {
	var lastErr error
	delay := w.baseRetryDelay

	for attempt := 0; attempt < w.maxRetries; attempt++ {
		if ctx.Err() != nil {
			return ctx.Err()
		}

		attemptCtx, cancel := context.WithTimeout(ctx, w.attemptTimeout)
		err := w.sender.Send(attemptCtx, channel, payload)
		cancel()
		if err == nil {
			return nil
		}
		lastErr = err

		if !isRetryableError(err) || attempt+1 >= w.maxRetries {
			return lastErr
		}

		if err := w.sleepFn(ctx, delay); err != nil {
			return err
		}
		delay *= 2
	}

	return lastErr
}

func sleepWithContext(ctx context.Context, d time.Duration) error {
	timer := time.NewTimer(d)
	defer timer.Stop()

	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}
