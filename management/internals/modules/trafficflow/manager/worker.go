package manager

import (
	"context"
	"sync"
	"sync/atomic"
	"time"

	log "github.com/sirupsen/logrus"

	"github.com/netbirdio/netbird/management/internals/modules/trafficflow"
)

// Worker consumes raw flow events from a bounded queue, enriches and persists them in batches,
// invokes registered event hooks, and runs periodic retention cleanup.
type Worker struct {
	repo     trafficflow.Repository
	enricher *Enricher
	cfg      Config

	queue  chan RawFlowEvent
	stopCh chan struct{}

	mu              sync.Mutex
	stopped         bool
	retentionCancel context.CancelFunc
	wg              sync.WaitGroup

	hooksMu sync.RWMutex
	hooks   []trafficflow.EventHook

	dropped atomic.Uint64
}

// NewWorker creates and starts the ingestion batch writer and optional retention cleanup worker.
func NewWorker(repo trafficflow.Repository, enricher *Enricher, cfg Config) *Worker {
	cfg = cfg.withDefaults()
	retentionCtx, retentionCancel := context.WithCancel(context.Background())

	w := &Worker{
		repo:            repo,
		enricher:        enricher,
		cfg:             cfg,
		queue:           make(chan RawFlowEvent, cfg.QueueSize),
		stopCh:          make(chan struct{}),
		retentionCancel: retentionCancel,
	}

	w.wg.Add(1)
	go w.runIngest()

	if cfg.RetentionDays > 0 {
		w.wg.Add(1)
		go w.runRetention(retentionCtx)
	}

	return w
}

// Enqueue attempts to buffer a raw flow event for asynchronous enrichment and persistence.
// It returns false when the worker is stopped or the bounded queue is full (backpressure).
func (w *Worker) Enqueue(raw RawFlowEvent) bool {
	w.mu.Lock()
	if w.stopped {
		w.mu.Unlock()
		return false
	}
	w.mu.Unlock()

	select {
	case w.queue <- raw:
		return true
	default:
		w.dropped.Add(1)
		return false
	}
}

// DroppedCount returns the total number of events rejected due to queue backpressure.
func (w *Worker) DroppedCount() uint64 {
	return w.dropped.Load()
}

// AddEventHook registers a hook called after each persisted traffic event.
func (w *Worker) AddEventHook(hook trafficflow.EventHook) {
	if hook == nil {
		return
	}
	w.hooksMu.Lock()
	w.hooks = append(w.hooks, hook)
	w.hooksMu.Unlock()
}

// CleanupOnce deletes traffic events older than RetentionDays.
func (w *Worker) CleanupOnce(ctx context.Context) (int64, error) {
	if w.cfg.RetentionDays <= 0 {
		return 0, nil
	}
	cutoff := time.Now().UTC().AddDate(0, 0, -w.cfg.RetentionDays)
	deleted, err := w.repo.DeleteOlderThan(ctx, cutoff)
	if err != nil {
		return deleted, err
	}
	if deleted > 0 {
		log.WithContext(ctx).Infof("cleaned up %d traffic events older than %d days", deleted, w.cfg.RetentionDays)
	}
	return deleted, nil
}

// Stop flushes pending queued events within the shutdown budget and waits for all
// background goroutines to exit. Stop is idempotent.
func (w *Worker) Stop() {
	w.mu.Lock()
	if w.stopped {
		w.mu.Unlock()
		return
	}
	w.stopped = true
	retentionCancel := w.retentionCancel
	close(w.stopCh)
	w.mu.Unlock()

	if retentionCancel != nil {
		retentionCancel()
	}
	w.wg.Wait()
}

func (w *Worker) runIngest() {
	defer w.wg.Done()

	ticker := time.NewTicker(w.cfg.FlushInterval)
	defer ticker.Stop()

	batch := make([]RawFlowEvent, 0, w.cfg.BatchSize)
	flush := func() {
		if len(batch) == 0 {
			return
		}
		flushCtx, flushCancel := context.WithTimeout(context.Background(), w.cfg.ShutdownTimeout)
		w.flushBatch(flushCtx, batch)
		flushCancel()
		batch = batch[:0]
	}

	for {
		select {
		case raw := <-w.queue:
			batch = append(batch, raw)
			if len(batch) >= w.cfg.BatchSize {
				flush()
			}
		case <-ticker.C:
			flush()
		case <-w.stopCh:
			for {
				select {
				case raw := <-w.queue:
					batch = append(batch, raw)
					if len(batch) >= w.cfg.BatchSize {
						flush()
					}
				default:
					flush()
					return
				}
			}
		}
	}
}

func (w *Worker) flushBatch(ctx context.Context, rawBatch []RawFlowEvent) {
	enriched := make([]*trafficflow.TrafficEvent, 0, len(rawBatch))
	for _, raw := range rawBatch {
		ev := w.enricher.Enrich(ctx, raw)
		if ev != nil {
			enriched = append(enriched, ev)
		}
	}
	if len(enriched) == 0 {
		return
	}

	if err := w.repo.CreateBatch(ctx, enriched); err != nil {
		log.WithContext(ctx).Errorf("persist traffic event batch (size=%d): %v", len(enriched), err)
		return
	}

	w.notifyHooks(enriched)
}

func (w *Worker) notifyHooks(events []*trafficflow.TrafficEvent) {
	w.hooksMu.RLock()
	if len(w.hooks) == 0 {
		w.hooksMu.RUnlock()
		return
	}
	hooks := make([]trafficflow.EventHook, len(w.hooks))
	copy(hooks, w.hooks)
	w.hooksMu.RUnlock()

	for _, ev := range events {
		for _, hook := range hooks {
			invokeHookSafe(hook, ev)
		}
	}
}

func invokeHookSafe(hook trafficflow.EventHook, ev *trafficflow.TrafficEvent) {
	defer func() {
		if r := recover(); r != nil {
			log.Errorf("traffic event hook panicked: %v", r)
		}
	}()
	hook(ev)
}

func (w *Worker) runRetention(ctx context.Context) {
	defer w.wg.Done()

	if _, err := w.CleanupOnce(ctx); err != nil && ctx.Err() == nil {
		log.WithContext(ctx).Errorf("initial traffic event retention cleanup: %v", err)
	}

	ticker := time.NewTicker(w.cfg.CleanupInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if _, err := w.CleanupOnce(ctx); err != nil && ctx.Err() == nil {
				log.WithContext(ctx).Errorf("periodic traffic event retention cleanup: %v", err)
			}
		}
	}
}
