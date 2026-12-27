package eventstreaming

import (
	"context"
	"maps"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	log "github.com/sirupsen/logrus"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"

	"github.com/netbirdio/netbird/management/server/activity"
)

const (
	defaultQueueSize      = 1024
	defaultWorkers        = 4
	defaultMaxAttempts    = 4
	defaultInitialBackoff = 250 * time.Millisecond
	defaultMaxBackoff     = 5 * time.Second
	defaultCacheTTL       = 30 * time.Second
	defaultAttemptTimeout = 10 * time.Second
)

// DispatcherOptions configures the asynchronous event streaming dispatcher.
type DispatcherOptions struct {
	QueueSize         int
	Workers           int
	MaxAttempts       int
	InitialBackoff    time.Duration
	MaxBackoff        time.Duration
	CacheTTL          time.Duration
	AttemptTimeout    time.Duration
	HTTPClient        *http.Client
	Sender            Sender
	Meter             metric.Meter
	ValidationOptions ValidationOptions
}

type cachedIntegrations struct {
	items     []*Integration
	expiresAt time.Time
}

type dispatcherMetrics struct {
	dropped   metric.Int64Counter
	delivered metric.Int64Counter
	failed    metric.Int64Counter
}

func newDispatcherMetrics(meter metric.Meter) *dispatcherMetrics {
	if meter == nil {
		return nil
	}
	dropped, err := meter.Int64Counter(
		"management_event_streaming_dropped_total",
		metric.WithDescription("Total number of audit events dropped due to a full streaming queue"),
		metric.WithUnit("{event}"),
	)
	if err != nil {
		log.Warnf("register event streaming dropped metric: %v", err)
		return nil
	}
	delivered, err := meter.Int64Counter(
		"management_event_streaming_delivered_total",
		metric.WithDescription("Total number of audit events delivered to streaming destinations"),
		metric.WithUnit("{event}"),
	)
	if err != nil {
		log.Warnf("register event streaming delivered metric: %v", err)
		return nil
	}
	failed, err := meter.Int64Counter(
		"management_event_streaming_failed_total",
		metric.WithDescription("Total number of audit event deliveries that failed after retries"),
		metric.WithUnit("{event}"),
	)
	if err != nil {
		log.Warnf("register event streaming failed metric: %v", err)
		return nil
	}
	return &dispatcherMetrics{
		dropped:   dropped,
		delivered: delivered,
		failed:    failed,
	}
}

// Dispatcher asynchronously fans out saved audit events to enabled integrations
// using a bounded queue, a fixed worker pool, and exponential backoff retries.
type Dispatcher struct {
	repo           Repository
	sender         Sender
	queue          chan StreamEvent
	maxAttempts    int
	initialBackoff time.Duration
	maxBackoff     time.Duration
	cacheTTL       time.Duration
	attemptTimeout time.Duration
	metrics        *dispatcherMetrics

	dropped   atomic.Int64
	delivered atomic.Int64
	failed    atomic.Int64

	mu       sync.RWMutex
	stopped  bool
	cancel   context.CancelFunc
	cache    map[string]cachedIntegrations
	cacheGen uint64

	wg sync.WaitGroup
}

// NewDispatcher creates and starts a bounded async event streaming dispatcher.
func NewDispatcher(repo Repository, opts DispatcherOptions) *Dispatcher {
	queueSize := opts.QueueSize
	if queueSize <= 0 {
		queueSize = defaultQueueSize
	}
	workers := opts.Workers
	if workers <= 0 {
		workers = defaultWorkers
	}
	maxAttempts := opts.MaxAttempts
	if maxAttempts <= 0 {
		maxAttempts = defaultMaxAttempts
	}
	initialBackoff := opts.InitialBackoff
	if initialBackoff <= 0 {
		initialBackoff = defaultInitialBackoff
	}
	maxBackoff := opts.MaxBackoff
	if maxBackoff <= 0 {
		maxBackoff = defaultMaxBackoff
	}
	cacheTTL := opts.CacheTTL
	if cacheTTL <= 0 {
		cacheTTL = defaultCacheTTL
	}
	attemptTimeout := opts.AttemptTimeout
	if attemptTimeout <= 0 {
		attemptTimeout = defaultAttemptTimeout
	}

	sender := opts.Sender
	if sender == nil {
		client := opts.HTTPClient
		if client == nil {
			client = newDefaultHTTPClient(attemptTimeout, opts.ValidationOptions.AllowPrivateURLs)
		}
		sender = newRouterSender(client, opts.ValidationOptions)
	}

	ctx, cancel := context.WithCancel(context.Background())
	queue := make(chan StreamEvent, queueSize)

	d := &Dispatcher{
		repo:           repo,
		sender:         sender,
		queue:          queue,
		maxAttempts:    maxAttempts,
		initialBackoff: initialBackoff,
		maxBackoff:     maxBackoff,
		cacheTTL:       cacheTTL,
		attemptTimeout: attemptTimeout,
		metrics:        newDispatcherMetrics(opts.Meter),
		cancel:         cancel,
		cache:          make(map[string]cachedIntegrations),
	}

	for range workers {
		d.wg.Add(1)
		go d.worker(ctx, queue)
	}

	return d
}

// Enqueue submits an audit event to the bounded delivery queue without blocking.
// It returns false when the dispatcher is stopped, the event is invalid, or the queue is full.
func (d *Dispatcher) Enqueue(event *activity.Event) bool {
	if event == nil || event.AccountID == "" {
		return false
	}

	return d.EnqueueStreamEvent(NewStreamEvent(event))
}

// EnqueueStreamEvent submits a pre-built StreamEvent (such as an audit or network traffic event)
// to the bounded delivery queue without blocking.
// It returns false when the dispatcher is stopped, the event has no account ID, or the queue is full.
func (d *Dispatcher) EnqueueStreamEvent(event StreamEvent) bool {
	if event.AccountID == "" {
		return false
	}

	cp := cloneStreamEvent(event)

	d.mu.RLock()
	if d.stopped {
		d.mu.RUnlock()
		return false
	}

	select {
	case d.queue <- cp:
		d.mu.RUnlock()
		return true
	default:
		d.mu.RUnlock()
		d.dropped.Add(1)
		if d.metrics != nil {
			d.metrics.dropped.Add(context.Background(), 1)
		}
		log.WithFields(log.Fields{
			"account_id":    cp.AccountID,
			"activity_code": cp.ActivityCode,
			"event_id":      cp.ID,
		}).Warn("event streaming queue is full, dropping stream event")
		return false
	}
}

func cloneStreamEvent(event StreamEvent) StreamEvent {
	if len(event.Meta) > 0 {
		event.Meta = cloneMetaMap(event.Meta)
	}
	return event
}

func cloneMetaMap(src map[string]any) map[string]any {
	dst := maps.Clone(src)
	for k, v := range dst {
		if nested, ok := v.(map[string]any); ok {
			dst[k] = cloneMetaMap(nested)
		}
	}
	return dst
}

// InvalidateAccount evicts cached integrations for accountID so CRUD updates take effect immediately.
func (d *Dispatcher) InvalidateAccount(accountID string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.cacheGen++
	if !d.stopped && d.cache != nil {
		delete(d.cache, accountID)
	}
}

// Stop cancels in-flight deliveries, releases cached state, and waits for all workers to exit.
// Stop is idempotent and safe to call concurrently.
func (d *Dispatcher) Stop() {
	d.mu.Lock()
	var cancel context.CancelFunc
	if !d.stopped {
		d.stopped = true
		cancel = d.cancel
		d.cancel = nil
		d.cache = nil
	}
	d.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	d.wg.Wait()
}

// DroppedCount returns the total number of events dropped due to queue saturation.
func (d *Dispatcher) DroppedCount() int64 {
	return d.dropped.Load()
}

// DeliveredCount returns the total number of successful destination deliveries.
func (d *Dispatcher) DeliveredCount() int64 {
	return d.delivered.Load()
}

// FailedCount returns the total number of destination deliveries that failed after retries.
func (d *Dispatcher) FailedCount() int64 {
	return d.failed.Load()
}

func (d *Dispatcher) worker(ctx context.Context, queue <-chan StreamEvent) {
	defer d.wg.Done()
	for {
		select {
		case <-ctx.Done():
			return
		case event := <-queue:
			d.processEvent(ctx, event)
		}
	}
}

func (d *Dispatcher) processEvent(ctx context.Context, streamEvent StreamEvent) {
	integrations, err := d.getEnabledIntegrations(ctx, streamEvent.AccountID)
	if err != nil {
		if ctx.Err() == nil {
			log.WithFields(log.Fields{
				"account_id":    streamEvent.AccountID,
				"activity_code": streamEvent.ActivityCode,
				"event_id":      streamEvent.ID,
			}).Warnf("load event streaming integrations: %v", err)
		}
		return
	}
	if len(integrations) == 0 {
		return
	}

	eventType := streamEvent.EffectiveEventType()
	for _, integration := range integrations {
		if ctx.Err() != nil {
			return
		}
		if !integration.SubscribesTo(eventType) {
			continue
		}
		d.deliverWithRetry(ctx, integration, streamEvent)
	}
}

func (d *Dispatcher) getEnabledIntegrations(ctx context.Context, accountID string) ([]*Integration, error) {
	now := time.Now()

	d.mu.RLock()
	if d.stopped {
		d.mu.RUnlock()
		return nil, context.Canceled
	}
	if entry, ok := d.cache[accountID]; ok && now.Before(entry.expiresAt) {
		items := entry.items
		d.mu.RUnlock()
		return items, nil
	}
	gen := d.cacheGen
	d.mu.RUnlock()

	items, err := d.repo.ListEnabledByAccount(ctx, accountID)
	if err != nil {
		return nil, err
	}

	d.mu.Lock()
	if !d.stopped && d.cache != nil && d.cacheGen == gen {
		d.cache[accountID] = cachedIntegrations{
			items:     items,
			expiresAt: time.Now().Add(d.cacheTTL),
		}
	}
	d.mu.Unlock()

	return items, nil
}

func (d *Dispatcher) deliverWithRetry(ctx context.Context, integration *Integration, event StreamEvent) {
	backoff := d.initialBackoff
	var lastErr error

	for attempt := 1; attempt <= d.maxAttempts; attempt++ {
		if ctx.Err() != nil {
			return
		}

		attemptCtx, cancel := context.WithTimeout(ctx, d.attemptTimeout)
		err := d.sender.Send(attemptCtx, integration, event)
		cancel()
		if err == nil {
			d.delivered.Add(1)
			if d.metrics != nil {
				d.metrics.delivered.Add(context.Background(), 1,
					metric.WithAttributes(attribute.String("platform", string(integration.Platform))))
			}
			return
		}

		lastErr = err
		if !isRetryableError(err) || attempt == d.maxAttempts {
			break
		}

		timer := time.NewTimer(backoff)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}

		backoff *= 2
		if backoff > d.maxBackoff {
			backoff = d.maxBackoff
		}
	}

	if ctx.Err() != nil {
		return
	}

	d.failed.Add(1)
	if d.metrics != nil {
		d.metrics.failed.Add(context.Background(), 1,
			metric.WithAttributes(attribute.String("platform", string(integration.Platform))))
	}
	log.WithFields(log.Fields{
		"account_id":     integration.AccountID,
		"integration_id": integration.ID,
		"platform":       integration.Platform,
		"event_id":       event.ID,
	}).Warnf("deliver audit event failed: %v", lastErr)
}
