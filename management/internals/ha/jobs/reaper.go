package jobs

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	log "github.com/sirupsen/logrus"
	"go.opentelemetry.io/otel/metric"
	"go.opentelemetry.io/otel/metric/noop"
)

const (
	// DefaultReaperInterval is how often the expired-job reaper sweeps PostgreSQL.
	DefaultReaperInterval = 15 * time.Second
	// DefaultReaperTimeout bounds each database sweep pass.
	DefaultReaperTimeout = 10 * time.Second
	// DefaultExpiredJobReason is recorded on pending jobs that miss their response deadline.
	DefaultExpiredJobReason = "Job expired: peer did not respond before response deadline"
)

// ReaperConfig configures a Reaper.
type ReaperConfig struct {
	Interval time.Duration
	Timeout  time.Duration
	Reason   string
	Meter    metric.Meter
}

// ReaperStats holds atomic counters observed by the expired-job reaper.
type ReaperStats struct {
	JobsReaped int64
	Errors     int64
	Runs       int64
}

type reaperMetrics struct {
	jobsReaped metric.Int64Counter
	errors     metric.Int64Counter
}

func newReaperMetrics(meter metric.Meter) (*reaperMetrics, error) {
	if meter == nil {
		meter = noop.NewMeterProvider().Meter("gannet.ha.jobs")
	}
	m := &reaperMetrics{}
	var err error
	if m.jobsReaped, err = meter.Int64Counter("gannet_ha_jobs_reaped_total"); err != nil {
		return nil, err
	}
	if m.errors, err = meter.Int64Counter("gannet_ha_jobs_reaper_errors_total"); err != nil {
		return nil, err
	}
	return m, nil
}

// Reaper periodically marks pending jobs past their durable response_deadline as
// failed using an idempotent SQL update so crashed origins, crashed owners, or
// silent peers never leave a peer's one-pending-job slot stuck forever.
type Reaper struct {
	store   *Store
	cfg     ReaperConfig
	metrics *reaperMetrics

	mu      sync.Mutex
	started bool
	stopped bool
	cancel  context.CancelFunc
	wg      sync.WaitGroup

	jobsReaped atomic.Int64
	errs       atomic.Int64
	runs       atomic.Int64
}

// NewReaper creates a periodic expired-job Reaper backed by store.
func NewReaper(store *Store, cfg ReaperConfig) (*Reaper, error) {
	if store == nil {
		return nil, errors.New("HA job store is required for expired-job reaper")
	}
	if cfg.Interval <= 0 {
		cfg.Interval = DefaultReaperInterval
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = DefaultReaperTimeout
	}
	if cfg.Reason == "" {
		cfg.Reason = DefaultExpiredJobReason
	}

	metrics, err := newReaperMetrics(cfg.Meter)
	if err != nil {
		return nil, fmt.Errorf("create HA job reaper metrics: %w", err)
	}

	return &Reaper{
		store:   store,
		cfg:     cfg,
		metrics: metrics,
	}, nil
}

// Start runs an immediate sweep and starts the periodic reaper loop. Start is
// idempotent and returns ErrRouterClosed if called after Stop.
func (r *Reaper) Start(ctx context.Context) error {
	r.mu.Lock()
	if r.stopped {
		r.mu.Unlock()
		return ErrRouterClosed
	}
	if r.started {
		r.mu.Unlock()
		return nil
	}
	runCtx, cancel := context.WithCancel(ctx)
	r.started = true
	r.cancel = cancel
	// Guard startup sweep under wg so a concurrent Stop() cannot race on wg.Wait().
	r.wg.Add(1)
	r.mu.Unlock()
	defer r.wg.Done()

	r.ReapOnce(runCtx)

	r.mu.Lock()
	if r.stopped {
		r.mu.Unlock()
		return ErrRouterClosed
	}
	r.wg.Add(1)
	r.mu.Unlock()

	go r.loop(runCtx)
	return nil
}

// Stop cancels the reaper loop and waits for it to exit cleanly. Stop is idempotent.
func (r *Reaper) Stop() {
	r.mu.Lock()
	if r.stopped {
		r.mu.Unlock()
		return
	}
	r.stopped = true
	cancel := r.cancel
	r.cancel = nil
	r.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	r.wg.Wait()
}

// ReapOnce executes a single idempotent sweep of expired pending jobs.
func (r *Reaper) ReapOnce(ctx context.Context) int64 {
	if ctx.Err() != nil {
		return 0
	}
	r.runs.Add(1)

	sweepCtx, cancel := context.WithTimeout(ctx, r.cfg.Timeout)
	defer cancel()

	expired, err := r.store.ExpirePendingJobs(sweepCtx, r.cfg.Reason)
	if err != nil {
		r.errs.Add(1)
		r.metrics.errors.Add(ctx, 1)
		log.WithContext(ctx).Warnf("reap expired HA peer jobs: %v", err)
		return 0
	}
	if expired > 0 {
		r.jobsReaped.Add(expired)
		r.metrics.jobsReaped.Add(ctx, expired)
		log.WithContext(ctx).Infof("reaped %d expired pending peer job(s)", expired)
	}
	return expired
}

// Stats returns a snapshot of reaper counters.
func (r *Reaper) Stats() ReaperStats {
	return ReaperStats{
		JobsReaped: r.jobsReaped.Load(),
		Errors:     r.errs.Load(),
		Runs:       r.runs.Load(),
	}
}

func (r *Reaper) loop(ctx context.Context) {
	defer r.wg.Done()
	ticker := time.NewTicker(r.cfg.Interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			r.ReapOnce(ctx)
		}
	}
}
