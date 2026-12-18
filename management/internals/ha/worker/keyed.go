package worker

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"sync"
	"time"

	log "github.com/sirupsen/logrus"

	"github.com/netbirdio/netbird/management/internals/ha/lease"
)

const (
	// DefaultKeyedLeaseTTL is the default lease TTL for one-shot keyed tasks and
	// leased scheduler callbacks.
	DefaultKeyedLeaseTTL = 30 * time.Second

	// DefaultContentionRetryInterval is how long a leased scheduler waits before
	// retrying a callback when another replica currently holds the keyed lease or
	// a transient database error prevented lease acquisition.
	DefaultContentionRetryInterval = 5 * time.Second

	maxRawKeyedTaskLen = 200
	maxNamespaceLen    = 120
)

// KeyedTaskName constructs a deterministic, bounded-length PostgreSQL lease
// task name for a (namespace, key) pair. Long or non-ASCII keys are SHA-256
// hashed so the task name never exceeds worker_leases.task_name (varchar(255)).
func KeyedTaskName(namespace, key string) (lease.TaskName, error) {
	if namespace == "" {
		return "", errors.New("keyed lease namespace is required")
	}
	if key == "" {
		return "", errors.New("keyed lease key is required")
	}
	if len(namespace) > maxNamespaceLen || !isSafeTaskToken(namespace) {
		return "", fmt.Errorf("invalid keyed lease namespace %q", namespace)
	}

	raw := namespace + ":" + key
	if len(raw) <= maxRawKeyedTaskLen && isSafeTaskToken(key) {
		return lease.TaskName(raw), nil
	}

	sum := sha256.Sum256([]byte(key))
	return lease.TaskName(namespace + ":sha256:" + hex.EncodeToString(sum[:])), nil
}

func isSafeTaskToken(s string) bool {
	for i := range len(s) {
		c := s[i]
		if c < 0x21 || c > 0x7e {
			return false
		}
	}
	return true
}

// KeyedExecutor runs one-shot keyed callbacks under a per-key PostgreSQL lease.
type KeyedExecutor struct {
	mgr     *lease.Manager
	metrics *Metrics
}

// NewKeyedExecutor creates a KeyedExecutor backed by mgr and optional metrics.
func NewKeyedExecutor(mgr *lease.Manager, metrics *Metrics) (*KeyedExecutor, error) {
	if mgr == nil {
		return nil, errors.New("lease manager is required")
	}
	return &KeyedExecutor{
		mgr:     mgr,
		metrics: metrics,
	}, nil
}

// RunOnce attempts to acquire the keyed lease for (namespace, key), runs work
// with a lease-bound context and FencingToken, and releases the lease on return.
// When another replica already holds the keyed lease, RunOnce returns (false, nil).
func (e *KeyedExecutor) RunOnce(
	ctx context.Context,
	namespace string,
	key string,
	ttl time.Duration,
	work func(ctx context.Context, held lease.Lease) error,
) (bool, error) {
	if work == nil {
		return false, errors.New("work callback is required")
	}
	taskName, err := KeyedTaskName(namespace, key)
	if err != nil {
		return false, err
	}
	if ttl <= 0 {
		ttl = DefaultKeyedLeaseTTL
	}

	executed := false
	err = e.mgr.AcquireAndRun(ctx, lease.RunConfig{
		TaskName: taskName,
		TTL:      ttl,
	}, func(workCtx context.Context, held lease.Lease) error {
		executed = true
		e.metrics.incActive(workCtx, held.TaskName)
		defer e.metrics.decActive(context.WithoutCancel(workCtx), held.TaskName)
		return work(workCtx, held)
	})
	if errors.Is(err, lease.ErrLeaseNotAcquired) {
		return false, nil
	}
	return executed, err
}

// Scheduler mirrors management/server.Scheduler so LeasedScheduler can wrap
// DefaultScheduler without introducing an import cycle.
type Scheduler interface {
	Cancel(ctx context.Context, IDs []string)
	CancelAll(ctx context.Context)
	Schedule(ctx context.Context, in time.Duration, ID string, job func() (nextRunIn time.Duration, reschedule bool))
	IsSchedulerRunning(ID string) bool
}

// LeasedSchedulerConfig configures a LeasedScheduler.
type LeasedSchedulerConfig struct {
	Namespace               string
	TTL                     time.Duration
	RenewInterval           time.Duration
	SafetyMargin            time.Duration
	ReleaseTimeout          time.Duration
	ContentionRetryInterval time.Duration
	Metrics                 *Metrics
}

// LeasedScheduler wraps an in-memory Scheduler so each scheduled callback
// acquires a keyed PostgreSQL lease (namespace + ID) before executing side
// effects and releases it on completion. Standalone mode keeps using the
// unwrapped DefaultScheduler directly.
type LeasedScheduler struct {
	inner Scheduler
	mgr   *lease.Manager
	cfg   LeasedSchedulerConfig

	baseCtx    context.Context
	baseCancel context.CancelFunc

	mu      sync.Mutex
	stopped bool
	wg      sync.WaitGroup
}

// NewLeasedScheduler creates a LeasedScheduler wrapping inner with keyed
// PostgreSQL leases under cfg.Namespace.
func NewLeasedScheduler(inner Scheduler, mgr *lease.Manager, cfg LeasedSchedulerConfig) (*LeasedScheduler, error) {
	if inner == nil {
		return nil, errors.New("inner scheduler is required")
	}
	if mgr == nil {
		return nil, errors.New("lease manager is required")
	}
	if cfg.Namespace == "" || len(cfg.Namespace) > maxNamespaceLen || !isSafeTaskToken(cfg.Namespace) {
		return nil, fmt.Errorf("invalid keyed lease namespace %q", cfg.Namespace)
	}
	if cfg.TTL <= 0 {
		cfg.TTL = DefaultKeyedLeaseTTL
	}
	if cfg.ContentionRetryInterval <= 0 {
		cfg.ContentionRetryInterval = DefaultContentionRetryInterval
	}

	baseCtx, baseCancel := context.WithCancel(context.Background())
	return &LeasedScheduler{
		inner:      inner,
		mgr:        mgr,
		cfg:        cfg,
		baseCtx:    baseCtx,
		baseCancel: baseCancel,
	}, nil
}

// Schedule schedules job under ID on the underlying timer scheduler, gating
// each execution on a keyed PostgreSQL lease for (Namespace, ID).
func (s *LeasedScheduler) Schedule(ctx context.Context, in time.Duration, ID string, job func() (nextRunIn time.Duration, reschedule bool)) {
	if job == nil {
		return
	}

	taskName, err := KeyedTaskName(s.cfg.Namespace, ID)
	if err != nil {
		log.WithContext(ctx).Warnf("skip scheduling leased job %s/%s: %v", s.cfg.Namespace, ID, err)
		return
	}

	runCfg := lease.RunConfig{
		TaskName:       taskName,
		TTL:            s.cfg.TTL,
		RenewInterval:  s.cfg.RenewInterval,
		SafetyMargin:   s.cfg.SafetyMargin,
		ReleaseTimeout: s.cfg.ReleaseTimeout,
	}

	s.mu.Lock()
	if s.stopped {
		s.mu.Unlock()
		return
	}
	s.inner.Schedule(ctx, in, ID, func() (time.Duration, bool) {
		s.mu.Lock()
		if s.stopped {
			s.mu.Unlock()
			return 0, false
		}
		s.wg.Add(1)
		s.mu.Unlock()
		defer s.wg.Done()

		var nextIn time.Duration
		var reschedule bool

		runErr := s.mgr.AcquireAndRun(s.baseCtx, runCfg, func(workCtx context.Context, held lease.Lease) error {
			if workCtx.Err() != nil {
				return workCtx.Err()
			}
			s.cfg.Metrics.incActive(workCtx, held.TaskName)
			defer s.cfg.Metrics.decActive(context.WithoutCancel(workCtx), held.TaskName)

			nextIn, reschedule = job()
			return nil
		})
		if s.baseCtx.Err() != nil {
			return 0, false
		}
		if runErr == nil {
			return nextIn, reschedule
		}
		if errors.Is(runErr, lease.ErrLeaseNotAcquired) || errors.Is(runErr, lease.ErrLeaseLost) {
			return s.cfg.ContentionRetryInterval, true
		}

		log.WithContext(s.baseCtx).Warnf("acquire keyed lease %s: %v", taskName, runErr)
		return s.cfg.ContentionRetryInterval, true
	})
	s.mu.Unlock()
}

// Cancel cancels the scheduled jobs with the given IDs.
func (s *LeasedScheduler) Cancel(ctx context.Context, IDs []string) {
	s.inner.Cancel(ctx, IDs)
}

// CancelAll cancels all pending scheduled jobs.
func (s *LeasedScheduler) CancelAll(ctx context.Context) {
	s.inner.CancelAll(ctx)
}

// IsSchedulerRunning reports whether a job with ID is currently scheduled.
func (s *LeasedScheduler) IsSchedulerRunning(ID string) bool {
	return s.inner.IsSchedulerRunning(ID)
}

// Stop cancels all pending scheduled timers, cancels any in-flight lease
// renewal contexts, and waits for in-flight callbacks to release their leases.
// Stop is idempotent and concurrent callers wait until teardown completes.
func (s *LeasedScheduler) Stop(ctx context.Context) {
	s.mu.Lock()
	firstStop := !s.stopped
	if firstStop {
		s.stopped = true
		s.inner.CancelAll(ctx)
	}
	s.mu.Unlock()

	if firstStop {
		s.baseCancel()
	}
	s.wg.Wait()
}
