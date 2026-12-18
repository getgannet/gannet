package worker

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"sync"
	"time"

	log "github.com/sirupsen/logrus"

	"github.com/netbirdio/netbird/management/internals/ha/lease"
)

const (
	// DefaultLeaseTTL is the default PostgreSQL lease duration for singleton HA workers.
	DefaultLeaseTTL = 30 * time.Second
)

var (
	// ErrWorkerStopped indicates Start was called on a worker or registry that was already stopped.
	ErrWorkerStopped = errors.New("HA worker already stopped")

	// ErrRegistryStarted indicates Register was called on a registry after StartAll.
	ErrRegistryStarted = errors.New("HA worker registry already started")
)

// SingletonConfig configures a named singleton HA worker backed by a PostgreSQL lease.
type SingletonConfig struct {
	TaskName       lease.TaskName
	TTL            time.Duration
	RenewInterval  time.Duration
	RetryInterval  time.Duration
	SafetyMargin   time.Duration
	ReleaseTimeout time.Duration
	Metrics        *Metrics
}

func (c SingletonConfig) toRunConfig() (lease.RunConfig, error) {
	if c.TaskName == "" {
		return lease.RunConfig{}, errors.New("task name is required")
	}
	ttl := c.TTL
	if ttl <= 0 {
		ttl = DefaultLeaseTTL
	}
	return lease.RunConfig{
		TaskName:       c.TaskName,
		TTL:            ttl,
		RenewInterval:  c.RenewInterval,
		RetryInterval:  c.RetryInterval,
		SafetyMargin:   c.SafetyMargin,
		ReleaseTimeout: c.ReleaseTimeout,
	}, nil
}

// SingletonWorker runs a background task under a named PostgreSQL lease owned by
// the replica's stable haInstanceID. Only the current lease holder runs work,
// receiving a lease-bound context cancelled strictly before lease expiry if
// renewal fails or leadership is lost. Clean shutdown releases the lease immediately.
type SingletonWorker struct {
	mgr     *lease.Manager
	runCfg  lease.RunConfig
	metrics *Metrics
	work    func(ctx context.Context, held lease.Lease) error

	mu           sync.Mutex
	started      bool
	stopped      bool
	cancel       context.CancelFunc
	leader       bool
	currentLease lease.Lease
	wg           sync.WaitGroup
}

// NewSingletonWorker creates a SingletonWorker that contends for cfg.TaskName
// and executes work whenever this replica holds the lease.
func NewSingletonWorker(
	mgr *lease.Manager,
	cfg SingletonConfig,
	work func(ctx context.Context, held lease.Lease) error,
) (*SingletonWorker, error) {
	if mgr == nil {
		return nil, errors.New("lease manager is required")
	}
	if work == nil {
		return nil, errors.New("worker function is required")
	}
	runCfg, err := cfg.toRunConfig()
	if err != nil {
		return nil, err
	}
	return &SingletonWorker{
		mgr:     mgr,
		runCfg:  runCfg,
		metrics: cfg.Metrics,
		work:    work,
	}, nil
}

// NewPeriodicSingleton creates a SingletonWorker that runs tick on every
// interval while this replica holds the lease. When runImmediate is true, tick
// runs once immediately upon acquiring leadership.
func NewPeriodicSingleton(
	mgr *lease.Manager,
	cfg SingletonConfig,
	interval time.Duration,
	runImmediate bool,
	tick func(ctx context.Context, held lease.Lease) error,
) (*SingletonWorker, error) {
	if interval <= 0 {
		return nil, errors.New("periodic interval must be positive")
	}
	if tick == nil {
		return nil, errors.New("tick function is required")
	}
	taskName := cfg.TaskName
	return NewSingletonWorker(mgr, cfg, func(workCtx context.Context, held lease.Lease) error {
		if runImmediate {
			if err := tick(workCtx, held); err != nil && workCtx.Err() == nil {
				log.WithContext(workCtx).Warnf("HA singleton worker %s initial tick error: %v", taskName, err)
			}
			if workCtx.Err() != nil {
				return workCtx.Err()
			}
		}

		ticker := time.NewTicker(interval)
		defer ticker.Stop()

		for {
			select {
			case <-workCtx.Done():
				return workCtx.Err()
			case <-ticker.C:
				if err := tick(workCtx, held); err != nil && workCtx.Err() == nil {
					log.WithContext(workCtx).Warnf("HA singleton worker %s tick error: %v", taskName, err)
				}
			}
		}
	})
}

// TaskName returns the PostgreSQL lease task name for this worker.
func (w *SingletonWorker) TaskName() lease.TaskName {
	return w.runCfg.TaskName
}

// Start launches the background lease contention and execution loop. Start is
// idempotent and returns ErrWorkerStopped if called after Stop.
func (w *SingletonWorker) Start(ctx context.Context) error {
	w.mu.Lock()
	if w.stopped {
		w.mu.Unlock()
		return ErrWorkerStopped
	}
	if w.started {
		w.mu.Unlock()
		return nil
	}
	runCtx, cancel := context.WithCancel(ctx)
	w.started = true
	w.cancel = cancel
	w.wg.Add(1)
	w.mu.Unlock()

	go w.run(runCtx)
	return nil
}

// Stop cancels the worker loop, waits for in-flight work to exit, and releases
// any held lease cleanly. Stop is idempotent and concurrent callers wait until
// teardown completes.
func (w *SingletonWorker) Stop() {
	w.mu.Lock()
	var cancel context.CancelFunc
	if !w.stopped {
		w.stopped = true
		cancel = w.cancel
		w.cancel = nil
	}
	w.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	w.wg.Wait()
}

// IsLeader reports whether this replica currently holds the active lease for
// this worker.
func (w *SingletonWorker) IsLeader() bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.leader
}

// CurrentLease returns the active lease if this replica currently leads this
// worker, or (Lease{}, false) otherwise.
func (w *SingletonWorker) CurrentLease() (lease.Lease, bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if !w.leader {
		return lease.Lease{}, false
	}
	return w.currentLease, true
}

func (w *SingletonWorker) run(ctx context.Context) {
	defer w.wg.Done()

	err := w.mgr.RunWithLease(ctx, w.runCfg, func(workCtx context.Context, held lease.Lease) error {
		w.mu.Lock()
		w.leader = true
		w.currentLease = held
		w.mu.Unlock()
		w.metrics.incActive(workCtx, held.TaskName)

		defer func() {
			w.mu.Lock()
			w.leader = false
			w.currentLease = lease.Lease{}
			w.mu.Unlock()
			w.metrics.decActive(context.WithoutCancel(workCtx), held.TaskName)
		}()

		return w.work(workCtx, held)
	})
	if err != nil && !errors.Is(err, context.Canceled) && !errors.Is(err, context.DeadlineExceeded) {
		log.WithContext(ctx).Warnf("HA singleton worker %s exited with error: %v", w.runCfg.TaskName, err)
	}
}

// Registry owns a set of named singleton HA workers and coordinates their
// startup and parallel graceful shutdown.
type Registry struct {
	mgr     *lease.Manager
	metrics *Metrics

	mu       sync.Mutex
	workers  map[lease.TaskName]*SingletonWorker
	started  bool
	stopped  bool
	stopDone chan struct{}
}

// NewRegistry creates a Registry backed by mgr and optional metrics.
func NewRegistry(mgr *lease.Manager, metrics *Metrics) (*Registry, error) {
	if mgr == nil {
		return nil, errors.New("lease manager is required")
	}
	return &Registry{
		mgr:     mgr,
		metrics: metrics,
		workers: make(map[lease.TaskName]*SingletonWorker),
	}, nil
}

// Register adds a continuous singleton worker to the registry. Duplicate task
// names are rejected.
func (r *Registry) Register(
	cfg SingletonConfig,
	work func(ctx context.Context, held lease.Lease) error,
) (*SingletonWorker, error) {
	if cfg.Metrics == nil {
		cfg.Metrics = r.metrics
	}
	w, err := NewSingletonWorker(r.mgr, cfg, work)
	if err != nil {
		return nil, err
	}
	if err := r.addWorker(w); err != nil {
		return nil, err
	}
	return w, nil
}

// RegisterPeriodic adds a periodic singleton worker to the registry. Duplicate
// task names are rejected.
func (r *Registry) RegisterPeriodic(
	cfg SingletonConfig,
	interval time.Duration,
	runImmediate bool,
	tick func(ctx context.Context, held lease.Lease) error,
) (*SingletonWorker, error) {
	if cfg.Metrics == nil {
		cfg.Metrics = r.metrics
	}
	w, err := NewPeriodicSingleton(r.mgr, cfg, interval, runImmediate, tick)
	if err != nil {
		return nil, err
	}
	if err := r.addWorker(w); err != nil {
		return nil, err
	}
	return w, nil
}

func (r *Registry) addWorker(w *SingletonWorker) error {
	r.mu.Lock()
	defer r.mu.Unlock()

	if r.stopped {
		return ErrWorkerStopped
	}
	if r.started {
		return ErrRegistryStarted
	}
	if _, exists := r.workers[w.TaskName()]; exists {
		return fmt.Errorf("duplicate HA singleton worker %s", w.TaskName())
	}
	r.workers[w.TaskName()] = w
	return nil
}

// StartAll starts every registered singleton worker. If any worker fails to
// start, all workers started before the failure are stopped before returning.
func (r *Registry) StartAll(ctx context.Context) error {
	r.mu.Lock()
	if r.stopped {
		r.mu.Unlock()
		return ErrWorkerStopped
	}
	if r.started {
		r.mu.Unlock()
		return nil
	}
	r.started = true
	list := make([]*SingletonWorker, 0, len(r.workers))
	for _, w := range r.workers {
		list = append(list, w)
	}
	r.mu.Unlock()

	started := make([]*SingletonWorker, 0, len(list))
	for _, w := range list {
		if err := w.Start(ctx); err != nil {
			stopWorkersParallel(started)
			r.mu.Lock()
			r.started = false
			r.mu.Unlock()
			return fmt.Errorf("start HA singleton worker %s: %w", w.TaskName(), err)
		}
		started = append(started, w)
	}
	return nil
}

// StopAll stops all registered workers concurrently, waiting for every worker
// to exit and release its PostgreSQL lease. StopAll is idempotent and concurrent
// callers block until teardown completes.
func (r *Registry) StopAll() {
	r.mu.Lock()
	if r.stopped {
		done := r.stopDone
		r.mu.Unlock()
		<-done
		return
	}
	r.stopped = true
	done := make(chan struct{})
	r.stopDone = done
	list := make([]*SingletonWorker, 0, len(r.workers))
	for _, w := range r.workers {
		list = append(list, w)
	}
	r.mu.Unlock()

	defer close(done)
	stopWorkersParallel(list)
}

// Workers returns a shallow copy of the registered workers map keyed by task name.
func (r *Registry) Workers() map[lease.TaskName]*SingletonWorker {
	r.mu.Lock()
	defer r.mu.Unlock()
	return maps.Clone(r.workers)
}

func stopWorkersParallel(workers []*SingletonWorker) {
	var wg sync.WaitGroup
	for _, w := range workers {
		wg.Add(1)
		go func(sw *SingletonWorker) {
			defer wg.Done()
			sw.Stop()
		}(w)
	}
	wg.Wait()
}
