package manager

import (
	"context"
	"sync"
	"time"

	log "github.com/sirupsen/logrus"

	"github.com/netbirdio/netbird/management/internals/modules/edr"
)

const (
	defaultSchedulerTickInterval = 30 * time.Second
	defaultMaxConcurrentSyncs    = 4
	defaultSyncTimeout           = 2 * time.Minute
)

type syncKey struct {
	accountID edr.AccountID
	vendor    edr.Vendor
}

type syncFunc func(ctx context.Context, accountID edr.AccountID, vendor edr.Vendor) error

// SyncScheduler periodically syncs enabled EDR integrations according to their configured
// sync_interval and runs immediate one-shot syncs when integrations are created or updated.
type SyncScheduler struct {
	repo         edr.Repository
	syncFn       syncFunc
	tickInterval time.Duration
	syncTimeout  time.Duration
	nowFunc      func() time.Time

	sem chan struct{}

	mu       sync.Mutex
	inFlight map[syncKey]struct{}
	stopped  bool
	ctx      context.Context
	cancel   context.CancelFunc
	wg       sync.WaitGroup
	stopOnce sync.Once
}

// NewSyncScheduler creates and starts a background SyncScheduler.
func NewSyncScheduler(repo edr.Repository, syncFn syncFunc, tickInterval time.Duration, maxConcurrent int) *SyncScheduler {
	s := newSyncScheduler(context.Background(), repo, syncFn, tickInterval, maxConcurrent)
	s.wg.Add(1)
	go s.loop(s.ctx)
	return s
}

func newSyncScheduler(parentCtx context.Context, repo edr.Repository, syncFn syncFunc, tickInterval time.Duration, maxConcurrent int) *SyncScheduler {
	if tickInterval <= 0 {
		tickInterval = defaultSchedulerTickInterval
	}
	if maxConcurrent <= 0 {
		maxConcurrent = defaultMaxConcurrentSyncs
	}

	ctx, cancel := context.WithCancel(parentCtx)
	return &SyncScheduler{
		repo:         repo,
		syncFn:       syncFn,
		tickInterval: tickInterval,
		syncTimeout:  defaultSyncTimeout,
		nowFunc:      func() time.Time { return time.Now().UTC() },
		sem:          make(chan struct{}, maxConcurrent),
		inFlight:     make(map[syncKey]struct{}),
		ctx:          ctx,
		cancel:       cancel,
	}
}

func (s *SyncScheduler) loop(ctx context.Context) {
	defer s.wg.Done()
	s.runLoop(ctx)
}

func (s *SyncScheduler) runLoop(ctx context.Context) {
	ticker := time.NewTicker(s.tickInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.dispatchDue(ctx)
		}
	}
}

func (s *SyncScheduler) dispatchDue(ctx context.Context) {
	if s.repo == nil {
		return
	}
	integrations, err := s.repo.ListAllEnabledIntegrations(ctx)
	if err != nil {
		if ctx.Err() == nil {
			log.WithContext(ctx).Warnf("list enabled EDR integrations for sync: %v", err)
		}
		return
	}

	now := s.nowFunc()
	for _, integ := range integrations {
		if ctx.Err() != nil {
			return
		}
		if !isIntegrationDue(integ, now) {
			continue
		}
		s.dispatch(ctx, integ.AccountID, integ.Vendor)
	}
}

func isIntegrationDue(integ *edr.Integration, now time.Time) bool {
	if integ == nil || !integ.Enabled {
		return false
	}
	if integ.LastSyncedAt == nil || integ.LastSyncedAt.IsZero() {
		return true
	}
	intervalMinutes := integ.SyncInterval
	if intervalMinutes <= 0 {
		intervalMinutes = edr.DefaultSyncIntervalMinutes
	}
	return now.Sub(*integ.LastSyncedAt) >= time.Duration(intervalMinutes)*time.Minute
}

// TriggerSync schedules an immediate asynchronous sync for (accountID, vendor) unless
// one is already running or the scheduler has stopped.
func (s *SyncScheduler) TriggerSync(accountID edr.AccountID, vendor edr.Vendor) {
	if s == nil {
		return
	}
	s.mu.Lock()
	if s.stopped {
		s.mu.Unlock()
		return
	}
	key := syncKey{accountID: accountID, vendor: vendor}
	if _, running := s.inFlight[key]; running {
		s.mu.Unlock()
		return
	}
	s.inFlight[key] = struct{}{}
	ctx := s.ctx
	s.wg.Add(1)
	s.mu.Unlock()

	go s.runSync(ctx, key)
}

func (s *SyncScheduler) dispatch(ctx context.Context, accountID edr.AccountID, vendor edr.Vendor) {
	s.mu.Lock()
	if s.stopped || ctx.Err() != nil {
		s.mu.Unlock()
		return
	}
	key := syncKey{accountID: accountID, vendor: vendor}
	if _, running := s.inFlight[key]; running {
		s.mu.Unlock()
		return
	}
	s.inFlight[key] = struct{}{}
	s.wg.Add(1)
	s.mu.Unlock()

	go s.runSync(ctx, key)
}

func (s *SyncScheduler) runSync(parentCtx context.Context, key syncKey) {
	defer s.wg.Done()
	defer func() {
		s.mu.Lock()
		delete(s.inFlight, key)
		s.mu.Unlock()
	}()

	select {
	case s.sem <- struct{}{}:
		defer func() { <-s.sem }()
	case <-parentCtx.Done():
		return
	}

	s.mu.Lock()
	if s.stopped {
		s.mu.Unlock()
		return
	}
	s.mu.Unlock()

	syncCtx, cancel := context.WithTimeout(parentCtx, s.syncTimeout)
	defer cancel()

	if err := s.syncFn(syncCtx, key.accountID, key.vendor); err != nil && syncCtx.Err() == nil {
		log.WithContext(syncCtx).WithFields(log.Fields{
			"account_id": key.accountID,
			"vendor":     key.vendor,
		}).Warnf("EDR background sync failed: %v", err)
	}
}

// Stop cancels the scheduler loop and waits for all in-flight syncs to finish.
// It is idempotent and concurrent callers block until shutdown completes.
func (s *SyncScheduler) Stop() {
	if s == nil {
		return
	}
	s.stopOnce.Do(func() {
		s.mu.Lock()
		s.stopped = true
		cancel := s.cancel
		s.mu.Unlock()

		if cancel != nil {
			cancel()
		}
		s.wg.Wait()

		s.mu.Lock()
		clear(s.inFlight)
		s.mu.Unlock()
	})
}
