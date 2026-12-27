package manager

import (
	"context"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	log "github.com/sirupsen/logrus"

	"github.com/netbirdio/netbird/management/internals/modules/idppull"
	"github.com/netbirdio/netbird/management/internals/shared/db"
	"github.com/netbirdio/netbird/management/server/account"
	"github.com/netbirdio/netbird/management/server/activity"
	"github.com/netbirdio/netbird/management/server/permissions"
	"github.com/netbirdio/netbird/management/server/permissions/modules"
	"github.com/netbirdio/netbird/management/server/permissions/operations"
	"github.com/netbirdio/netbird/management/server/store"
	"github.com/netbirdio/netbird/management/server/types"
	"github.com/netbirdio/netbird/shared/management/integration_reference"
	"github.com/netbirdio/netbird/shared/management/status"
)

const (
	defaultSchedulerTickInterval = 15 * time.Second
	defaultSyncTimeout           = 2 * time.Minute
	defaultFailureBackoffBase    = 60 * time.Second
	defaultSyncWorkers           = 4
	defaultJobQueueSize          = 256
)

// Options configures optional settings for the IdP pull sync manager.
type Options struct {
	Fetcher               idppull.Fetcher
	SchedulerTickInterval time.Duration
	SyncTimeout           time.Duration
	FailureBackoffBase    time.Duration
	Workers               int
	Now                   func() time.Time
}

type managerImpl struct {
	repo               idppull.Repository
	conn               *db.Conn
	store              store.Store
	accountManager     account.Manager
	permissionsManager permissions.Manager
	fetcher            idppull.Fetcher

	tickInterval       time.Duration
	syncTimeout        time.Duration
	failureBackoffBase time.Duration
	workers            int
	now                func() time.Time

	rootCtx    context.Context
	rootCancel context.CancelFunc
	jobCh      chan idppull.IntegrationSchedule

	mu                  sync.Mutex
	started             bool
	stopped             bool
	accountLocks        map[string]*sync.Mutex
	integrationSems     map[idppull.IntegrationID]chan struct{}
	accountIntegrations map[string]map[idppull.IntegrationID]struct{}
	accountCtxs         map[string]context.Context
	accountCancels      map[string]context.CancelFunc
	deletingAccounts    map[string]struct{}
	nextAttemptAt       map[idppull.IntegrationID]time.Time
	failureStreak       map[idppull.IntegrationID]int
	externalActiveCheck func(ctx context.Context, accountID string) (bool, error)
	tokenExpiredHook    func(*activity.Event)

	stopOnce sync.Once
	wg       sync.WaitGroup
}

// NewManager constructs an IdP pull sync manager for Google Workspace and Entra ID.
func NewManager(
	repo idppull.Repository,
	conn *db.Conn,
	st store.Store,
	accountManager account.Manager,
	permissionsManager permissions.Manager,
	opts Options,
) idppull.Manager {
	fetcher := opts.Fetcher
	if fetcher == nil {
		fetcher = idppull.NewProviderClient(idppull.ProviderClientOptions{})
	}
	tickInterval := opts.SchedulerTickInterval
	if tickInterval <= 0 {
		tickInterval = defaultSchedulerTickInterval
	}
	syncTimeout := opts.SyncTimeout
	if syncTimeout <= 0 {
		syncTimeout = defaultSyncTimeout
	}
	failureBackoffBase := opts.FailureBackoffBase
	if failureBackoffBase <= 0 {
		failureBackoffBase = defaultFailureBackoffBase
	}
	workers := opts.Workers
	if workers <= 0 {
		workers = defaultSyncWorkers
	}
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	rootCtx, rootCancel := context.WithCancel(context.Background())

	return &managerImpl{
		repo:                repo,
		conn:                conn,
		store:               st,
		accountManager:      accountManager,
		permissionsManager:  permissionsManager,
		fetcher:             fetcher,
		tickInterval:        tickInterval,
		syncTimeout:         syncTimeout,
		failureBackoffBase:  failureBackoffBase,
		workers:             workers,
		now:                 nowFn,
		rootCtx:             rootCtx,
		rootCancel:          rootCancel,
		jobCh:               make(chan idppull.IntegrationSchedule, defaultJobQueueSize),
		accountLocks:        make(map[string]*sync.Mutex),
		integrationSems:     make(map[idppull.IntegrationID]chan struct{}),
		accountIntegrations: make(map[string]map[idppull.IntegrationID]struct{}),
		accountCtxs:         make(map[string]context.Context),
		accountCancels:      make(map[string]context.CancelFunc),
		deletingAccounts:    make(map[string]struct{}),
		nextAttemptAt:       make(map[idppull.IntegrationID]time.Time),
		failureStreak:       make(map[idppull.IntegrationID]int),
	}
}

// Start launches the periodic sync scheduler and its bounded worker pool.
// Calling Start more than once or after Stop is a no-op.
func (m *managerImpl) Start() {
	m.mu.Lock()
	if m.started || m.stopped {
		m.mu.Unlock()
		return
	}
	m.started = true
	for i := 0; i < m.workers; i++ {
		m.wg.Add(1)
		go m.runWorker(m.rootCtx)
	}
	m.wg.Add(1)
	go m.runScheduler(m.rootCtx)
	m.mu.Unlock()
}

// RunScheduler runs the periodic IdP pull sync scheduler and its bounded worker
// pool until ctx is cancelled or Stop is called, waiting for in-flight workers
// to finish before returning. Intended for externally managed execution such as
// an HA leased singleton worker.
func (m *managerImpl) RunScheduler(ctx context.Context) {
	m.mu.Lock()
	if m.stopped {
		m.mu.Unlock()
		return
	}
	m.wg.Add(1)
	m.mu.Unlock()
	defer m.wg.Done()

	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	stopRootWatch := context.AfterFunc(m.rootCtx, cancel)
	defer stopRootWatch()

	jobCh := make(chan idppull.IntegrationSchedule, defaultJobQueueSize)
	var localWG sync.WaitGroup
	for range m.workers {
		localWG.Add(1)
		go func() {
			defer localWG.Done()
			m.runWorkerOn(runCtx, jobCh)
		}()
	}

	m.runSchedulerLoop(runCtx, jobCh)
	localWG.Wait()
}

// Stop cancels all scheduled and in-flight syncs and waits until every worker exits.
// Stop is idempotent and concurrent callers block until clean shutdown completes.
func (m *managerImpl) Stop() {
	m.stopOnce.Do(func() {
		m.mu.Lock()
		m.stopped = true
		cancels := make([]context.CancelFunc, 0, len(m.accountCancels))
		for _, cancel := range m.accountCancels {
			cancels = append(cancels, cancel)
		}
		m.mu.Unlock()

		for _, cancel := range cancels {
			cancel()
		}
		m.rootCancel()
		m.wg.Wait()

		m.mu.Lock()
		m.accountLocks = make(map[string]*sync.Mutex)
		m.integrationSems = make(map[idppull.IntegrationID]chan struct{})
		m.accountIntegrations = make(map[string]map[idppull.IntegrationID]struct{})
		m.accountCtxs = make(map[string]context.Context)
		m.accountCancels = make(map[string]context.CancelFunc)
		m.deletingAccounts = make(map[string]struct{})
		m.nextAttemptAt = make(map[idppull.IntegrationID]time.Time)
		m.failureStreak = make(map[idppull.IntegrationID]int)
		m.mu.Unlock()
	})
}

// OnAccountDeleted cancels in-flight syncs for accountID, waits for any active
// reconciliation holding the per-account lock, and releases all in-memory state.
func (m *managerImpl) OnAccountDeleted(_ context.Context, accountID string) error {
	m.mu.Lock()
	m.deletingAccounts[accountID] = struct{}{}
	cancel := m.accountCancels[accountID]
	delete(m.accountCancels, accountID)
	delete(m.accountCtxs, accountID)
	existingLock := m.accountLocks[accountID]
	m.cleanupAccountIntegrationsLocked(accountID)
	m.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	if existingLock != nil {
		// Barrier: wait for any in-flight reconciliation on this account to exit.
		existingLock.Lock()
		existingLock.Unlock() //nolint:staticcheck // deliberate barrier wait before releasing map entry
	}

	m.mu.Lock()
	if m.accountLocks[accountID] == existingLock {
		delete(m.accountLocks, accountID)
	}
	m.cleanupAccountIntegrationsLocked(accountID)
	delete(m.deletingAccounts, accountID)
	m.mu.Unlock()
	return nil
}

// SetExternalActiveCheck registers a callback that checks whether another IdP sync
// module (such as SCIM) already has an active integration for the account.
func (m *managerImpl) SetExternalActiveCheck(fn func(ctx context.Context, accountID string) (bool, error)) {
	m.mu.Lock()
	m.externalActiveCheck = fn
	m.mu.Unlock()
}

// SetTokenExpiredNotifier registers a callback invoked when provider credentials fail authentication.
func (m *managerImpl) SetTokenExpiredNotifier(fn func(*activity.Event)) {
	m.mu.Lock()
	m.tokenExpiredHook = fn
	m.mu.Unlock()
}

// HasActiveIntegration reports whether accountID currently has any enabled Google or Entra ID pull integration.
func (m *managerImpl) HasActiveIntegration(ctx context.Context, accountID string) (bool, error) {
	for _, provider := range []idppull.Provider{idppull.ProviderGoogle, idppull.ProviderAzure} {
		list, err := m.repo.ListIntegrations(ctx, accountID, provider)
		if err != nil {
			return false, err
		}
		for _, item := range list {
			if item.Enabled {
				return true, nil
			}
		}
	}
	return false, nil
}

func (m *managerImpl) ensureNoOtherActiveIdPSync(ctx context.Context, accountID string, excludeID idppull.IntegrationID) error {
	for _, provider := range []idppull.Provider{idppull.ProviderGoogle, idppull.ProviderAzure} {
		list, err := m.repo.ListIntegrations(ctx, accountID, provider)
		if err != nil {
			return err
		}
		for _, item := range list {
			if item.Enabled && item.ID != excludeID {
				return status.Errorf(
					status.PreconditionFailed,
					"another IdP sync integration is already enabled for this account; disable it before enabling another",
				)
			}
		}
	}

	m.mu.Lock()
	extCheck := m.externalActiveCheck
	m.mu.Unlock()
	if extCheck != nil {
		active, err := extCheck(ctx, accountID)
		if err != nil {
			return err
		}
		if active {
			return status.Errorf(
				status.PreconditionFailed,
				"another IdP sync integration is already enabled for this account; disable it before enabling another",
			)
		}
	}
	return nil
}

func (m *managerImpl) cleanupAccountIntegrationsLocked(accountID string) {
	intIDs, ok := m.accountIntegrations[accountID]
	if !ok {
		return
	}
	for id := range intIDs {
		delete(m.integrationSems, id)
		delete(m.nextAttemptAt, id)
		delete(m.failureStreak, id)
	}
	delete(m.accountIntegrations, accountID)
}

func (m *managerImpl) trackIntegrationLocked(accountID string, id idppull.IntegrationID) {
	intIDs, ok := m.accountIntegrations[accountID]
	if !ok {
		intIDs = make(map[idppull.IntegrationID]struct{})
		m.accountIntegrations[accountID] = intIDs
	}
	intIDs[id] = struct{}{}
}

func (m *managerImpl) untrackIntegrationLocked(accountID string, id idppull.IntegrationID) {
	delete(m.integrationSems, id)
	delete(m.nextAttemptAt, id)
	delete(m.failureStreak, id)
	if intIDs, ok := m.accountIntegrations[accountID]; ok {
		delete(intIDs, id)
		if len(intIDs) == 0 {
			delete(m.accountIntegrations, accountID)
		}
	}
}

func (m *managerImpl) runScheduler(ctx context.Context) {
	defer m.wg.Done()
	m.runSchedulerLoop(ctx, m.jobCh)
}

func (m *managerImpl) runSchedulerLoop(ctx context.Context, jobCh chan<- idppull.IntegrationSchedule) {
	ticker := time.NewTicker(m.tickInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			m.enqueueDueIntegrations(ctx, jobCh)
		}
	}
}

func (m *managerImpl) enqueueDueIntegrations(ctx context.Context, jobCh chan<- idppull.IntegrationSchedule) {
	schedules, err := m.repo.ListEnabledSchedules(ctx)
	if err != nil {
		if ctx.Err() == nil {
			log.WithContext(ctx).Warnf("list enabled IdP pull schedules: %v", err)
		}
		return
	}

	now := m.now().UTC()
	for _, sched := range schedules {
		if !isSyncDue(sched, now) || m.isBackedOff(sched.ID, now) {
			continue
		}
		select {
		case jobCh <- sched:
		case <-ctx.Done():
			return
		default:
			log.WithContext(ctx).WithFields(log.Fields{
				"account_id":     sched.AccountID,
				"integration_id": sched.ID,
			}).Warn("IdP pull sync queue full, skipping tick")
		}
	}
}

func isSyncDue(sched idppull.IntegrationSchedule, now time.Time) bool {
	if sched.LastSyncedAt == nil {
		return true
	}
	interval := sched.SyncInterval
	if interval < idppull.MinSyncInterval {
		interval = idppull.MinSyncInterval
	}
	return !now.Before(sched.LastSyncedAt.UTC().Add(time.Duration(interval) * time.Second))
}

func (m *managerImpl) isBackedOff(id idppull.IntegrationID, now time.Time) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	next, ok := m.nextAttemptAt[id]
	return ok && now.Before(next)
}

func (m *managerImpl) recordFailureBackoff(accountID string, id idppull.IntegrationID, syncInterval int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.stopped {
		return
	}
	if _, deleting := m.deletingAccounts[accountID]; deleting {
		return
	}

	streak := m.failureStreak[id] + 1
	m.failureStreak[id] = streak

	interval := syncInterval
	if interval < idppull.MinSyncInterval {
		interval = idppull.MinSyncInterval
	}
	maxDelay := time.Duration(interval) * time.Second
	delay := m.failureBackoffBase
	for i := 1; i < streak && delay < maxDelay; i++ {
		if delay > maxDelay/2 {
			delay = maxDelay
			break
		}
		delay *= 2
	}
	if delay > maxDelay {
		delay = maxDelay
	}

	m.nextAttemptAt[id] = m.now().UTC().Add(delay)
	m.trackIntegrationLocked(accountID, id)
}

func (m *managerImpl) clearBackoff(id idppull.IntegrationID) {
	m.mu.Lock()
	delete(m.nextAttemptAt, id)
	delete(m.failureStreak, id)
	m.mu.Unlock()
}

func (m *managerImpl) runWorker(ctx context.Context) {
	defer m.wg.Done()
	m.runWorkerOn(ctx, m.jobCh)
}

func (m *managerImpl) runWorkerOn(ctx context.Context, jobCh <-chan idppull.IntegrationSchedule) {
	for {
		select {
		case <-ctx.Done():
			return
		case sched := <-jobCh:
			if ctx.Err() != nil {
				return
			}
			if err := m.syncIntegration(ctx, sched.AccountID, sched.ID, sched.Provider, true); err != nil && ctx.Err() == nil {
				log.WithContext(ctx).WithFields(log.Fields{
					"account_id":     sched.AccountID,
					"integration_id": sched.ID,
					"provider":       sched.Provider,
				}).Debugf("periodic IdP pull sync did not complete: %v", err)
			}
		}
	}
}

func (m *managerImpl) lockAccount(accountID string) func() {
	m.mu.Lock()
	mu, ok := m.accountLocks[accountID]
	if !ok {
		if _, deleting := m.deletingAccounts[accountID]; deleting {
			m.mu.Unlock()
			return func() {}
		}
		mu = &sync.Mutex{}
		m.accountLocks[accountID] = mu
	}
	m.mu.Unlock()

	mu.Lock()
	return mu.Unlock
}

func (m *managerImpl) getIntegrationSem(accountID string, id idppull.IntegrationID) chan struct{} {
	m.mu.Lock()
	defer m.mu.Unlock()
	if sem, ok := m.integrationSems[id]; ok {
		return sem
	}
	sem := make(chan struct{}, 1)
	if m.stopped {
		return sem
	}
	if _, deleting := m.deletingAccounts[accountID]; deleting {
		return sem
	}
	m.integrationSems[id] = sem
	m.trackIntegrationLocked(accountID, id)
	return sem
}

func (m *managerImpl) getAccountContext(accountID string) context.Context {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, deleting := m.deletingAccounts[accountID]; m.stopped || deleting {
		ctx, cancel := context.WithCancel(m.rootCtx)
		cancel()
		return ctx
	}
	ctx, ok := m.accountCtxs[accountID]
	if !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithCancel(m.rootCtx)
		m.accountCtxs[accountID] = ctx
		m.accountCancels[accountID] = cancel
	}
	return ctx
}

func (m *managerImpl) validatePermission(ctx context.Context, accountID, userID string, op operations.Operation) (context.Context, error) {
	if m.permissionsManager == nil {
		return ctx, status.NewPermissionDeniedError()
	}
	ok, enrichedCtx, err := m.permissionsManager.ValidateUserPermissions(ctx, accountID, userID, modules.Idp, op)
	if err != nil {
		return enrichedCtx, status.NewPermissionValidationError(err)
	}
	if !ok {
		return enrichedCtx, status.NewPermissionDeniedError()
	}
	return enrichedCtx, nil
}

// ListGoogleIntegrations returns Google Workspace integrations for the account.
func (m *managerImpl) ListGoogleIntegrations(ctx context.Context, accountID, userID string) ([]*idppull.Integration, error) {
	ctx, err := m.validatePermission(ctx, accountID, userID, operations.Read)
	if err != nil {
		return nil, err
	}
	return m.repo.ListIntegrations(ctx, accountID, idppull.ProviderGoogle)
}

// GetGoogleIntegration returns a single Google Workspace integration for the account.
func (m *managerImpl) GetGoogleIntegration(ctx context.Context, accountID, userID string, id idppull.IntegrationID) (*idppull.Integration, error) {
	ctx, err := m.validatePermission(ctx, accountID, userID, operations.Read)
	if err != nil {
		return nil, err
	}
	return m.repo.GetIntegration(ctx, accountID, id, idppull.ProviderGoogle)
}

// CreateGoogleIntegration validates, encrypts, and stores a new Google Workspace integration.
func (m *managerImpl) CreateGoogleIntegration(ctx context.Context, accountID, userID string, input idppull.CreateGoogleInput) (*idppull.Integration, error) {
	ctx, err := m.validatePermission(ctx, accountID, userID, operations.Create)
	if err != nil {
		return nil, err
	}

	customerID, err := idppull.ValidateCustomerID(input.CustomerID)
	if err != nil {
		return nil, status.Errorf(status.InvalidArgument, "%s", err.Error())
	}
	rawKey, _, err := idppull.DecodeGoogleServiceAccountKey(input.ServiceAccountKey)
	if err != nil {
		return nil, status.Errorf(status.InvalidArgument, "%s", err.Error())
	}
	syncInterval, err := idppull.ValidateSyncInterval(input.SyncInterval, true)
	if err != nil {
		return nil, status.Errorf(status.InvalidArgument, "%s", err.Error())
	}
	connectorID := strings.TrimSpace(input.ConnectorID)
	if utf8.RuneCountInString(connectorID) > idppull.MaxPrefixLength {
		return nil, status.Errorf(status.InvalidArgument, "connector_id must be at most %d characters", idppull.MaxPrefixLength)
	}
	groupPrefixes, err := idppull.SanitizePrefixes(input.GroupPrefixes)
	if err != nil {
		return nil, status.Errorf(status.InvalidArgument, "group_prefixes: %s", err.Error())
	}
	userGroupPrefixes, err := idppull.SanitizePrefixes(input.UserGroupPrefixes)
	if err != nil {
		return nil, status.Errorf(status.InvalidArgument, "user_group_prefixes: %s", err.Error())
	}

	unlock := m.lockAccount(accountID)
	defer unlock()

	if err := m.ensureNoOtherActiveIdPSync(ctx, accountID, 0); err != nil {
		return nil, err
	}

	now := m.now().UTC()
	integration := &idppull.Integration{
		AccountID:         accountID,
		Provider:          idppull.ProviderGoogle,
		Enabled:           true,
		SyncInterval:      syncInterval,
		ConnectorID:       connectorID,
		GroupPrefixes:     groupPrefixes,
		UserGroupPrefixes: userGroupPrefixes,
		CustomerID:        customerID,
		Credential:        rawKey,
		CreatedAt:         now,
		UpdatedAt:         now,
	}

	if err := m.repo.CreateIntegration(ctx, integration); err != nil {
		return nil, err
	}

	m.accountManager.StoreEvent(ctx, userID, strconv.FormatInt(int64(integration.ID), 10), accountID, activity.IntegrationCreated, map[string]any{
		"type":     "idp_pull",
		"provider": string(integration.Provider),
	})

	return integration, nil
}

// UpdateGoogleIntegration applies partial updates to a Google Workspace integration.
// Changing customer_id without providing a new service_account_key is rejected.
func (m *managerImpl) UpdateGoogleIntegration(ctx context.Context, accountID, userID string, id idppull.IntegrationID, input idppull.UpdateGoogleInput) (*idppull.Integration, error) {
	ctx, err := m.validatePermission(ctx, accountID, userID, operations.Update)
	if err != nil {
		return nil, err
	}

	unlock := m.lockAccount(accountID)
	defer unlock()

	hasNewKey := input.ServiceAccountKey != nil && strings.TrimSpace(*input.ServiceAccountKey) != ""
	var current *idppull.Integration
	if hasNewKey {
		current, err = m.repo.GetIntegration(ctx, accountID, id, idppull.ProviderGoogle)
	} else {
		current, err = m.repo.GetIntegrationWithCredential(ctx, accountID, id, idppull.ProviderGoogle)
	}
	if err != nil {
		return nil, err
	}

	updated := current.Copy()
	identityChanged := false

	if input.CustomerID != nil {
		customerID, err := idppull.ValidateCustomerID(*input.CustomerID)
		if err != nil {
			return nil, status.Errorf(status.InvalidArgument, "%s", err.Error())
		}
		if customerID != current.CustomerID {
			identityChanged = true
			updated.CustomerID = customerID
		}
	}

	if identityChanged && !hasNewKey {
		return nil, status.Errorf(status.InvalidArgument, "service_account_key is required when changing customer_id")
	}
	if hasNewKey {
		rawKey, _, err := idppull.DecodeGoogleServiceAccountKey(*input.ServiceAccountKey)
		if err != nil {
			return nil, status.Errorf(status.InvalidArgument, "%s", err.Error())
		}
		updated.Credential = rawKey
	}

	if err := applyCommonUpdateFields(updated, input.Enabled, input.SyncInterval, input.ConnectorID, input.GroupPrefixes, input.UserGroupPrefixes); err != nil {
		return nil, err
	}
	if updated.Enabled && !current.Enabled {
		if err := m.ensureNoOtherActiveIdPSync(ctx, accountID, updated.ID); err != nil {
			return nil, err
		}
	}
	updated.UpdatedAt = m.now().UTC()

	if err := m.repo.UpdateIntegration(ctx, updated); err != nil {
		return nil, err
	}
	m.clearBackoff(updated.ID)

	m.accountManager.StoreEvent(ctx, userID, strconv.FormatInt(int64(updated.ID), 10), accountID, activity.IntegrationUpdated, map[string]any{
		"type":     "idp_pull",
		"provider": string(updated.Provider),
		"enabled":  updated.Enabled,
	})

	return updated, nil
}

// DeleteGoogleIntegration releases integration ownership and removes a Google Workspace integration.
func (m *managerImpl) DeleteGoogleIntegration(ctx context.Context, accountID, userID string, id idppull.IntegrationID) error {
	return m.deleteIntegration(ctx, accountID, userID, id, idppull.ProviderGoogle)
}

// SyncGoogleIntegration executes a synchronous manual pull sync for a Google Workspace integration.
func (m *managerImpl) SyncGoogleIntegration(ctx context.Context, accountID, userID string, id idppull.IntegrationID) error {
	ctx, err := m.validatePermission(ctx, accountID, userID, operations.Update)
	if err != nil {
		return err
	}
	return m.runManualSync(ctx, accountID, id, idppull.ProviderGoogle)
}

// GetGoogleSyncLogs returns recent sync logs for a Google Workspace integration.
func (m *managerImpl) GetGoogleSyncLogs(ctx context.Context, accountID, userID string, id idppull.IntegrationID) ([]*idppull.SyncLog, error) {
	return m.getSyncLogs(ctx, accountID, userID, id, idppull.ProviderGoogle)
}

// ListAzureIntegrations returns Entra ID integrations for the account.
func (m *managerImpl) ListAzureIntegrations(ctx context.Context, accountID, userID string) ([]*idppull.Integration, error) {
	ctx, err := m.validatePermission(ctx, accountID, userID, operations.Read)
	if err != nil {
		return nil, err
	}
	return m.repo.ListIntegrations(ctx, accountID, idppull.ProviderAzure)
}

// GetAzureIntegration returns a single Entra ID integration for the account.
func (m *managerImpl) GetAzureIntegration(ctx context.Context, accountID, userID string, id idppull.IntegrationID) (*idppull.Integration, error) {
	ctx, err := m.validatePermission(ctx, accountID, userID, operations.Read)
	if err != nil {
		return nil, err
	}
	return m.repo.GetIntegration(ctx, accountID, id, idppull.ProviderAzure)
}

// CreateAzureIntegration validates, encrypts, and stores a new Entra ID integration.
func (m *managerImpl) CreateAzureIntegration(ctx context.Context, accountID, userID string, input idppull.CreateAzureInput) (*idppull.Integration, error) {
	ctx, err := m.validatePermission(ctx, accountID, userID, operations.Create)
	if err != nil {
		return nil, err
	}

	tenantID, err := idppull.ValidateTenantID(input.TenantID)
	if err != nil {
		return nil, status.Errorf(status.InvalidArgument, "%s", err.Error())
	}
	clientID, err := idppull.ValidateClientID(input.ClientID)
	if err != nil {
		return nil, status.Errorf(status.InvalidArgument, "%s", err.Error())
	}
	clientSecret, err := idppull.DecodeAzureClientSecret(input.ClientSecret)
	if err != nil {
		return nil, status.Errorf(status.InvalidArgument, "%s", err.Error())
	}
	host, err := idppull.NormalizeAzureHost(input.Host)
	if err != nil {
		return nil, status.Errorf(status.InvalidArgument, "%s", err.Error())
	}
	syncInterval, err := idppull.ValidateSyncInterval(input.SyncInterval, true)
	if err != nil {
		return nil, status.Errorf(status.InvalidArgument, "%s", err.Error())
	}
	connectorID := strings.TrimSpace(input.ConnectorID)
	if utf8.RuneCountInString(connectorID) > idppull.MaxPrefixLength {
		return nil, status.Errorf(status.InvalidArgument, "connector_id must be at most %d characters", idppull.MaxPrefixLength)
	}
	groupPrefixes, err := idppull.SanitizePrefixes(input.GroupPrefixes)
	if err != nil {
		return nil, status.Errorf(status.InvalidArgument, "group_prefixes: %s", err.Error())
	}
	userGroupPrefixes, err := idppull.SanitizePrefixes(input.UserGroupPrefixes)
	if err != nil {
		return nil, status.Errorf(status.InvalidArgument, "user_group_prefixes: %s", err.Error())
	}

	unlock := m.lockAccount(accountID)
	defer unlock()

	if err := m.ensureNoOtherActiveIdPSync(ctx, accountID, 0); err != nil {
		return nil, err
	}

	now := m.now().UTC()
	integration := &idppull.Integration{
		AccountID:         accountID,
		Provider:          idppull.ProviderAzure,
		Enabled:           true,
		SyncInterval:      syncInterval,
		ConnectorID:       connectorID,
		GroupPrefixes:     groupPrefixes,
		UserGroupPrefixes: userGroupPrefixes,
		TenantID:          tenantID,
		ClientID:          clientID,
		Host:              host,
		Credential:        clientSecret,
		CreatedAt:         now,
		UpdatedAt:         now,
	}

	if err := m.repo.CreateIntegration(ctx, integration); err != nil {
		return nil, err
	}

	m.accountManager.StoreEvent(ctx, userID, strconv.FormatInt(int64(integration.ID), 10), accountID, activity.IntegrationCreated, map[string]any{
		"type":     "idp_pull",
		"provider": string(integration.Provider),
	})

	return integration, nil
}

// UpdateAzureIntegration applies partial updates to an Entra ID integration.
// Changing tenant_id or client_id without providing a new client_secret is rejected.
func (m *managerImpl) UpdateAzureIntegration(ctx context.Context, accountID, userID string, id idppull.IntegrationID, input idppull.UpdateAzureInput) (*idppull.Integration, error) {
	ctx, err := m.validatePermission(ctx, accountID, userID, operations.Update)
	if err != nil {
		return nil, err
	}

	unlock := m.lockAccount(accountID)
	defer unlock()

	hasNewSecret := input.ClientSecret != nil && strings.TrimSpace(*input.ClientSecret) != ""
	var current *idppull.Integration
	if hasNewSecret {
		current, err = m.repo.GetIntegration(ctx, accountID, id, idppull.ProviderAzure)
	} else {
		current, err = m.repo.GetIntegrationWithCredential(ctx, accountID, id, idppull.ProviderAzure)
	}
	if err != nil {
		return nil, err
	}

	updated := current.Copy()
	identityChanged := false

	if input.TenantID != nil {
		tenantID, err := idppull.ValidateTenantID(*input.TenantID)
		if err != nil {
			return nil, status.Errorf(status.InvalidArgument, "%s", err.Error())
		}
		if tenantID != current.TenantID {
			identityChanged = true
			updated.TenantID = tenantID
		}
	}
	if input.ClientID != nil {
		clientID, err := idppull.ValidateClientID(*input.ClientID)
		if err != nil {
			return nil, status.Errorf(status.InvalidArgument, "%s", err.Error())
		}
		if clientID != current.ClientID {
			identityChanged = true
			updated.ClientID = clientID
		}
	}

	if identityChanged && !hasNewSecret {
		return nil, status.Errorf(status.InvalidArgument, "client_secret is required when changing tenant_id or client_id")
	}
	if hasNewSecret {
		clientSecret, err := idppull.DecodeAzureClientSecret(*input.ClientSecret)
		if err != nil {
			return nil, status.Errorf(status.InvalidArgument, "%s", err.Error())
		}
		updated.Credential = clientSecret
	}

	if err := applyCommonUpdateFields(updated, input.Enabled, input.SyncInterval, input.ConnectorID, input.GroupPrefixes, input.UserGroupPrefixes); err != nil {
		return nil, err
	}
	if updated.Enabled && !current.Enabled {
		if err := m.ensureNoOtherActiveIdPSync(ctx, accountID, updated.ID); err != nil {
			return nil, err
		}
	}
	updated.UpdatedAt = m.now().UTC()

	if err := m.repo.UpdateIntegration(ctx, updated); err != nil {
		return nil, err
	}
	m.clearBackoff(updated.ID)

	m.accountManager.StoreEvent(ctx, userID, strconv.FormatInt(int64(updated.ID), 10), accountID, activity.IntegrationUpdated, map[string]any{
		"type":     "idp_pull",
		"provider": string(updated.Provider),
		"enabled":  updated.Enabled,
	})

	return updated, nil
}

// DeleteAzureIntegration releases integration ownership and removes an Entra ID integration.
func (m *managerImpl) DeleteAzureIntegration(ctx context.Context, accountID, userID string, id idppull.IntegrationID) error {
	return m.deleteIntegration(ctx, accountID, userID, id, idppull.ProviderAzure)
}

// SyncAzureIntegration executes a synchronous manual pull sync for an Entra ID integration.
func (m *managerImpl) SyncAzureIntegration(ctx context.Context, accountID, userID string, id idppull.IntegrationID) error {
	ctx, err := m.validatePermission(ctx, accountID, userID, operations.Update)
	if err != nil {
		return err
	}
	return m.runManualSync(ctx, accountID, id, idppull.ProviderAzure)
}

// GetAzureSyncLogs returns recent sync logs for an Entra ID integration.
func (m *managerImpl) GetAzureSyncLogs(ctx context.Context, accountID, userID string, id idppull.IntegrationID) ([]*idppull.SyncLog, error) {
	return m.getSyncLogs(ctx, accountID, userID, id, idppull.ProviderAzure)
}

func (m *managerImpl) deleteIntegration(ctx context.Context, accountID, userID string, id idppull.IntegrationID, provider idppull.Provider) error {
	ctx, err := m.validatePermission(ctx, accountID, userID, operations.Delete)
	if err != nil {
		return err
	}

	unlock := m.lockAccount(accountID)
	defer unlock()

	current, err := m.repo.GetIntegration(ctx, accountID, id, provider)
	if err != nil {
		return err
	}

	if err := m.releaseIntegrationOwnership(ctx, current); err != nil {
		return err
	}

	err = m.conn.RunInTx(ctx, func(tx *db.Tx) error {
		return m.repo.WithTx(tx).DeleteIntegration(ctx, accountID, id)
	})
	if err != nil {
		return err
	}

	m.mu.Lock()
	m.untrackIntegrationLocked(accountID, id)
	m.mu.Unlock()

	m.accountManager.StoreEvent(ctx, userID, strconv.FormatInt(int64(id), 10), accountID, activity.IntegrationDeleted, map[string]any{
		"type":     "idp_pull",
		"provider": string(provider),
	})

	return nil
}

func (m *managerImpl) getSyncLogs(ctx context.Context, accountID, userID string, id idppull.IntegrationID, provider idppull.Provider) ([]*idppull.SyncLog, error) {
	ctx, err := m.validatePermission(ctx, accountID, userID, operations.Read)
	if err != nil {
		return nil, err
	}

	if _, err := m.repo.GetIntegration(ctx, accountID, id, provider); err != nil {
		return nil, err
	}

	return m.repo.ListSyncLogs(ctx, accountID, id, idppull.MaxSyncLogsPerIntegration)
}

func (m *managerImpl) runManualSync(ctx context.Context, accountID string, id idppull.IntegrationID, provider idppull.Provider) error {
	m.mu.Lock()
	if m.stopped {
		m.mu.Unlock()
		return status.Errorf(status.Internal, "IdP sync manager is shutting down")
	}
	m.wg.Add(1)
	m.mu.Unlock()
	defer m.wg.Done()

	m.clearBackoff(id)
	return m.syncIntegration(ctx, accountID, id, provider, false)
}

func (m *managerImpl) releaseIntegrationOwnership(ctx context.Context, integration *idppull.Integration) error {
	ref := integration_reference.IntegrationReference{
		ID:              int(integration.ID),
		IntegrationType: integration.IntegrationRefType(),
	}

	accountUsers, err := m.store.GetAccountUsers(ctx, store.LockingStrengthNone, integration.AccountID)
	if err != nil {
		return err
	}
	usersToRelease := make([]*types.User, 0)
	for _, u := range accountUsers {
		if u.IsServiceUser || u.Role == types.UserRoleOwner {
			continue
		}
		if u.Issued == types.UserIssuedIntegration && u.IntegrationReference == ref {
			updated := u.Copy()
			updated.Issued = types.UserIssuedAPI
			updated.IntegrationReference = integration_reference.IntegrationReference{}
			usersToRelease = append(usersToRelease, updated)
		}
	}
	if len(usersToRelease) > 0 {
		if _, err := m.accountManager.SaveOrAddUsers(ctx, integration.AccountID, activity.SystemInitiator, usersToRelease, false); err != nil {
			return err
		}
	}

	accountGroups, err := m.store.GetAccountGroups(ctx, store.LockingStrengthNone, integration.AccountID)
	if err != nil {
		return err
	}
	for _, g := range accountGroups {
		if g.Issued == types.GroupIssuedIntegration && g.IntegrationReference == ref {
			updated := g.Copy()
			updated.Issued = types.GroupIssuedAPI
			updated.IntegrationReference = integration_reference.IntegrationReference{}
			if err := m.accountManager.UpdateGroup(ctx, integration.AccountID, activity.SystemInitiator, updated); err != nil {
				return err
			}
		}
	}
	return nil
}

func applyCommonUpdateFields(
	updated *idppull.Integration,
	enabled *bool,
	syncInterval *int,
	connectorID *string,
	groupPrefixes *[]string,
	userGroupPrefixes *[]string,
) error {
	if enabled != nil {
		updated.Enabled = *enabled
	}
	if syncInterval != nil {
		interval, err := idppull.ValidateSyncInterval(syncInterval, false)
		if err != nil {
			return status.Errorf(status.InvalidArgument, "%s", err.Error())
		}
		updated.SyncInterval = interval
	}
	if connectorID != nil {
		trimmed := strings.TrimSpace(*connectorID)
		if utf8.RuneCountInString(trimmed) > idppull.MaxPrefixLength {
			return status.Errorf(status.InvalidArgument, "connector_id must be at most %d characters", idppull.MaxPrefixLength)
		}
		updated.ConnectorID = trimmed
	}
	if groupPrefixes != nil {
		gp, err := idppull.SanitizePrefixes(*groupPrefixes)
		if err != nil {
			return status.Errorf(status.InvalidArgument, "group_prefixes: %s", err.Error())
		}
		updated.GroupPrefixes = gp
	}
	if userGroupPrefixes != nil {
		ugp, err := idppull.SanitizePrefixes(*userGroupPrefixes)
		if err != nil {
			return status.Errorf(status.InvalidArgument, "user_group_prefixes: %s", err.Error())
		}
		updated.UserGroupPrefixes = ugp
	}
	return nil
}
