package lease

import (
	"context"
	"errors"
	"fmt"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
	log "github.com/sirupsen/logrus"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"

	"github.com/netbirdio/netbird/management/internals/shared/db"
)

const (
	defaultReleaseTimeout = 3 * time.Second
	minSafetyMargin       = 5 * time.Millisecond
)

var (
	// ErrLeaseLost indicates that a held lease expired, was released, or was
	// taken over by another instance.
	ErrLeaseLost = errors.New("worker lease lost")

	// ErrLeaseNotAcquired indicates that another instance currently holds the lease.
	ErrLeaseNotAcquired = errors.New("worker lease currently held by another instance")
)

type acquireError struct {
	err error
}

func (e *acquireError) Error() string { return e.err.Error() }
func (e *acquireError) Unwrap() error { return e.err }

// InstanceID is a process-lifetime stable HA replica identifier used for worker
// lease ownership and HA coordination. It is distinct from the peer-liveness
// registration epoch, which rotates after a heartbeat lapse.
type InstanceID string

// NewInstanceID generates a new unique process-lifetime HA instance identifier.
func NewInstanceID() InstanceID {
	return InstanceID(uuid.NewString())
}

// TaskName uniquely identifies a leased background task.
type TaskName string

// FencingToken is a strictly monotonically increasing counter incremented on
// each lease grant or takeover so stale owners can be fenced off.
type FencingToken int64

// WorkerLease is the GORM schema model for the worker_leases table.
type WorkerLease struct {
	TaskName     string    `gorm:"column:task_name;primaryKey;type:varchar(255)"`
	OwnerID      string    `gorm:"column:owner_id;type:varchar(255);not null"`
	ExpiresAt    time.Time `gorm:"column:expires_at;not null"`
	FencingToken int64     `gorm:"column:fencing_token;not null"`
	UpdatedAt    time.Time `gorm:"column:updated_at;not null"`
}

// TableName returns the database table name for worker leases.
func (WorkerLease) TableName() string {
	return "worker_leases"
}

// Lease represents an acquired worker lease and its fencing token.
type Lease struct {
	TaskName     TaskName
	OwnerID      InstanceID
	FencingToken FencingToken
	ExpiresAt    time.Time

	// localExpiresAt bounds the lease expiry using the local monotonic clock
	// captured before the DB write so wall-clock skew between PostgreSQL and
	// this process cannot delay pre-expiry cancellation or cause false churn.
	localExpiresAt time.Time
}

// Observer receives lifecycle callbacks from a Manager for metrics and diagnostics.
type Observer interface {
	OnAcquired(ctx context.Context, lease Lease)
	OnRenewed(ctx context.Context, lease Lease)
	OnRenewFailed(ctx context.Context, task TaskName, err error)
	OnLeaseLost(ctx context.Context, lease Lease)
	OnReleased(ctx context.Context, lease Lease)
	OnFencingRejected(ctx context.Context, lease Lease)
}

// Option customizes a Manager.
type Option func(*Manager)

// WithObserver registers an Observer that receives lease lifecycle events.
func WithObserver(observer Observer) Option {
	return func(m *Manager) {
		m.observer = observer
	}
}

// WithClock overrides both local and database clocks used for lease timestamps.
// Primarily for deterministic unit tests; when unset on PostgreSQL, the database
// server clock (clock_timestamp) is used for DB rows and the local monotonic
// clock is used for pre-expiry cancellation.
func WithClock(clock func() time.Time) Option {
	return func(m *Manager) {
		m.clock = clock
	}
}

// WithDBClock overrides only the database clock while keeping the local monotonic
// clock intact. Used to test resilience against DB-vs-host wall-clock skew.
func WithDBClock(clock func() time.Time) Option {
	return func(m *Manager) {
		m.dbClock = clock
	}
}

// Manager coordinates named singleton worker leases backed by SQL transactions.
type Manager struct {
	conn     *db.Conn
	ownerID  InstanceID
	clock    func() time.Time
	dbClock  func() time.Time
	observer Observer
}

// NewManager creates a Lease Manager bound to conn and a stable haInstanceID.
func NewManager(conn *db.Conn, ownerID InstanceID, opts ...Option) (*Manager, error) {
	if conn == nil {
		return nil, errors.New("database connection is required")
	}
	if ownerID == "" {
		return nil, errors.New("HA instance ID is required")
	}
	m := &Manager{
		conn:    conn,
		ownerID: ownerID,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(m)
		}
	}
	return m, nil
}

// OwnerID returns the stable HA instance ID of this manager.
func (m *Manager) OwnerID() InstanceID {
	return m.ownerID
}

// Acquire attempts to acquire or take over an expired lease for task with the given TTL.
// It returns (lease, true, nil) when acquired, or (Lease{}, false, nil) when an
// unexpired lease is already held (even by the same instance).
func (m *Manager) Acquire(ctx context.Context, task TaskName, ttl time.Duration) (Lease, bool, error) {
	if task == "" {
		return Lease{}, false, errors.New("task name is required")
	}
	if ttl <= 0 {
		return Lease{}, false, errors.New("lease TTL must be positive")
	}

	// Capture local monotonic time before the transaction starts so localExpiresAt
	// is conservatively <= the database expiry even with network RTT or clock skew.
	localBefore := m.localNow()
	localExpiresAt := localBefore.Add(ttl)

	var granted Lease
	var acquired bool

	err := m.conn.RunInTx(ctx, func(tx *db.Tx) error {
		gormTx := m.conn.DB(tx)
		now, err := m.currentTime(gormTx)
		if err != nil {
			return fmt.Errorf("read current time: %w", err)
		}
		expiresAt := now.Add(ttl)

		initial := WorkerLease{
			TaskName:     string(task),
			OwnerID:      string(m.ownerID),
			ExpiresAt:    expiresAt,
			FencingToken: 1,
			UpdatedAt:    now,
		}
		res := gormTx.Clauses(clause.OnConflict{
			Columns:   []clause.Column{{Name: "task_name"}},
			DoNothing: true,
		}).Create(&initial)
		if res.Error != nil {
			return fmt.Errorf("insert worker lease %s: %w", task, res.Error)
		}
		if res.RowsAffected == 1 {
			granted = Lease{
				TaskName:       task,
				OwnerID:        m.ownerID,
				FencingToken:   1,
				ExpiresAt:      expiresAt,
				localExpiresAt: localExpiresAt,
			}
			acquired = true
			return nil
		}

		query := gormTx.Where("task_name = ?", string(task))
		if m.conn.Engine() == db.PostgresStoreEngine {
			query = query.Clauses(clause.Locking{Strength: "UPDATE"})
		}

		var existing WorkerLease
		if err := query.Take(&existing).Error; err != nil {
			return fmt.Errorf("select worker lease %s: %w", task, err)
		}

		// Read clock_timestamp() after acquiring FOR UPDATE so lock wait time is accounted for.
		now, err = m.currentTime(gormTx)
		if err != nil {
			return fmt.Errorf("read current time after lock: %w", err)
		}

		if existing.OwnerID != "" && existing.ExpiresAt.After(now) {
			return nil
		}

		expiresAt = now.Add(ttl)
		nextToken := existing.FencingToken + 1
		updateRes := gormTx.Model(&WorkerLease{}).
			Where("task_name = ?", string(task)).
			Updates(map[string]any{
				"owner_id":      string(m.ownerID),
				"expires_at":    expiresAt,
				"fencing_token": nextToken,
				"updated_at":    now,
			})
		if updateRes.Error != nil {
			return fmt.Errorf("update worker lease %s: %w", task, updateRes.Error)
		}

		granted = Lease{
			TaskName:       task,
			OwnerID:        m.ownerID,
			FencingToken:   FencingToken(nextToken),
			ExpiresAt:      expiresAt,
			localExpiresAt: localExpiresAt,
		}
		acquired = true
		return nil
	})
	if err != nil {
		return Lease{}, false, err
	}
	if acquired && m.observer != nil {
		m.observer.OnAcquired(ctx, granted)
	}
	return granted, acquired, nil
}

// Renew extends an active lease held by this instance with the same fencing token.
// Returns ErrLeaseLost if the lease has expired, been released, or been taken over.
func (m *Manager) Renew(ctx context.Context, lease Lease, ttl time.Duration) (Lease, error) {
	if lease.TaskName == "" || lease.FencingToken <= 0 {
		return Lease{}, errors.New("invalid lease")
	}
	if lease.OwnerID != m.ownerID {
		return Lease{}, ErrLeaseLost
	}
	if ttl <= 0 {
		return Lease{}, errors.New("lease TTL must be positive")
	}

	localBefore := m.localNow()
	localExpiresAt := localBefore.Add(ttl)

	var renewed Lease
	err := m.conn.RunInTx(ctx, func(tx *db.Tx) error {
		gormTx := m.conn.DB(tx)
		now, err := m.currentTime(gormTx)
		if err != nil {
			return fmt.Errorf("read current time: %w", err)
		}
		expiresAt := now.Add(ttl)

		res := gormTx.Model(&WorkerLease{}).
			Where("task_name = ? AND owner_id = ? AND fencing_token = ? AND expires_at > ?",
				string(lease.TaskName), string(m.ownerID), int64(lease.FencingToken), now).
			Updates(map[string]any{
				"expires_at": expiresAt,
				"updated_at": now,
			})
		if res.Error != nil {
			return fmt.Errorf("renew worker lease %s: %w", lease.TaskName, res.Error)
		}
		if res.RowsAffected != 1 {
			return ErrLeaseLost
		}

		renewed = Lease{
			TaskName:       lease.TaskName,
			OwnerID:        m.ownerID,
			FencingToken:   lease.FencingToken,
			ExpiresAt:      expiresAt,
			localExpiresAt: localExpiresAt,
		}
		return nil
	})
	if err != nil {
		if m.observer != nil && !errors.Is(err, context.Canceled) && ctx.Err() != context.Canceled {
			m.observer.OnRenewFailed(ctx, lease.TaskName, err)
		}
		return Lease{}, err
	}
	if m.observer != nil {
		m.observer.OnRenewed(ctx, renewed)
	}
	return renewed, nil
}

// Release relinquishes a lease held by this instance while retaining the row's
// fencing_token high-water mark so future acquisitions stay strictly monotonic.
func (m *Manager) Release(ctx context.Context, lease Lease) error {
	if lease.TaskName == "" || lease.FencingToken <= 0 {
		return errors.New("invalid lease")
	}
	if lease.OwnerID != m.ownerID {
		return ErrLeaseLost
	}

	err := m.conn.RunInTx(ctx, func(tx *db.Tx) error {
		gormTx := m.conn.DB(tx)
		now, err := m.currentTime(gormTx)
		if err != nil {
			return fmt.Errorf("read current time: %w", err)
		}

		res := gormTx.Model(&WorkerLease{}).
			Where("task_name = ? AND owner_id = ? AND fencing_token = ?",
				string(lease.TaskName), string(m.ownerID), int64(lease.FencingToken)).
			Updates(map[string]any{
				"owner_id":   "",
				"expires_at": time.Unix(0, 0).UTC(),
				"updated_at": now,
			})
		if res.Error != nil {
			return fmt.Errorf("release worker lease %s: %w", lease.TaskName, res.Error)
		}
		if res.RowsAffected != 1 {
			return ErrLeaseLost
		}
		return nil
	})
	if err == nil && m.observer != nil {
		m.observer.OnReleased(ctx, lease)
	}
	return err
}

// VerifyFencing verifies inside tx (or autocommit when tx is nil) that lease is
// still active with its exact owner and fencing token. Call this in the same
// transaction as a non-idempotent write to fence off stale owners.
func (m *Manager) VerifyFencing(ctx context.Context, tx *db.Tx, lease Lease) error {
	if lease.TaskName == "" || lease.FencingToken <= 0 || lease.OwnerID == "" || lease.OwnerID != m.ownerID {
		if m.observer != nil {
			m.observer.OnFencingRejected(ctx, lease)
		}
		return ErrLeaseLost
	}

	gormDB := m.conn.DB(tx).WithContext(ctx)
	query := gormDB.Where("task_name = ?", string(lease.TaskName))
	if tx != nil && m.conn.Engine() == db.PostgresStoreEngine {
		query = query.Clauses(clause.Locking{Strength: "SHARE"})
	}

	var existing WorkerLease
	err := query.Take(&existing).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		if m.observer != nil {
			m.observer.OnFencingRejected(ctx, lease)
		}
		return ErrLeaseLost
	}
	if err != nil {
		return fmt.Errorf("verify fencing for %s: %w", lease.TaskName, err)
	}

	// Read clock_timestamp() after acquiring FOR SHARE so any lock wait time
	// is accounted for before checking expiry.
	now, err := m.currentTime(gormDB)
	if err != nil {
		return fmt.Errorf("read current time after lock: %w", err)
	}

	if existing.OwnerID != string(m.ownerID) ||
		existing.FencingToken != int64(lease.FencingToken) ||
		!existing.ExpiresAt.After(now) {
		if m.observer != nil {
			m.observer.OnFencingRejected(ctx, lease)
		}
		return ErrLeaseLost
	}
	return nil
}

// RunConfig controls lease acquisition, renewal, and pre-expiry cancellation for a worker.
type RunConfig struct {
	TaskName       TaskName
	TTL            time.Duration
	RenewInterval  time.Duration
	RetryInterval  time.Duration
	SafetyMargin   time.Duration
	ReleaseTimeout time.Duration
}

func (c RunConfig) normalize() (RunConfig, error) {
	if c.TaskName == "" {
		return RunConfig{}, errors.New("task name is required")
	}
	if c.TTL <= 0 {
		return RunConfig{}, errors.New("lease TTL must be positive")
	}
	if c.RenewInterval <= 0 {
		c.RenewInterval = c.TTL / 3
	}
	if c.RenewInterval <= 0 || c.RenewInterval >= c.TTL {
		return RunConfig{}, errors.New("renew interval must be positive and less than TTL")
	}
	if c.RetryInterval <= 0 {
		c.RetryInterval = c.RenewInterval
	}
	if c.SafetyMargin <= 0 {
		margin := min(c.RenewInterval/2, c.TTL/4)
		if margin < minSafetyMargin && c.TTL > minSafetyMargin*2 {
			margin = minSafetyMargin
		}
		if margin <= 0 {
			margin = time.Millisecond
		}
		c.SafetyMargin = margin
	}
	if c.SafetyMargin >= c.TTL {
		return RunConfig{}, errors.New("safety margin must be less than TTL")
	}
	if c.RenewInterval+c.SafetyMargin >= c.TTL {
		return RunConfig{}, errors.New("renew interval plus safety margin must be less than TTL")
	}
	if c.ReleaseTimeout <= 0 {
		c.ReleaseTimeout = defaultReleaseTimeout
	}
	return c, nil
}

// AcquireAndRun acquires the lease once, runs work while renewing the lease in the
// background, cancels work's context strictly before lease expiry if renewal fails,
// and releases the lease on clean exit.
func (m *Manager) AcquireAndRun(ctx context.Context, cfg RunConfig, work func(ctx context.Context, lease Lease) error) error {
	err := m.acquireAndRun(ctx, cfg, work)
	var acqErr *acquireError
	if errors.As(err, &acqErr) {
		return acqErr.err
	}
	return err
}

func (m *Manager) acquireAndRun(ctx context.Context, cfg RunConfig, work func(ctx context.Context, lease Lease) error) error {
	if work == nil {
		return errors.New("worker function is required")
	}
	norm, err := cfg.normalize()
	if err != nil {
		return err
	}

	held, acquired, err := m.Acquire(ctx, norm.TaskName, norm.TTL)
	if err != nil {
		return &acquireError{err: err}
	}
	if !acquired {
		return ErrLeaseNotAcquired
	}

	workCtx, cancelWork := context.WithCancel(ctx)
	renewLoopCtx, cancelRenew := context.WithCancel(ctx)
	workDone := make(chan struct{})
	renewDone := make(chan struct{})
	var leaseLost atomic.Bool

	go func(initialLease Lease) {
		defer close(renewDone)
		m.renewLoop(renewLoopCtx, norm, initialLease, workDone, cancelWork, &leaseLost)
	}(held)

	// Always stop and join renewLoop (even if work panics) and cancel any slow
	// in-flight Renew DB call immediately when work returns.
	workErr := func() error {
		defer func() {
			close(workDone)
			cancelRenew()
			<-renewDone
			cancelWork()
		}()
		return work(workCtx, held)
	}()

	if !leaseLost.Load() {
		releaseCtx, releaseCancel := context.WithTimeout(context.WithoutCancel(ctx), norm.ReleaseTimeout)
		if relErr := m.Release(releaseCtx, held); relErr != nil && !errors.Is(relErr, ErrLeaseLost) {
			log.WithContext(ctx).Warnf("release worker lease %s: %v", norm.TaskName, relErr)
		}
		releaseCancel()
	}

	if ctx.Err() != nil {
		return ctx.Err()
	}
	if leaseLost.Load() {
		return ErrLeaseLost
	}
	return workErr
}

// RunWithLease repeatedly contends for the named lease until ctx is cancelled or
// work returns a non-context error while holding a valid lease. Transient database
// errors during Acquire are logged and retried so a failover does not kill the worker.
func (m *Manager) RunWithLease(ctx context.Context, cfg RunConfig, work func(ctx context.Context, lease Lease) error) error {
	if work == nil {
		return errors.New("worker function is required")
	}
	norm, err := cfg.normalize()
	if err != nil {
		return err
	}

	for {
		if ctx.Err() != nil {
			return ctx.Err()
		}

		err := m.acquireAndRun(ctx, norm, work)
		if err == nil {
			return nil
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}

		var acqErr *acquireError
		switch {
		case errors.As(err, &acqErr):
			log.WithContext(ctx).Warnf("transient error acquiring worker lease %s: %v", norm.TaskName, acqErr.err)
		case errors.Is(err, ErrLeaseNotAcquired), errors.Is(err, ErrLeaseLost):
			// Expected contention or leadership loss; retry after RetryInterval.
		default:
			return err
		}

		timer := time.NewTimer(norm.RetryInterval)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
}

func (m *Manager) renewLoop(
	parentCtx context.Context,
	cfg RunConfig,
	current Lease,
	workDone <-chan struct{},
	cancelWork context.CancelFunc,
	leaseLost *atomic.Bool,
) {
	renewTimer := time.NewTimer(cfg.RenewInterval)
	defer renewTimer.Stop()

	expiryTimer := time.NewTimer(m.timeUntilSafetyDeadline(current, cfg.SafetyMargin))
	defer expiryTimer.Stop()

	for {
		select {
		case <-workDone:
			return
		case <-parentCtx.Done():
			cancelWork()
			return
		case <-expiryTimer.C:
			leaseLost.Store(true)
			cancelWork()
			if m.observer != nil {
				m.observer.OnLeaseLost(parentCtx, current)
			}
			log.WithContext(parentCtx).Warnf("worker lease %s approaching expiry without renewal, cancelling worker", cfg.TaskName)
			return
		case <-renewTimer.C:
			renewTimeout := m.timeUntilSafetyDeadline(current, cfg.SafetyMargin)
			if renewTimeout <= time.Nanosecond {
				leaseLost.Store(true)
				cancelWork()
				if m.observer != nil {
					m.observer.OnLeaseLost(parentCtx, current)
				}
				return
			}

			renewCtx, renewCancel := context.WithTimeout(parentCtx, renewTimeout)
			updated, err := m.Renew(renewCtx, current, cfg.TTL)
			renewCancel()

			if err == nil {
				current = updated
				expiryTimer.Reset(m.timeUntilSafetyDeadline(current, cfg.SafetyMargin))
				renewTimer.Reset(cfg.RenewInterval)
				continue
			}

			if parentCtx.Err() != nil {
				return
			}

			if errors.Is(err, ErrLeaseLost) {
				leaseLost.Store(true)
				cancelWork()
				if m.observer != nil {
					m.observer.OnLeaseLost(parentCtx, current)
				}
				log.WithContext(parentCtx).Warnf("worker lease %s lost during renewal, cancelling worker", cfg.TaskName)
				return
			}

			log.WithContext(parentCtx).Warnf("transient error renewing worker lease %s: %v", cfg.TaskName, err)
			retryDelay := max(cfg.RenewInterval/2, 5*time.Millisecond)
			renewTimer.Reset(retryDelay)
		}
	}
}

func (m *Manager) localNow() time.Time {
	if m.clock != nil {
		return m.clock().UTC()
	}
	return time.Now()
}

func (m *Manager) timeUntilSafetyDeadline(l Lease, safetyMargin time.Duration) time.Duration {
	ref := l.localExpiresAt
	if ref.IsZero() {
		ref = l.ExpiresAt
	}
	deadline := ref.Add(-safetyMargin)

	var wait time.Duration
	if m.clock != nil {
		wait = deadline.Sub(m.clock().UTC())
	} else {
		wait = time.Until(deadline)
	}
	if wait <= 0 {
		return time.Nanosecond
	}
	return wait
}

func (m *Manager) currentTime(gormDB *gorm.DB) (time.Time, error) {
	if m.dbClock != nil {
		return m.dbClock().UTC(), nil
	}
	if m.clock != nil {
		return m.clock().UTC(), nil
	}
	if m.conn.Engine() == db.PostgresStoreEngine {
		var now time.Time
		if err := gormDB.Raw("SELECT clock_timestamp()").Scan(&now).Error; err != nil {
			return time.Time{}, err
		}
		return now.UTC(), nil
	}
	return time.Now().UTC(), nil
}
