package jobs

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"

	"github.com/netbirdio/netbird/management/internals/shared/db"
	nbpeer "github.com/netbirdio/netbird/management/server/peer"
	"github.com/netbirdio/netbird/management/server/types"
)

const (
	idxOnePendingJobPerPeer = "idx_jobs_one_pending_per_peer"
	idxPendingJobDeadline   = "idx_jobs_pending_response_deadline"
)

var (
	// ErrPeerNotConnected is returned when PostgreSQL peer liveness shows no active
	// non-stale owning Management instance for the peer.
	ErrPeerNotConnected = errors.New("peer not connected")
	// ErrPeerHasPendingJob is returned when the peer already has an active pending job.
	ErrPeerHasPendingJob = errors.New("peer already has pending job")
	// ErrJobNotPending is returned when a job is missing or no longer in pending status.
	ErrJobNotPending = errors.New("job is not pending")
	// ErrJobExpired is returned when a pending job's durable response deadline has passed.
	ErrJobExpired = errors.New("job response deadline expired")
)

// RunSchemaMigration applies the additive HA peer-job schema changes: ensures the
// response_deadline column exists, resolves any legacy duplicate pending rows, and
// creates the partial unique index enforcing at most one active pending job per peer
// plus the reaper deadline index. Works on both PostgreSQL and SQLite.
func RunSchemaMigration(ctx context.Context, tx *gorm.DB) error {
	if err := tx.WithContext(ctx).AutoMigrate(&types.Job{}); err != nil {
		return fmt.Errorf("automigrate jobs table: %w", err)
	}

	// Clean up any legacy duplicate pending rows before installing the partial unique index.
	dedupSQL := `UPDATE jobs
		SET status = ?,
		    failed_reason = ?,
		    completed_at = CURRENT_TIMESTAMP
		WHERE status = ?
		  AND id NOT IN (
		      SELECT MAX(id) FROM jobs WHERE status = ? GROUP BY peer_id
		  )`
	if err := tx.WithContext(ctx).Exec(
		dedupSQL,
		types.JobStatusFailed,
		"Pending job cleanup: superseded during HA migration",
		types.JobStatusPending,
		types.JobStatusPending,
	).Error; err != nil {
		return fmt.Errorf("deduplicate pending jobs: %w", err)
	}

	uniqueIdxSQL := fmt.Sprintf(
		"CREATE UNIQUE INDEX IF NOT EXISTS %s ON jobs (peer_id) WHERE status = '%s'",
		idxOnePendingJobPerPeer,
		types.JobStatusPending,
	)
	if err := tx.WithContext(ctx).Exec(uniqueIdxSQL).Error; err != nil {
		return fmt.Errorf("create partial unique pending job index: %w", err)
	}

	deadlineIdxSQL := fmt.Sprintf(
		"CREATE INDEX IF NOT EXISTS %s ON jobs (response_deadline) WHERE status = '%s' AND response_deadline IS NOT NULL",
		idxPendingJobDeadline,
		types.JobStatusPending,
	)
	if err := tx.WithContext(ctx).Exec(deadlineIdxSQL).Error; err != nil {
		return fmt.Errorf("create pending job response_deadline index: %w", err)
	}

	return nil
}

// StoreOption configures a Store.
type StoreOption func(*Store)

// WithClock overrides the clock used by Store (intended for deterministic tests).
func WithClock(clock func() time.Time) StoreOption {
	return func(s *Store) {
		s.clock = clock
	}
}

// Store implements authoritative PostgreSQL-backed peer-job persistence, ownership
// checks, transactional one-pending-job enforcement, and expired-job reaping.
type Store struct {
	conn  *db.Conn
	clock func() time.Time
}

// NewStore creates a durable HA peer-job Store backed by conn.
func NewStore(conn *db.Conn, opts ...StoreOption) (*Store, error) {
	if conn == nil {
		return nil, errors.New("database connection is required for HA job store")
	}
	s := &Store{conn: conn}
	for _, opt := range opts {
		if opt != nil {
			opt(s)
		}
	}
	return s, nil
}

// CreateDurablePendingJob transactionally verifies that peerID has a live owning
// Management instance in peer_connections/management_instances, sets a durable
// response_deadline using the database clock, and inserts the pending job row under
// the partial unique index enforcing at most one active pending job per peer.
func (s *Store) CreateDurablePendingJob(ctx context.Context, job *types.Job, responseWait time.Duration) (LivenessInstanceID, error) {
	if job == nil {
		return "", errors.New("job must not be nil")
	}
	if responseWait <= 0 {
		return "", errors.New("job response wait must be positive")
	}

	var ownerID LivenessInstanceID
	err := s.conn.RunInTx(ctx, func(tx *db.Tx) error {
		gormTx := s.conn.DB(tx).WithContext(ctx)

		// Lock the peer row on Postgres to serialize peer deletion vs job creation.
		peerQuery := gormTx.Table("peers").Select("id").Where("account_id = ? AND id = ?", job.AccountID, job.PeerID)
		if s.conn.Engine() == db.PostgresStoreEngine {
			peerQuery = peerQuery.Clauses(clause.Locking{Strength: "UPDATE"})
		}
		var existingPeerID string
		if err := peerQuery.Take(&existingPeerID).Error; err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				return ErrPeerNotConnected
			}
			return fmt.Errorf("lock peer for job creation: %w", err)
		}

		// Authoritative peer-liveness owner lookup: instance must be non-null and not stale.
		owner, err := s.lookupLivePeerOwner(gormTx, AccountID(job.AccountID), PeerID(job.PeerID))
		if err != nil {
			return err
		}
		if owner == "" {
			return ErrPeerNotConnected
		}

		now, err := s.currentTime(gormTx)
		if err != nil {
			return fmt.Errorf("read database time: %w", err)
		}

		deadline := now.Add(responseWait)
		job.Status = types.JobStatusPending
		job.CreatedAt = now
		job.ResponseDeadline = &deadline

		if err := gormTx.Create(job).Error; err != nil {
			if isPendingJobUniqueViolation(err) {
				return ErrPeerHasPendingJob
			}
			return fmt.Errorf("insert pending job: %w", err)
		}

		ownerID = owner
		return nil
	})
	if err != nil {
		return "", err
	}
	return ownerID, nil
}

// GetPendingJobForDispatch loads an authoritative pending job from the store on the
// owning Management replica and verifies that it matches peerID and has not expired.
func (s *Store) GetPendingJobForDispatch(ctx context.Context, accountID AccountID, jobID JobID, peerID PeerID) (*types.Job, error) {
	gormDB := s.conn.DB(nil).WithContext(ctx)
	var job types.Job
	err := gormDB.
		Where("id = ? AND account_id = ? AND peer_id = ? AND status = ?", string(jobID), string(accountID), string(peerID), types.JobStatusPending).
		First(&job).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, ErrJobNotPending
	}
	if err != nil {
		return nil, fmt.Errorf("load pending job %s: %w", jobID, err)
	}

	now, err := s.currentTime(gormDB)
	if err != nil {
		return nil, fmt.Errorf("read database time: %w", err)
	}
	if job.ResponseDeadline != nil && !now.Before(job.ResponseDeadline.UTC()) {
		return nil, ErrJobExpired
	}
	return &job, nil
}

// CompletePendingJob records the peer's job response atomically only if the job
// belongs to peerID and is still pending.
func (s *Store) CompletePendingJob(ctx context.Context, peerID PeerID, job *types.Job) error {
	if job == nil || job.ID == "" {
		return errors.New("job ID is required")
	}
	gormDB := s.conn.DB(nil).WithContext(ctx)
	now, err := s.currentTime(gormDB)
	if err != nil {
		return fmt.Errorf("read database time: %w", err)
	}

	updates := map[string]any{
		"status":        job.Status,
		"completed_at":  now,
		"failed_reason": job.FailedReason,
	}
	if len(job.Workload.Result) > 0 {
		updates["workload_result"] = job.Workload.Result
	}

	res := gormDB.Model(&types.Job{}).
		Where("id = ? AND peer_id = ? AND status = ?", job.ID, string(peerID), types.JobStatusPending).
		Updates(updates)
	if res.Error != nil {
		return fmt.Errorf("complete pending job %s: %w", job.ID, res.Error)
	}
	if res.RowsAffected == 0 {
		return ErrJobNotPending
	}
	return nil
}

// FailPendingJob marks a single pending job failed idempotently, releasing the
// one-active-pending-job constraint for that peer.
func (s *Store) FailPendingJob(ctx context.Context, accountID AccountID, peerID PeerID, jobID JobID, reason string) error {
	gormDB := s.conn.DB(nil).WithContext(ctx)
	now, err := s.currentTime(gormDB)
	if err != nil {
		return fmt.Errorf("read database time: %w", err)
	}

	res := gormDB.Model(&types.Job{}).
		Where("account_id = ? AND peer_id = ? AND id = ? AND status = ?", string(accountID), string(peerID), string(jobID), types.JobStatusPending).
		Updates(map[string]any{
			"status":        types.JobStatusFailed,
			"failed_reason": reason,
			"completed_at":  now,
		})
	if res.Error != nil {
		return fmt.Errorf("fail pending job %s: %w", jobID, res.Error)
	}
	return nil
}

// ExpirePendingJobs idempotently marks all pending jobs whose response_deadline
// has elapsed as failed, releasing the partial unique pending-job constraint.
func (s *Store) ExpirePendingJobs(ctx context.Context, reason string) (int64, error) {
	gormDB := s.conn.DB(nil).WithContext(ctx)
	now, err := s.currentTime(gormDB)
	if err != nil {
		return 0, fmt.Errorf("read database time: %w", err)
	}

	res := gormDB.Model(&types.Job{}).
		Where("status = ? AND response_deadline IS NOT NULL AND response_deadline <= ?", types.JobStatusPending, now).
		Updates(map[string]any{
			"status":        types.JobStatusFailed,
			"failed_reason": reason,
			"completed_at":  now,
		})
	if res.Error != nil {
		return 0, fmt.Errorf("expire pending jobs: %w", res.Error)
	}
	return res.RowsAffected, nil
}

func (s *Store) lookupLivePeerOwner(gormTx *gorm.DB, accountID AccountID, peerID PeerID) (LivenessInstanceID, error) {
	var instanceID sql.NullString
	var thresholdExpr string
	var thresholdArg any

	switch {
	case s.clock != nil:
		thresholdExpr = "?"
		thresholdArg = s.clock().UTC().Add(-nbpeer.InstanceStaleAfter)
	case s.conn.Engine() == db.SqliteStoreEngine:
		thresholdExpr = "datetime('now', ?)"
		thresholdArg = fmt.Sprintf("-%d seconds", int(nbpeer.InstanceStaleAfter.Seconds()))
	default:
		thresholdExpr = "(now() - make_interval(secs => ?))"
		thresholdArg = nbpeer.InstanceStaleAfter.Seconds()
	}

	query := `SELECT pc.instance_id
		FROM peer_connections pc
		JOIN management_instances mi ON mi.id = pc.instance_id
		WHERE pc.account_id = ?
		  AND pc.peer_id = ?
		  AND pc.instance_id IS NOT NULL
		  AND mi.last_seen >= ` + thresholdExpr

	row := gormTx.Raw(query, string(accountID), string(peerID), thresholdArg).Row()
	if err := row.Scan(&instanceID); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return "", nil
		}
		return "", fmt.Errorf("lookup live peer owner: %w", err)
	}
	if !instanceID.Valid || instanceID.String == "" {
		return "", nil
	}
	return LivenessInstanceID(instanceID.String), nil
}

func (s *Store) currentTime(gormDB *gorm.DB) (time.Time, error) {
	if s.clock != nil {
		return s.clock().UTC(), nil
	}
	if s.conn.Engine() == db.PostgresStoreEngine {
		var now time.Time
		if err := gormDB.Raw("SELECT clock_timestamp()").Scan(&now).Error; err != nil {
			return time.Time{}, err
		}
		return now.UTC(), nil
	}
	return time.Now().UTC(), nil
}

func isPendingJobUniqueViolation(err error) bool {
	if err == nil {
		return false
	}
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "23505" {
		if pgErr.ConstraintName == idxOnePendingJobPerPeer || strings.Contains(pgErr.ConstraintName, "jobs") {
			return true
		}
	}
	msg := err.Error()
	return strings.Contains(msg, "UNIQUE constraint failed: jobs.peer_id") ||
		strings.Contains(msg, idxOnePendingJobPerPeer)
}
