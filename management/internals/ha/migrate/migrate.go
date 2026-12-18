package migrate

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"hash/fnv"
	"slices"
	"time"

	log "github.com/sirupsen/logrus"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"

	"github.com/netbirdio/netbird/management/internals/shared/db"
	"github.com/netbirdio/netbird/shared/ha/redact"
)

const (
	// ledgerInitLockKey serializes initial creation of the shared schema_migrations
	// table across different StoreName namespaces on the same PostgreSQL database.
	// It is acquired and released in its own short transaction before any store-scoped
	// advisory lock is taken so lock ordering is strictly acyclic.
	ledgerInitLockKey int64 = 0x47414e4e45544d47

	unlockTimeout = 5 * time.Second
)

// StoreName identifies a logical database store in the migration ledger and advisory lock namespace.
type StoreName string

const (
	StoreManagement StoreName = "management"
	StoreActivity   StoreName = "activity"
	StoreAccessLogs StoreName = "accesslogs"
	StoreAuth       StoreName = "auth"
)

// Version uniquely identifies a migration step within a store.
type Version string

// Step defines one versioned schema migration executed on the pinned migration connection.
// Set NonTransactional only for isolated, idempotent steps that PostgreSQL cannot execute
// inside a transaction block (such as CREATE INDEX CONCURRENTLY).
type Step struct {
	Version          Version
	Description      string
	NonTransactional bool
	Apply            func(ctx context.Context, tx *gorm.DB) error
}

// Record persists an applied migration step in the schema_migrations ledger table.
type Record struct {
	StoreName   string    `gorm:"column:store_name;primaryKey;type:varchar(128)"`
	Version     string    `gorm:"column:version;primaryKey;type:varchar(128)"`
	Description string    `gorm:"column:description;type:varchar(512);not null"`
	AppliedAt   time.Time `gorm:"column:applied_at;not null"`
}

// TableName returns the database table name for the migration ledger.
func (Record) TableName() string {
	return "schema_migrations"
}

// Runner executes versioned schema migrations on a single pinned connection,
// serialized across replicas by PostgreSQL advisory locks.
type Runner struct {
	gormDB    *gorm.DB
	engine    db.Engine
	storeName StoreName
}

// NewRunner constructs a migration Runner bound to conn and storeName.
func NewRunner(conn *db.Conn, storeName StoreName) (*Runner, error) {
	if conn == nil {
		return nil, errors.New("database connection is required")
	}
	return NewRunnerFromDB(conn.DB(nil), conn.Engine(), storeName)
}

// NewRunnerFromDB constructs a migration Runner directly from a GORM handle and engine.
func NewRunnerFromDB(gormDB *gorm.DB, engine db.Engine, storeName StoreName) (*Runner, error) {
	if gormDB == nil {
		return nil, errors.New("gorm database handle is required")
	}
	if storeName == "" {
		return nil, errors.New("store name is required")
	}
	return &Runner{
		gormDB:    gormDB,
		engine:    engine,
		storeName: storeName,
	}, nil
}

// AdvisoryLockKey derives a deterministic PostgreSQL advisory lock key for storeName.
func AdvisoryLockKey(storeName StoreName) int64 {
	h := fnv.New64a()
	_, _ = h.Write([]byte("gannet:migrate:"))
	_, _ = h.Write([]byte(storeName))
	// #nosec G115 -- PostgreSQL advisory lock keys accept any signed 64-bit integer bit pattern.
	return int64(h.Sum64())
}

// WithSessionLock pins a connection from conn, acquires a PostgreSQL session-level
// advisory lock for storeName when running on PostgreSQL, executes fn, and releases
// the lock and pinned connection on return.
func WithSessionLock(ctx context.Context, conn *db.Conn, storeName StoreName, fn func(ctx context.Context) error) error {
	if conn == nil {
		return errors.New("database connection is required")
	}
	if storeName == "" {
		return errors.New("store name is required")
	}
	if fn == nil {
		return errors.New("callback is required")
	}

	sqlDB, err := conn.DB(nil).DB()
	if err != nil {
		return fmt.Errorf("unwrap sql.DB: %w", err)
	}

	sqlConn, err := sqlDB.Conn(ctx)
	if err != nil {
		return fmt.Errorf("pin lock connection: %w", err)
	}
	defer func() {
		if closeErr := sqlConn.Close(); closeErr != nil {
			log.WithContext(ctx).Debugf("close pinned lock connection: %v", closeErr)
		}
	}()

	if conn.Engine() == db.PostgresStoreEngine {
		lockKey := AdvisoryLockKey(storeName)
		if err := acquirePostgresSessionLock(ctx, sqlConn, storeName, lockKey); err != nil {
			return err
		}
		defer unlockPostgresSessionLock(ctx, sqlConn, storeName, lockKey)
	}

	return fn(ctx)
}

// WithSessionLockAndLedger pins a connection from conn, ensures the
// schema_migrations ledger exists, acquires the store-scoped PostgreSQL
// session advisory lock, runs fn, and records version in schema_migrations
// only when fn succeeds. Used for stores with an external embedded migrator
// (such as the embedded IdP) whose constructor must still run on every replica
// under serialization.
func WithSessionLockAndLedger(
	ctx context.Context,
	conn *db.Conn,
	storeName StoreName,
	version Version,
	description string,
	fn func(ctx context.Context) error,
) error {
	if conn == nil {
		return errors.New("database connection is required")
	}
	if storeName == "" {
		return errors.New("store name is required")
	}
	if version == "" {
		return errors.New("migration version is required")
	}
	if fn == nil {
		return errors.New("callback is required")
	}

	runner, err := NewRunner(conn, storeName)
	if err != nil {
		return err
	}

	sqlDB, err := conn.DB(nil).DB()
	if err != nil {
		return fmt.Errorf("unwrap sql.DB: %w", err)
	}

	sqlConn, err := sqlDB.Conn(ctx)
	if err != nil {
		return fmt.Errorf("pin lock connection: %w", err)
	}
	defer func() {
		if closeErr := sqlConn.Close(); closeErr != nil {
			log.WithContext(ctx).Debugf("close pinned lock connection: %v", closeErr)
		}
	}()

	if err := runner.ensureLedgerTable(ctx, sqlConn); err != nil {
		return err
	}

	if conn.Engine() == db.PostgresStoreEngine {
		lockKey := AdvisoryLockKey(storeName)
		if err := acquirePostgresSessionLock(ctx, sqlConn, storeName, lockKey); err != nil {
			return err
		}
		defer unlockPostgresSessionLock(ctx, sqlConn, storeName, lockKey)
	}

	if err := fn(ctx); err != nil {
		return err
	}

	pinnedDB := bindGormPool(ctx, conn.DB(nil), sqlConn)
	rec := Record{
		StoreName:   string(storeName),
		Version:     string(version),
		Description: description,
		AppliedAt:   time.Now().UTC(),
	}
	if err := pinnedDB.Clauses(clause.OnConflict{
		Columns:   []clause.Column{{Name: "store_name"}, {Name: "version"}},
		DoNothing: true,
	}).Create(&rec).Error; err != nil {
		return fmt.Errorf("record migration %s for store %s: %w", version, storeName, err)
	}
	return nil
}

// WithPostgresSessionLockAndLedger opens a dedicated PostgreSQL connection to
// dsn, serializes fn under the store-scoped advisory lock, and records version
// in schema_migrations once fn succeeds.
func WithPostgresSessionLockAndLedger(
	ctx context.Context,
	dsn string,
	storeName StoreName,
	version Version,
	description string,
	fn func(ctx context.Context) error,
) error {
	if dsn == "" {
		return errors.New("postgres DSN is required")
	}
	conn, err := db.OpenPostgresWithoutPool(ctx, dsn, db.WithMaxOpenConns(1))
	if err != nil {
		return fmt.Errorf("open postgres lock connection for store %s: %w", storeName, redact.Error(err))
	}
	defer func() {
		if closeErr := conn.Close(); closeErr != nil {
			log.WithContext(ctx).Debugf("close postgres lock connection for store %s: %v", storeName, closeErr)
		}
	}()

	return WithSessionLockAndLedger(ctx, conn, storeName, version, description, fn)
}

// WithPostgresSessionLock opens a dedicated PostgreSQL connection to dsn, acquires
// the session-level advisory lock for storeName on a pinned connection, executes fn,
// and releases the lock and connection on return.
func WithPostgresSessionLock(ctx context.Context, dsn string, storeName StoreName, fn func(ctx context.Context) error) error {
	if dsn == "" {
		return errors.New("postgres DSN is required")
	}
	conn, err := db.OpenPostgresWithoutPool(ctx, dsn, db.WithMaxOpenConns(1))
	if err != nil {
		return fmt.Errorf("open postgres lock connection for store %s: %w", storeName, redact.Error(err))
	}
	defer func() {
		if closeErr := conn.Close(); closeErr != nil {
			log.WithContext(ctx).Debugf("close postgres lock connection for store %s: %v", storeName, closeErr)
		}
	}()

	return WithSessionLock(ctx, conn, storeName, fn)
}

// Run executes all pending migration steps under the store migration lock.
func (r *Runner) Run(ctx context.Context, steps []Step) error {
	return r.RunWithBootstrap(ctx, steps, nil)
}

// RunWithBootstrap executes pending migration steps and an optional transactional
// bootstrap callback on a single pinned connection under the store advisory lock.
func (r *Runner) RunWithBootstrap(ctx context.Context, steps []Step, bootstrap func(ctx context.Context, tx *gorm.DB) error) error {
	if err := validateSteps(steps); err != nil {
		return err
	}

	sqlDB, err := r.gormDB.DB()
	if err != nil {
		return fmt.Errorf("unwrap sql.DB: %w", err)
	}

	sqlConn, err := sqlDB.Conn(ctx)
	if err != nil {
		return fmt.Errorf("pin migration connection: %w", err)
	}
	defer func() {
		if closeErr := sqlConn.Close(); closeErr != nil {
			log.WithContext(ctx).Debugf("close pinned migration connection: %v", closeErr)
		}
	}()

	if err := r.ensureLedgerTable(ctx, sqlConn); err != nil {
		return err
	}

	hasNonTx := slices.ContainsFunc(steps, func(s Step) bool { return s.NonTransactional })
	if !hasNonTx {
		return r.runTransactionalBatch(ctx, sqlConn, steps, bootstrap, true)
	}

	if r.engine == db.PostgresStoreEngine {
		lockKey := AdvisoryLockKey(r.storeName)
		if err := acquirePostgresSessionLock(ctx, sqlConn, r.storeName, lockKey); err != nil {
			return err
		}
		defer unlockPostgresSessionLock(ctx, sqlConn, r.storeName, lockKey)
	}

	var txBatch []Step
	for _, step := range steps {
		if !step.NonTransactional {
			txBatch = append(txBatch, step)
			continue
		}

		if len(txBatch) > 0 {
			if err := r.runTransactionalBatch(ctx, sqlConn, txBatch, nil, false); err != nil {
				return err
			}
			txBatch = nil
		}

		if err := r.runNonTransactionalStep(ctx, sqlConn, step); err != nil {
			return err
		}
	}

	if len(txBatch) > 0 || bootstrap != nil {
		if err := r.runTransactionalBatch(ctx, sqlConn, txBatch, bootstrap, false); err != nil {
			return err
		}
	}

	return nil
}

func (r *Runner) ensureLedgerTable(ctx context.Context, sqlConn *sql.Conn) error {
	sqlTx, err := sqlConn.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin ledger init transaction: %w", err)
	}

	committed := false
	defer func() {
		if !committed {
			if rbErr := sqlTx.Rollback(); rbErr != nil && !errors.Is(rbErr, sql.ErrTxDone) {
				log.WithContext(ctx).Warnf("rollback ledger init transaction for store %s: %v", r.storeName, rbErr)
			}
		}
	}()

	if r.engine == db.PostgresStoreEngine {
		if _, err := sqlTx.ExecContext(ctx, "SELECT pg_advisory_xact_lock($1)", ledgerInitLockKey); err != nil {
			return fmt.Errorf("acquire ledger init advisory lock: %w", err)
		}
	}

	gormTx := bindGormPool(ctx, r.gormDB, sqlTx)
	if err := gormTx.AutoMigrate(&Record{}); err != nil {
		return fmt.Errorf("ensure schema_migrations ledger for store %s: %w", r.storeName, err)
	}

	if err := sqlTx.Commit(); err != nil {
		return fmt.Errorf("commit ledger init for store %s: %w", r.storeName, err)
	}
	committed = true
	return nil
}

func (r *Runner) runNonTransactionalStep(ctx context.Context, sqlConn *sql.Conn, step Step) error {
	pinnedDB := bindGormPool(ctx, r.gormDB, sqlConn)

	applied, err := loadApplied(pinnedDB, r.storeName)
	if err != nil {
		return fmt.Errorf("read migration ledger for store %s: %w", r.storeName, err)
	}
	if _, done := applied[step.Version]; done {
		return nil
	}

	log.WithContext(ctx).Infof("applying non-transactional migration %s for store %s", step.Version, r.storeName)
	if err := step.Apply(ctx, pinnedDB); err != nil {
		return fmt.Errorf("apply migration %s for store %s: %w", step.Version, r.storeName, err)
	}

	rec := Record{
		StoreName:   string(r.storeName),
		Version:     string(step.Version),
		Description: step.Description,
		AppliedAt:   time.Now().UTC(),
	}
	if err := pinnedDB.Create(&rec).Error; err != nil {
		return fmt.Errorf("record migration %s for store %s: %w", step.Version, r.storeName, err)
	}
	return nil
}

func (r *Runner) runTransactionalBatch(
	ctx context.Context,
	sqlConn *sql.Conn,
	steps []Step,
	bootstrap func(ctx context.Context, tx *gorm.DB) error,
	acquireXactLock bool,
) error {
	sqlTx, err := sqlConn.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin migration transaction: %w", err)
	}

	committed := false
	defer func() {
		if !committed {
			if rbErr := sqlTx.Rollback(); rbErr != nil && !errors.Is(rbErr, sql.ErrTxDone) {
				log.WithContext(ctx).Warnf("rollback migration transaction for store %s: %v", r.storeName, rbErr)
			}
		}
	}()

	if acquireXactLock && r.engine == db.PostgresStoreEngine {
		lockKey := AdvisoryLockKey(r.storeName)
		if _, err := sqlTx.ExecContext(ctx, "SELECT pg_advisory_xact_lock($1)", lockKey); err != nil {
			return fmt.Errorf("acquire migration advisory lock for store %s: %w", r.storeName, err)
		}
	}

	gormTx := bindGormPool(ctx, r.gormDB, sqlTx)

	applied, err := loadApplied(gormTx, r.storeName)
	if err != nil {
		return fmt.Errorf("read migration ledger for store %s: %w", r.storeName, err)
	}

	for _, step := range steps {
		if _, done := applied[step.Version]; done {
			continue
		}

		log.WithContext(ctx).Infof("applying migration %s for store %s", step.Version, r.storeName)
		if err := step.Apply(ctx, gormTx); err != nil {
			return fmt.Errorf("apply migration %s for store %s: %w", step.Version, r.storeName, err)
		}

		rec := Record{
			StoreName:   string(r.storeName),
			Version:     string(step.Version),
			Description: step.Description,
			AppliedAt:   time.Now().UTC(),
		}
		if err := gormTx.Create(&rec).Error; err != nil {
			return fmt.Errorf("record migration %s for store %s: %w", step.Version, r.storeName, err)
		}
		applied[step.Version] = rec
	}

	if bootstrap != nil {
		if err := bootstrap(ctx, gormTx); err != nil {
			return fmt.Errorf("bootstrap store %s: %w", r.storeName, err)
		}
	}

	if err := sqlTx.Commit(); err != nil {
		return fmt.Errorf("commit migrations for store %s: %w", r.storeName, err)
	}
	committed = true
	return nil
}

// AppliedVersions returns all recorded migration versions for this store.
func (r *Runner) AppliedVersions(ctx context.Context) (map[Version]Record, error) {
	gormDB := r.gormDB.WithContext(ctx)
	if !gormDB.Migrator().HasTable(&Record{}) {
		return map[Version]Record{}, nil
	}
	return loadApplied(gormDB, r.storeName)
}

func bindGormPool(ctx context.Context, base *gorm.DB, pool gorm.ConnPool) *gorm.DB {
	// Session makes a shallow copy of Config, so assigning ConnPool here pins all
	// GORM queries and Migrator/AutoMigrate DDL to pool without mutating base.
	tx := base.Session(&gorm.Session{
		Context:                ctx,
		NewDB:                  true,
		SkipDefaultTransaction: true,
	})
	tx.Config.ConnPool = pool
	tx.Statement.ConnPool = pool
	return tx
}

// acquirePostgresSessionLock polls pg_try_advisory_lock rather than blocking in
// pg_advisory_lock. A blocking pg_advisory_lock holds a live virtualxid on the
// server, which deadlocks (SQLSTATE 40P01) when the lock holder runs CREATE INDEX
// CONCURRENTLY (which waits for older virtualxids to complete).
func acquirePostgresSessionLock(ctx context.Context, sqlConn *sql.Conn, storeName StoreName, lockKey int64) error {
	const pollInterval = 25 * time.Millisecond
	for {
		var acquired bool
		if err := sqlConn.QueryRowContext(ctx, "SELECT pg_try_advisory_lock($1)", lockKey).Scan(&acquired); err != nil {
			return fmt.Errorf("acquire session advisory lock for store %s: %w", storeName, err)
		}
		if acquired {
			return nil
		}
		timer := time.NewTimer(pollInterval)
		select {
		case <-ctx.Done():
			timer.Stop()
			return fmt.Errorf("acquire session advisory lock for store %s: %w", storeName, ctx.Err())
		case <-timer.C:
		}
	}
}

func unlockPostgresSessionLock(ctx context.Context, sqlConn *sql.Conn, storeName StoreName, lockKey int64) {
	unlockCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), unlockTimeout)
	defer cancel()
	if _, err := sqlConn.ExecContext(unlockCtx, "SELECT pg_advisory_unlock($1)", lockKey); err != nil {
		log.WithContext(ctx).Warnf("release session advisory lock for store %s: %v", storeName, err)
	}
}

func loadApplied(gormDB *gorm.DB, storeName StoreName) (map[Version]Record, error) {
	var records []Record
	if err := gormDB.Where("store_name = ?", string(storeName)).Find(&records).Error; err != nil {
		return nil, err
	}
	result := make(map[Version]Record, len(records))
	for _, rec := range records {
		result[Version(rec.Version)] = rec
	}
	return result, nil
}

func validateSteps(steps []Step) error {
	seen := make(map[Version]struct{}, len(steps))
	for i, step := range steps {
		if step.Version == "" {
			return fmt.Errorf("migration step %d has empty version", i)
		}
		if step.Apply == nil {
			return fmt.Errorf("migration step %s has nil Apply function", step.Version)
		}
		if _, dup := seen[step.Version]; dup {
			return fmt.Errorf("duplicate migration version %s", step.Version)
		}
		seen[step.Version] = struct{}{}
	}
	return nil
}
