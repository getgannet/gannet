package migrate

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"hash/fnv"
	"time"

	log "github.com/sirupsen/logrus"
	"gorm.io/gorm"

	"github.com/netbirdio/netbird/management/internals/shared/db"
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

// Step defines one versioned schema migration executed inside the pinned migration transaction.
type Step struct {
	Version     Version
	Description string
	Apply       func(ctx context.Context, tx *gorm.DB) error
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

// Runner executes versioned schema migrations on a single pinned connection and
// transaction, serialized across replicas by pg_advisory_xact_lock on PostgreSQL.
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

// Run executes all pending migration steps atomically under the store migration lock.
func (r *Runner) Run(ctx context.Context, steps []Step) error {
	return r.RunWithBootstrap(ctx, steps, nil)
}

// RunWithBootstrap executes pending migration steps and an optional bootstrap callback
// within the same pinned connection, transaction, and advisory lock.
func (r *Runner) RunWithBootstrap(ctx context.Context, steps []Step, bootstrap func(ctx context.Context, tx *gorm.DB) error) error {
	if err := validateSteps(steps); err != nil {
		return err
	}

	gormDB := r.gormDB
	sqlDB, err := gormDB.DB()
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

	if r.engine == db.PostgresStoreEngine {
		lockKey := AdvisoryLockKey(r.storeName)
		if _, err := sqlTx.ExecContext(ctx, "SELECT pg_advisory_xact_lock($1)", lockKey); err != nil {
			return fmt.Errorf("acquire migration advisory lock for store %s: %w", r.storeName, err)
		}
	}

	gormTx := bindGormTx(ctx, gormDB, sqlTx)

	if err := gormTx.AutoMigrate(&Record{}); err != nil {
		return fmt.Errorf("ensure schema_migrations ledger for store %s: %w", r.storeName, err)
	}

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

func bindGormTx(ctx context.Context, base *gorm.DB, sqlTx *sql.Tx) *gorm.DB {
	// Session makes a shallow copy of Config, so assigning ConnPool here pins all
	// GORM queries and Migrator/AutoMigrate DDL to sqlTx without mutating base.
	tx := base.Session(&gorm.Session{
		Context:                ctx,
		NewDB:                  true,
		SkipDefaultTransaction: true,
	})
	tx.Config.ConnPool = sqlTx
	tx.Statement.ConnPool = sqlTx
	return tx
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
