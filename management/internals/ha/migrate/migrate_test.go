package migrate

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/netbirdio/netbird/management/internals/shared/db"
)

type sampleTable struct {
	ID   uint   `gorm:"primaryKey"`
	Name string `gorm:"not null"`
}

func openTestConn(t *testing.T) *db.Conn {
	t.Helper()
	conn, err := db.OpenSqliteFile(context.Background(), t.TempDir(), "migrate_test.db")
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

func TestRunnerAppliesAndSkipsCompletedVersions(t *testing.T) {
	ctx := context.Background()
	conn := openTestConn(t)

	runner, err := NewRunner(conn, StoreManagement)
	require.NoError(t, err)

	var step1Calls atomic.Int32
	var step2Calls atomic.Int32

	steps := []Step{
		{
			Version:     "0001_create_sample",
			Description: "create sample table",
			Apply: func(_ context.Context, tx *gorm.DB) error {
				step1Calls.Add(1)
				return tx.AutoMigrate(&sampleTable{})
			},
		},
		{
			Version:     "0002_seed_sample",
			Description: "seed sample row",
			Apply: func(_ context.Context, tx *gorm.DB) error {
				step2Calls.Add(1)
				return tx.Create(&sampleTable{ID: 1, Name: "first"}).Error
			},
		},
	}

	require.NoError(t, runner.Run(ctx, steps))
	assert.Equal(t, int32(1), step1Calls.Load())
	assert.Equal(t, int32(1), step2Calls.Load())

	applied, err := runner.AppliedVersions(ctx)
	require.NoError(t, err)
	assert.Contains(t, applied, Version("0001_create_sample"))
	assert.Contains(t, applied, Version("0002_seed_sample"))

	// Second run must skip both already-recorded versions.
	require.NoError(t, runner.Run(ctx, steps))
	assert.Equal(t, int32(1), step1Calls.Load(), "completed version must not re-run")
	assert.Equal(t, int32(1), step2Calls.Load(), "completed version must not re-run")
}

func TestRunnerRollsBackFailedStepAndRecoversOnRetry(t *testing.T) {
	ctx := context.Background()
	conn := openTestConn(t)

	runner, err := NewRunner(conn, StoreManagement)
	require.NoError(t, err)

	// Commit version 1 first.
	step1 := Step{
		Version:     "0001_init",
		Description: "create sample table",
		Apply: func(_ context.Context, tx *gorm.DB) error {
			return tx.AutoMigrate(&sampleTable{})
		},
	}
	require.NoError(t, runner.Run(ctx, []Step{step1}))

	// Run versions 2 and 3 together where version 3 fails. Both version 2's row
	// and version 2's ledger entry must roll back atomically.
	failStep3 := true
	steps := []Step{
		step1,
		{
			Version:     "0002_insert_row",
			Description: "insert sample row",
			Apply: func(_ context.Context, tx *gorm.DB) error {
				return tx.Create(&sampleTable{ID: 42, Name: "atomic"}).Error
			},
		},
		{
			Version:     "0003_failing_step",
			Description: "fail first attempt",
			Apply: func(_ context.Context, tx *gorm.DB) error {
				if failStep3 {
					return errors.New("simulated migration failure")
				}
				return tx.Create(&sampleTable{ID: 43, Name: "recovered"}).Error
			},
		},
	}

	err = runner.Run(ctx, steps)
	require.ErrorContains(t, err, "simulated migration failure")

	// Verify version 2 was rolled back from both data table and ledger.
	applied, err := runner.AppliedVersions(ctx)
	require.NoError(t, err)
	assert.Contains(t, applied, Version("0001_init"))
	assert.NotContains(t, applied, Version("0002_insert_row"), "uncommitted step must roll back from ledger")
	assert.NotContains(t, applied, Version("0003_failing_step"))

	var count int64
	require.NoError(t, conn.DB(nil).Model(&sampleTable{}).Count(&count).Error)
	assert.Equal(t, int64(0), count, "uncommitted data writes must roll back")

	// Retry after fixing failure: versions 2 and 3 apply cleanly.
	failStep3 = false
	require.NoError(t, runner.Run(ctx, steps))

	applied, err = runner.AppliedVersions(ctx)
	require.NoError(t, err)
	assert.Len(t, applied, 3)

	require.NoError(t, conn.DB(nil).Model(&sampleTable{}).Count(&count).Error)
	assert.Equal(t, int64(2), count)
}

func TestRunnerBootstrapAndStoreIsolation(t *testing.T) {
	ctx := context.Background()
	conn := openTestConn(t)

	mgmtRunner, err := NewRunner(conn, StoreManagement)
	require.NoError(t, err)
	actRunner, err := NewRunner(conn, StoreActivity)
	require.NoError(t, err)

	assert.NotEqual(t, AdvisoryLockKey(StoreManagement), AdvisoryLockKey(StoreActivity))

	// Bootstrap failure rolls back migration in the same transaction.
	step := Step{
		Version:     "0001_table",
		Description: "create table",
		Apply: func(_ context.Context, tx *gorm.DB) error {
			return tx.AutoMigrate(&sampleTable{})
		},
	}
	err = mgmtRunner.RunWithBootstrap(ctx, []Step{step}, func(_ context.Context, _ *gorm.DB) error {
		return errors.New("bootstrap failed")
	})
	require.ErrorContains(t, err, "bootstrap failed")

	applied, err := mgmtRunner.AppliedVersions(ctx)
	require.NoError(t, err)
	assert.NotContains(t, applied, Version("0001_table"))

	// Succeed with bootstrap and verify activity store has independent ledger.
	require.NoError(t, mgmtRunner.RunWithBootstrap(ctx, []Step{step}, func(_ context.Context, tx *gorm.DB) error {
		return tx.Create(&sampleTable{ID: 7, Name: "bootstrapped"}).Error
	}))

	var actApplied atomic.Int32
	require.NoError(t, actRunner.Run(ctx, []Step{
		{
			Version:     "0001_table",
			Description: "same version number in activity store",
			Apply: func(_ context.Context, _ *gorm.DB) error {
				actApplied.Add(1)
				return nil
			},
		},
	}))
	assert.Equal(t, int32(1), actApplied.Load(), "each store maintains an independent ledger namespace")
}

func TestRunnerValidationAndConcurrentStartup(t *testing.T) {
	ctx := context.Background()
	conn := openTestConn(t)

	runner, err := NewRunner(conn, StoreManagement)
	require.NoError(t, err)

	require.Error(t, runner.Run(ctx, []Step{{Version: "", Apply: func(context.Context, *gorm.DB) error { return nil }}}))
	require.Error(t, runner.Run(ctx, []Step{{Version: "0001", Apply: nil}}))
	require.Error(t, runner.Run(ctx, []Step{
		{Version: "0001", Apply: func(context.Context, *gorm.DB) error { return nil }},
		{Version: "0001", Apply: func(context.Context, *gorm.DB) error { return nil }},
	}))

	var appliedCount atomic.Int32
	step := Step{
		Version:     "0001_concurrent",
		Description: "run once across concurrent replicas",
		Apply: func(_ context.Context, tx *gorm.DB) error {
			appliedCount.Add(1)
			return tx.AutoMigrate(&sampleTable{})
		},
	}

	var wg sync.WaitGroup
	errs := make(chan error, 6)
	for range 6 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs <- runner.Run(ctx, []Step{step})
		}()
	}
	wg.Wait()
	close(errs)

	for runErr := range errs {
		require.NoError(t, runErr)
	}
	assert.Equal(t, int32(1), appliedCount.Load(), "concurrent replicas must apply version exactly once")
}

func TestRunnerNonTransactionalStepRunsOutsideTransaction(t *testing.T) {
	ctx := context.Background()
	conn := openTestConn(t)

	runner, err := NewRunner(conn, StoreManagement)
	require.NoError(t, err)

	// SQLite rejects VACUUM inside an active transaction, mirroring PostgreSQL's
	// rejection of CREATE INDEX CONCURRENTLY inside BEGIN ... COMMIT.
	err = runner.Run(ctx, []Step{
		{
			Version:     "0001_tx_vacuum_must_fail",
			Description: "transactional step runs inside an active transaction",
			Apply: func(_ context.Context, tx *gorm.DB) error {
				return tx.Exec("VACUUM").Error
			},
		},
	})
	require.ErrorContains(t, err, "VACUUM", "transactional step must execute inside a SQL transaction")

	// Marking the step NonTransactional runs it on the pinned connection outside
	// any transaction, records it in schema_migrations, and still runs subsequent
	// transactional steps + bootstrap atomically.
	var nonTxCalls atomic.Int32
	var failTxStep atomic.Bool
	failTxStep.Store(true)

	steps := []Step{
		{
			Version:          "0001_non_tx_base",
			Description:      "non-transactional base step (VACUUM / CONCURRENTLY safe)",
			NonTransactional: true,
			Apply: func(_ context.Context, db *gorm.DB) error {
				nonTxCalls.Add(1)
				if err := db.AutoMigrate(&sampleTable{}); err != nil {
					return err
				}
				return db.Exec("VACUUM").Error
			},
		},
		{
			Version:     "0002_tx_insert",
			Description: "transactional write after non-tx step",
			Apply: func(_ context.Context, tx *gorm.DB) error {
				return tx.Create(&sampleTable{ID: 10, Name: "tx-row"}).Error
			},
		},
		{
			Version:     "0003_tx_gate",
			Description: "fails on first run to prove transactional batch rollback",
			Apply: func(_ context.Context, _ *gorm.DB) error {
				if failTxStep.Load() {
					return errors.New("tx batch failed")
				}
				return nil
			},
		},
	}

	err = runner.RunWithBootstrap(ctx, steps, func(_ context.Context, tx *gorm.DB) error {
		return tx.Create(&sampleTable{ID: 11, Name: "boot-row"}).Error
	})
	require.ErrorContains(t, err, "tx batch failed")
	assert.Equal(t, int32(1), nonTxCalls.Load())

	// Non-transactional step 0001 is recorded; transactional steps 0002/0003 rolled back.
	applied, err := runner.AppliedVersions(ctx)
	require.NoError(t, err)
	assert.Contains(t, applied, Version("0001_non_tx_base"))
	assert.NotContains(t, applied, Version("0002_tx_insert"))
	assert.NotContains(t, applied, Version("0003_tx_gate"))

	var count int64
	require.NoError(t, conn.DB(nil).Model(&sampleTable{}).Count(&count).Error)
	assert.Equal(t, int64(0), count, "rolled-back transactional writes must not persist")

	// Retry skips already-recorded 0001 and commits 0002, 0003, and bootstrap atomically.
	failTxStep.Store(false)
	require.NoError(t, runner.RunWithBootstrap(ctx, steps, func(_ context.Context, tx *gorm.DB) error {
		return tx.Create(&sampleTable{ID: 11, Name: "boot-row"}).Error
	}))
	assert.Equal(t, int32(1), nonTxCalls.Load(), "completed non-transactional step must be skipped on replay")

	require.NoError(t, conn.DB(nil).Model(&sampleTable{}).Count(&count).Error)
	assert.Equal(t, int64(2), count)
}

func TestWithSessionLockSerializesConcurrentCallers(t *testing.T) {
	ctx := context.Background()
	conn := openTestConn(t)

	var active atomic.Int32
	var maxActive atomic.Int32
	var wg sync.WaitGroup
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			err := WithSessionLock(ctx, conn, StoreAuth, func(context.Context) error {
				cur := active.Add(1)
				for {
					prev := maxActive.Load()
					if cur <= prev || maxActive.CompareAndSwap(prev, cur) {
						break
					}
				}
				active.Add(-1)
				return nil
			})
			assert.NoError(t, err)
		}()
	}
	wg.Wait()
	assert.Equal(t, int32(1), maxActive.Load(), "session lock must serialize concurrent callers")
}

func TestWithSessionLockAndLedgerRecordsOnlyOnSuccess(t *testing.T) {
	ctx := context.Background()
	conn := openTestConn(t)
	const version = Version("0001_auth_init")

	err := WithSessionLockAndLedger(ctx, conn, StoreAuth, version, "auth schema init", func(context.Context) error {
		return errors.New("auth init failed")
	})
	require.ErrorContains(t, err, "auth init failed")

	runner, err := NewRunner(conn, StoreAuth)
	require.NoError(t, err)
	applied, err := runner.AppliedVersions(ctx)
	require.NoError(t, err)
	assert.NotContains(t, applied, version, "failed locked init must not record ledger version")

	// Succeed twice (simulating two replicas): both succeed and ledger has the single version.
	for range 2 {
		require.NoError(t, WithSessionLockAndLedger(ctx, conn, StoreAuth, version, "auth schema init", func(context.Context) error {
			return nil
		}))
	}

	applied, err = runner.AppliedVersions(ctx)
	require.NoError(t, err)
	assert.Contains(t, applied, version)
}
