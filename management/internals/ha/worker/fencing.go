package worker

import (
	"context"
	"errors"

	"github.com/netbirdio/netbird/management/internals/ha/lease"
	"github.com/netbirdio/netbird/management/internals/shared/db"
)

// VerifyFenceTx verifies inside tx that held is still the active lease with its
// exact stable haInstanceID and FencingToken. On PostgreSQL, this acquires a
// FOR SHARE row lock on worker_leases so a concurrent takeover blocks until tx
// commits or rolls back.
func VerifyFenceTx(ctx context.Context, mgr *lease.Manager, tx *db.Tx, held lease.Lease) error {
	if mgr == nil {
		return errors.New("lease manager is required")
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return mgr.VerifyFencing(ctx, tx, held)
}

// RunFencedTx executes fn inside a SQL transaction on conn only if held still
// matches the active lease row (owner_id, fencing_token, expires_at > now). If
// the lease has expired, been released, or been taken over by another replica,
// fn is not called and lease.ErrLeaseLost is returned.
func RunFencedTx(
	ctx context.Context,
	conn *db.Conn,
	mgr *lease.Manager,
	held lease.Lease,
	fn func(tx *db.Tx) error,
) error {
	if conn == nil {
		return errors.New("database connection is required")
	}
	if mgr == nil {
		return errors.New("lease manager is required")
	}
	if fn == nil {
		return errors.New("transaction callback is required")
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}

	return conn.RunInTx(ctx, func(tx *db.Tx) error {
		if err := VerifyFenceTx(ctx, mgr, tx, held); err != nil {
			return err
		}
		return fn(tx)
	})
}
