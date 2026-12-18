package worker

import (
	"context"
	"fmt"
	"sync/atomic"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
	"go.opentelemetry.io/otel/metric/noop"

	"github.com/netbirdio/netbird/management/internals/ha/lease"
)

const attrTaskName = "task"

// Stats captures a point-in-time snapshot of HA worker lease counters.
type Stats struct {
	LeaseAcquisitions    int64
	LeaseRenewals        int64
	LeaseRenewalFailures int64
	LeadershipLosses     int64
	FencedWritesRejected int64
	ActiveLeasedWorkers  int64
}

// Metrics records OpenTelemetry metrics and atomic counters for HA worker
// leases and fencing decisions. It implements lease.Observer.
type Metrics struct {
	acquisitions    metric.Int64Counter
	renewals        metric.Int64Counter
	renewalFailures metric.Int64Counter
	leadershipLoss  metric.Int64Counter
	fencedRejected  metric.Int64Counter
	activeWorkers   metric.Int64UpDownCounter

	acquisitionsCount    atomic.Int64
	renewalsCount        atomic.Int64
	renewalFailuresCount atomic.Int64
	leadershipLossCount  atomic.Int64
	fencedRejectedCount  atomic.Int64
	activeWorkersCount   atomic.Int64
}

// NewMetrics constructs HA worker lease metrics on meter (or a no-op meter when nil).
func NewMetrics(meter metric.Meter) (*Metrics, error) {
	if meter == nil {
		meter = noop.NewMeterProvider().Meter("gannet.ha.worker")
	}

	m := &Metrics{}
	var err error
	if m.acquisitions, err = meter.Int64Counter(
		"gannet_ha_worker_lease_acquisitions_total",
		metric.WithDescription("Total HA worker lease acquisitions"),
	); err != nil {
		return nil, fmt.Errorf("create lease acquisitions counter: %w", err)
	}
	if m.renewals, err = meter.Int64Counter(
		"gannet_ha_worker_lease_renewals_total",
		metric.WithDescription("Total successful HA worker lease renewals"),
	); err != nil {
		return nil, fmt.Errorf("create lease renewals counter: %w", err)
	}
	if m.renewalFailures, err = meter.Int64Counter(
		"gannet_ha_worker_lease_renewal_failures_total",
		metric.WithDescription("Total failed HA worker lease renewals"),
	); err != nil {
		return nil, fmt.Errorf("create lease renewal failures counter: %w", err)
	}
	if m.leadershipLoss, err = meter.Int64Counter(
		"gannet_ha_worker_leadership_losses_total",
		metric.WithDescription("Total HA worker leadership losses before lease expiry"),
	); err != nil {
		return nil, fmt.Errorf("create leadership losses counter: %w", err)
	}
	if m.fencedRejected, err = meter.Int64Counter(
		"gannet_ha_worker_fenced_writes_rejected_total",
		metric.WithDescription("Total stale HA worker transactions rejected by fencing checks"),
	); err != nil {
		return nil, fmt.Errorf("create fenced writes rejected counter: %w", err)
	}
	if m.activeWorkers, err = meter.Int64UpDownCounter(
		"gannet_ha_worker_active_leased",
		metric.WithDescription("Current number of active leased HA workers on this replica"),
	); err != nil {
		return nil, fmt.Errorf("create active leased workers gauge: %w", err)
	}
	return m, nil
}

// OnAcquired records a successful lease acquisition.
func (m *Metrics) OnAcquired(ctx context.Context, held lease.Lease) {
	if m == nil {
		return
	}
	m.acquisitionsCount.Add(1)
	m.acquisitions.Add(ctx, 1, metric.WithAttributes(attribute.String(attrTaskName, string(held.TaskName))))
}

// OnRenewed records a successful lease renewal.
func (m *Metrics) OnRenewed(ctx context.Context, held lease.Lease) {
	if m == nil {
		return
	}
	m.renewalsCount.Add(1)
	m.renewals.Add(ctx, 1, metric.WithAttributes(attribute.String(attrTaskName, string(held.TaskName))))
}

// OnRenewFailed records a failed lease renewal attempt.
func (m *Metrics) OnRenewFailed(ctx context.Context, task lease.TaskName, _ error) {
	if m == nil {
		return
	}
	m.renewalFailuresCount.Add(1)
	m.renewalFailures.Add(ctx, 1, metric.WithAttributes(attribute.String(attrTaskName, string(task))))
}

// OnLeaseLost records a leadership loss detected by the renewal loop.
func (m *Metrics) OnLeaseLost(ctx context.Context, held lease.Lease) {
	if m == nil {
		return
	}
	m.leadershipLossCount.Add(1)
	m.leadershipLoss.Add(ctx, 1, metric.WithAttributes(attribute.String(attrTaskName, string(held.TaskName))))
}

// OnReleased satisfies lease.Observer; clean releases are tracked by active-worker scoping.
func (m *Metrics) OnReleased(_ context.Context, _ lease.Lease) {}

// OnFencingRejected records a fencing check failure for a stale lease owner.
func (m *Metrics) OnFencingRejected(ctx context.Context, held lease.Lease) {
	if m == nil {
		return
	}
	m.fencedRejectedCount.Add(1)
	m.fencedRejected.Add(ctx, 1, metric.WithAttributes(attribute.String(attrTaskName, string(held.TaskName))))
}

func (m *Metrics) incActive(ctx context.Context, task lease.TaskName) {
	if m == nil {
		return
	}
	m.activeWorkersCount.Add(1)
	m.activeWorkers.Add(ctx, 1, metric.WithAttributes(attribute.String(attrTaskName, string(task))))
}

func (m *Metrics) decActive(ctx context.Context, task lease.TaskName) {
	if m == nil {
		return
	}
	m.activeWorkersCount.Add(-1)
	m.activeWorkers.Add(ctx, -1, metric.WithAttributes(attribute.String(attrTaskName, string(task))))
}

// Stats returns a point-in-time snapshot of all worker lease counters.
func (m *Metrics) Stats() Stats {
	if m == nil {
		return Stats{}
	}
	return Stats{
		LeaseAcquisitions:    m.acquisitionsCount.Load(),
		LeaseRenewals:        m.renewalsCount.Load(),
		LeaseRenewalFailures: m.renewalFailuresCount.Load(),
		LeadershipLosses:     m.leadershipLossCount.Load(),
		FencedWritesRejected: m.fencedRejectedCount.Load(),
		ActiveLeasedWorkers:  m.activeWorkersCount.Load(),
	}
}
