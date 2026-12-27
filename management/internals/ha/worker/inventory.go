package worker

import "github.com/netbirdio/netbird/management/internals/ha/lease"

// Category classifies a background goroutine, ticker, or scheduled job for
// active-active HA execution.
type Category string

const (
	// CategoryEveryReplica marks work tied to local connections, local caches,
	// local files, per-replica reconciliation, or instance liveness that must
	// run independently on every replica.
	CategoryEveryReplica Category = "every_replica"

	// CategorySingletonLease marks global periodic work whose concurrent
	// execution across replicas is unsafe, produces duplicate global side
	// effects, or causes redundant database contention. Each task holds a named
	// PostgreSQL lease owned by the replica's stable haInstanceID.
	CategorySingletonLease Category = "singleton_lease"

	// CategoryKeyedOrIdempotent marks per-account or per-peer work that either
	// acquires a keyed PostgreSQL lease before side effects or enforces
	// idempotency transactionally in PostgreSQL.
	CategoryKeyedOrIdempotent Category = "keyed_or_idempotent"
)

// Singleton task names stored in the PostgreSQL worker_leases table.
const (
	TaskDomainValidationCleanup      lease.TaskName = "reverse_proxy_domain_cleanup"
	TaskExposeReaper                 lease.TaskName = "reverse_proxy_expose_reaper"
	TaskAccessLogCleanup             lease.TaskName = "reverse_proxy_access_log_cleanup"
	TaskAgentNetworkAccessLogCleanup lease.TaskName = "agent_network_access_log_cleanup"
	TaskStaleProxyCleanup            lease.TaskName = "reverse_proxy_stale_cleanup"
	TaskPeerJobReaper                lease.TaskName = "ha_peer_job_reaper"
	TaskSelfHostedMetrics            lease.TaskName = "selfhosted_anonymous_metrics"
	TaskEDRSync                      lease.TaskName = "edr_sync"
	TaskIdpPullSync                  lease.TaskName = "idp_pull_sync"
	TaskTrafficFlowRetentionCleanup  lease.TaskName = "traffic_flow_retention_cleanup"
)

// Keyed lease namespaces used by LeasedScheduler and KeyedExecutor.
const (
	KeyedNamespacePeerLoginExpiry      = "peer_login_expiry"
	KeyedNamespacePeerInactivityExpiry = "peer_inactivity_expiry"
)

// InventoryEntry documents one audited background loop, ticker, or scheduled
// worker across Management and Signal.
type InventoryEntry struct {
	Service   string
	Name      string
	Location  string
	Category  Category
	TaskName  lease.TaskName
	KeyPrefix string
	Rationale string
}

// Inventory returns the complete classification of background tickers, timers,
// schedulers, and daemon loops audited across management/ and signal/.
func Inventory() []InventoryEntry {
	return []InventoryEntry{
		// Management: Singleton leased workers.
		{
			Service:   "management",
			Name:      "reverse_proxy_domain_validation_cleanup",
			Location:  "management/internals/modules/reverseproxy/domain/manager/expiration.go",
			Category:  CategorySingletonLease,
			TaskName:  TaskDomainValidationCleanup,
			Rationale: "Deletes expired custom domains and writes CustomDomainValidationExpired activity events globally.",
		},
		{
			Service:   "management",
			Name:      "reverse_proxy_expose_reaper",
			Location:  "management/internals/modules/reverseproxy/service/manager/expose_tracker.go",
			Category:  CategorySingletonLease,
			TaskName:  TaskExposeReaper,
			Rationale: "Deletes expired ephemeral peer-exposed services globally and triggers events and peer updates.",
		},
		{
			Service:   "management",
			Name:      "reverse_proxy_access_log_cleanup",
			Location:  "management/internals/modules/reverseproxy/accesslogs/manager/manager.go",
			Category:  CategorySingletonLease,
			TaskName:  TaskAccessLogCleanup,
			Rationale: "Runs retention DELETE sweeps on the PostgreSQL access-log database; leasing prevents N-way table-scan contention.",
		},
		{
			Service:   "management",
			Name:      "agent_network_access_log_cleanup",
			Location:  "management/internals/modules/agentnetwork/manager.go",
			Category:  CategorySingletonLease,
			TaskName:  TaskAgentNetworkAccessLogCleanup,
			Rationale: "Sweeps expired agent-network access logs per account and deletes consumption counters of deleted accounts.",
		},
		{
			Service:   "management",
			Name:      "reverse_proxy_stale_proxy_cleanup",
			Location:  "management/internals/shared/grpc/proxy.go",
			Category:  CategorySingletonLease,
			TaskName:  TaskStaleProxyCleanup,
			Rationale: "Deletes stale proxy rows from PostgreSQL; leasing avoids concurrent delete races across replicas.",
		},
		{
			Service:   "management",
			Name:      "ha_expired_peer_job_reaper",
			Location:  "management/internals/ha/jobs/reaper.go",
			Category:  CategorySingletonLease,
			TaskName:  TaskPeerJobReaper,
			Rationale: "Marks pending peer jobs past response_deadline failed; leased to avoid redundant sweeps with SQL idempotency as defense in depth.",
		},
		{
			Service:   "management",
			Name:      "selfhosted_anonymous_metrics",
			Location:  "management/server/metrics/selfhosted.go",
			Category:  CategorySingletonLease,
			TaskName:  TaskSelfHostedMetrics,
			Rationale: "Pushes installation-wide anonymous telemetry keyed by installationID; leasing prevents duplicate global reports.",
		},
		{
			Service:   "management",
			Name:      "edr_sync",
			Location:  "management/internals/modules/edr/manager/scheduler.go",
			Category:  CategorySingletonLease,
			TaskName:  TaskEDRSync,
			Rationale: "Polls external EDR vendor APIs and replaces cached compliance devices; leasing prevents N-way vendor rate-limit hits and duplicate DB writes.",
		},
		{
			Service:   "management",
			Name:      "idp_pull_sync",
			Location:  "management/internals/modules/idppull/manager/manager.go",
			Category:  CategorySingletonLease,
			TaskName:  TaskIdpPullSync,
			Rationale: "Polls Google Workspace and Entra ID directories to reconcile users and groups; leasing prevents concurrent multi-replica sync races.",
		},
		{
			Service:   "management",
			Name:      "traffic_flow_retention_cleanup",
			Location:  "management/internals/modules/trafficflow/manager/worker.go",
			Category:  CategorySingletonLease,
			TaskName:  TaskTrafficFlowRetentionCleanup,
			Rationale: "Deletes expired rows from network_traffic_events; leasing avoids N-way retention DELETE contention across replicas.",
		},

		// Management: Keyed lease or transactionally idempotent work.
		{
			Service:   "management",
			Name:      "peer_login_expiration_scheduler",
			Location:  "management/server/account.go (management/server/scheduler.go)",
			Category:  CategoryKeyedOrIdempotent,
			KeyPrefix: KeyedNamespacePeerLoginExpiry,
			Rationale: "Per-account login expiry timer wrapped with LeasedScheduler acquiring keyed PostgreSQL lease per accountID.",
		},
		{
			Service:   "management",
			Name:      "peer_inactivity_expiration_scheduler",
			Location:  "management/server/account.go (management/server/scheduler.go)",
			Category:  CategoryKeyedOrIdempotent,
			KeyPrefix: KeyedNamespacePeerInactivityExpiry,
			Rationale: "Per-account inactivity expiry timer wrapped with LeasedScheduler acquiring keyed PostgreSQL lease per accountID.",
		},
		{
			Service:   "management",
			Name:      "ephemeral_peer_cleanup",
			Location:  "management/internals/modules/peers/ephemeral/manager/ephemeral.go",
			Category:  CategoryKeyedOrIdempotent,
			Rationale: "Tracks local peer disconnects; DeletePeers checks live connection status and LastSeen transactionally with checkConnected=true.",
		},

		// Management: Every-replica workers.
		{
			Service:   "management",
			Name:      "peer_liveness_heartbeat_and_sweep",
			Location:  "management/internals/controllers/peerliveness/controller/controller.go",
			Category:  CategoryEveryReplica,
			Rationale: "Maintains this replica's peer-liveness registration epoch heartbeat and runs SQL-idempotent stale-instance sweeps.",
		},
		{
			Service:   "management",
			Name:      "ha_fanout_coordinator",
			Location:  "management/internals/ha/fanout/coordinator.go",
			Category:  CategoryEveryReplica,
			Rationale: "Consumes NATS change hints, coalesces local dirty peers, and runs periodic local-peer reconciliation.",
		},
		{
			Service:   "management",
			Name:      "ha_peer_job_router",
			Location:  "management/internals/ha/jobs/router.go",
			Category:  CategoryEveryReplica,
			Rationale: "Subscribes to this replica's peer-liveness instance subject on NATS to deliver job commands to locally connected peers.",
		},
		{
			Service:   "management",
			Name:      "network_map_update_buffers",
			Location:  "management/internals/controllers/network_map/controller/controller.go",
			Category:  CategoryEveryReplica,
			Rationale: "Per-replica debounce/batching timers for locally connected peer streams and startup warmup.",
		},
		{
			Service:   "management",
			Name:      "account_request_buffer",
			Location:  "management/internals/shared/requestbuffer/buffer.go",
			Category:  CategoryEveryReplica,
			Rationale: "Per-replica request coalescing buffer for local account loads.",
		},
		{
			Service:   "management",
			Name:      "stream_credential_refreshers",
			Location:  "management/internals/shared/grpc/token_mgr.go",
			Category:  CategoryEveryReplica,
			Rationale: "Connection-scoped TURN, Relay, and peer-auth token refresh loops bound to local peer streams.",
		},
		{
			Service:   "management",
			Name:      "stream_update_debouncer",
			Location:  "management/internals/shared/grpc/update_debouncer.go",
			Category:  CategoryEveryReplica,
			Rationale: "Per-stream network map update debounce timer for locally connected peers.",
		},
		{
			Service:   "management",
			Name:      "proxy_stream_heartbeat_and_io",
			Location:  "management/internals/shared/grpc/proxy.go",
			Category:  CategoryEveryReplica,
			Rationale: "Per-connection reverse-proxy gRPC stream sender, receiver, ack timer, and heartbeat loop.",
		},
		{
			Service:   "management",
			Name:      "proxy_auth_local_caches",
			Location:  "management/internals/shared/grpc/proxy_auth.go, proxy_auth_ratelimit.go",
			Category:  CategoryEveryReplica,
			Rationale: "Evicts entries from process-local last-used throttle and per-IP failure rate-limiter maps.",
		},
		{
			Service:   "management",
			Name:      "certificate_challenge_refresher",
			Location:  "management/server/certificate_challenge.go",
			Category:  CategoryEveryReplica,
			Rationale: "Refreshes posture certificate challenges only for locally tracked peer sync streams.",
		},
		{
			Service:   "management",
			Name:      "agent_network_pricing_file_reloader",
			Location:  "management/internals/modules/agentnetwork/pricing/override.go",
			Category:  CategoryEveryReplica,
			Rationale: "Polls the local pricing override YAML mtime so each replica updates its in-memory merged pricing table.",
		},
		{
			Service:   "management",
			Name:      "local_otel_metric_flushers",
			Location:  "management/server/telemetry/grpc_metrics.go, management/server/http/middleware/pat_usage_tracker.go",
			Category:  CategoryEveryReplica,
			Rationale: "Flushes process-local P95 gRPC latency and PAT usage histogram buckets to OpenTelemetry.",
		},
		{
			Service:   "management",
			Name:      "idp_cache_startup_warmup",
			Location:  "management/server/account.go",
			Category:  CategoryEveryReplica,
			Rationale: "One-shot startup cache warmup into the shared cache store.",
		},
		{
			Service:   "management",
			Name:      "version_update_checker",
			Location:  "management/internals/server/server.go",
			Category:  CategoryEveryReplica,
			Rationale: "Local informational version update check.",
		},

		// Signal: Every-replica workers (no singleton workers in Signal).
		{
			Service:   "signal",
			Name:      "signal_peer_auth_proof_cache_sweeper",
			Location:  "signal/server/peer_auth.go",
			Category:  CategoryEveryReplica,
			Rationale: "Sweeps expired entries from this Signal replica's local peer-auth replay proof cache.",
		},
		{
			Service:   "signal",
			Name:      "signal_nats_peer_dispatch_loops",
			Location:  "signal/dispatcher/nats.go, signal/server/signal.go",
			Category:  CategoryEveryReplica,
			Rationale: "Per-connected-peer bounded NATS message loops and stream handlers owned by the replica serving each peer.",
		},
	}
}
