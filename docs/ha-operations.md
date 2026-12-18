# Gannet Active-Active High Availability Operations Guide

Gannet supports active-active Management and Signal pools behind separate HTTP/2 and gRPC load balancers. Any Management replica can serve any API or peer request, and any Signal replica can serve any peer connection.

Reference deployment manifests and load-balancer templates live under [infrastructure_files/ha/](../infrastructure_files/ha/).

## Architecture and prerequisites

Active-active HA separates durable authority, short-lived shared state, and live cross-replica signaling:

- **PostgreSQL (required):** Single writable HA PostgreSQL endpoint for every durable Management store (`store`, `activityStore`, `accessLogStore`, and `authStore` when the embedded IdP is enabled). SQLite is rejected when HA is enabled. PostgreSQL stores peer ownership, durable peer jobs, encrypted shared server WireGuard key material, worker leases, and the migration version ledger.
- **Valkey or Redis (required):** Shared short-lived cache store for sessions, OAuth/PKCE state, one-time tokens, IdP cache, and the atomic shared login filter. Valkey 8 is the reference deployment; Redis 7+ is supported through the same client and configuration keys. HA mode disables the in-memory cache fallback.
- **Three-node NATS cluster (required):** Explicit endpoint list across three failure domains with JetStream enabled (JetStream supports traffic-flow features; HA control paths use NATS Core). NATS Core carries Signal messages, Management change hints, and peer-job dispatch requests with at-most-once delivery.
- **HTTP/2 + gRPC load balancers:** Separate stable public URLs for Management and Signal. Load balancers must support HTTP/2, preserve gRPC trailers, support WebSocket upgrades on `/ws-proxy/management` and `/ws-proxy/signal`, and drain connections during replica removal. Application-level sticky sessions are not required.
- **Identical configuration and secrets across replicas:** Every Management replica must share the exact same:
  - `server.store.encryptionKey` (protects the shared Management server WireGuard private key and encrypted database fields)
  - `server.authSecret` / `server.relays.secret` and TURN secrets
  - `server.peerAuth.signingKeyFile` (if peer auth is enabled)
  - `server.auth.sessionCookieEncryptionKey` (when using the embedded IdP)
  - `NB_BLOCK_SAME_PEERS` value (hard blocking vs advisory login-filter mode)
  - `server.ha.natsEndpoints`, `server.ha.redisAddr`, and PostgreSQL DSNs
- **Separate Relay scaling:** Relay instances remain stateless and independent with their own public addresses. Do not put Relays behind the Management or Signal pools.

## Configuration reference

HA is disabled by default (`server.ha.enabled: false`, Signal `SINGLE_NODE_MODE=true`). Standalone deployments require no NATS or shared cache store.

| Service | Setting | Default | Description |
| --- | --- | --- | --- |
| Management (`config.yaml`) | `server.ha.enabled` | `false` | Enables active-active HA mode. Rejects SQLite for all durable stores. |
| Management (`config.yaml`) | `server.ha.natsEndpoints` | (required in HA) | Comma-separated explicit NATS endpoint URLs (`nats://...` or `tls://...`). |
| Management (`config.yaml`) | `server.ha.redisAddr` | (required in HA) | Shared Valkey or Redis URL (`redis://`, `rediss://`, or `unix://`). Conflicting `NB_CACHE_REDIS_ADDRESS` values fail startup. |
| Management (`config.yaml`) | `server.ha.reconcileInterval` | `30s` | Periodic PostgreSQL peer reconciliation interval that bounds staleness after missed NATS hints. |
| Management (`config.yaml`) | `server.ha.healthListenAddr` | `""` (disabled) | Optional internal-only HTTP bind address (for example `0.0.0.0:9001`) serving `/livez`, `/readyz`, and `/healthz/dependencies`. |
| Management (env) | `NB_BLOCK_SAME_PEERS` | `false` | Must match on all replicas. When `true`, denied logins and cache-store outages fail closed (`codes.Unavailable`). When `false`, logs advisory warnings only. |
| Signal (env) | `SINGLE_NODE_MODE` | `true` | Set to `false` to enable the NATS active-active Signal dispatcher. |
| Signal (env) | `NATS_ENDPOINTS` | (required in HA) | Comma-separated explicit NATS endpoint URLs matching the Management cluster. |
| Signal (env) | `NB_SIGNAL_PEER_QUEUE_SIZE` | `32` | Bounded inbound per-peer NATS delivery queue capacity. Invalid or non-positive values warn and fall back to `32`. |
| Signal (env) | `NB_SIGNAL_HEALTH_LISTEN_ADDR` | `""` (disabled) | Optional internal-only HTTP bind address serving `/livez`, `/readyz`, and `/healthz/dependencies`. |

Notes:

- When using the standalone Management JSON config (`management.json`), the same HA fields live under top-level `"ha": { "enabled": true, "natsEndpoints": "...", "redisAddr": "...", "reconcileInterval": "30s", "healthListenAddr": "0.0.0.0:9001" }`.
- Management fails startup if PostgreSQL initialization/migrations fail, if `server.store.encryptionKey` is missing, or if the mandatory Valkey/Redis cache store cannot be reached.
- NATS clients connect and reconnect in the background. An unreachable NATS cluster degrades dependency health rather than blocking listeners or emptying the load-balancer pool.
- Credentials carried in NATS, Valkey/Redis, or PostgreSQL URLs are redacted from logs, startup errors, and `/healthz/dependencies` responses.

## Initial cutover from standalone to HA

Enabling HA for the first time is a **cutover**, not a rolling upgrade.

Standalone Gannet binaries do not run the NATS dispatcher, change-hint fanout, durable peer-job router, PostgreSQL worker leases, or the pinned migration lock. Mixing standalone and HA-capable replicas in the same load-balancer pool is unsupported and will cause missed updates, split-brain background workers, and failed encrypted RPCs across replicas.

Pre-cutover checklist:

1. Provision the HA PostgreSQL endpoint, Valkey (or Redis 7+) endpoint, and three-node NATS cluster. Verify NATS cluster routes (`GET /routez` on each node shows 2 routes) and JetStream status (`GET /jsz`).
2. Migrate existing SQLite data to PostgreSQL if upgrading from a SQLite standalone install, and take a verified PostgreSQL backup.
3. Confirm every replica image/binary is an HA-capable Gannet build and receives identical configuration and secret values.
4. Confirm `server.ha.healthListenAddr` and `NB_SIGNAL_HEALTH_LISTEN_ADDR` are reachable only from your internal monitoring or orchestrator network, never from the public load balancer.

Cutover steps:

1. Stop the standalone Management and Signal processes (existing peer-to-peer WireGuard tunnels stay up during the brief control-plane switch).
2. Start the HA Management replicas. The pinned PostgreSQL advisory lock serializes first-startup migrations across all four stores and bootstraps one encrypted shared Management server WireGuard key.
3. Verify each Management replica reports HTTP `200` on `/readyz`, HTTP `200` on `/healthz/dependencies`, and HTTP `200` on `GET /oauth2/.well-known/openid-configuration`.
4. Start the HA Signal replicas with `SINGLE_NODE_MODE=false` and `NATS_ENDPOINTS` configured.
5. Verify each Signal replica reports HTTP `200` on `/readyz`, HTTP `200` on `/healthz/dependencies`, and HTTP `405` on `GET /`.
6. Cut over the Management and Signal load balancers to the HA pools and verify peer reconnects and cross-replica signaling.

## Rolling upgrades between HA-capable versions

Rolling upgrades are supported between HA-capable Gannet versions sharing the same internal HA protocol version and additive database schema changes. Upgrade one replica at a time:

1. **Confirm pool health:** Verify all other replicas in the pool report HTTP `200` on `/readyz` and `/healthz/dependencies`.
2. **Drain the target replica at the load balancer:** Mark the target replica in drain state on the load balancer so new connections route to healthy peers.
3. **Send SIGTERM to the target replica:**
   - `/readyz` immediately transitions to HTTP `503` (`{"status":"draining"}`) while `/livez` stays HTTP `200`.
   - Management marks gRPC streams draining, stops accepting new streams, releases peer liveness rows, stops leased singleton workers and releases PostgreSQL leases cleanly, and closes NATS, cache, and database connections.
   - Signal disconnects local peer streams (peers reconnect through the load balancer to surviving Signal replicas) and closes its NATS subscriptions.
4. **Verify `/readyz` returns `503`** (or wait for process exit within `stop_grace_period`).
5. **Deploy and start the upgraded replica:** Wait for migrations (if any) to finish under the advisory lock and confirm `/readyz` returns HTTP `200` and `/healthz/dependencies` returns HTTP `200`.
6. **Re-enable the replica in the load balancer** and confirm traffic flows before repeating for the next replica.

## Health checks, readiness, metrics, and drain

### Load-balancer probes vs internal health endpoints

Load-balancer probes test **local serving only** so a shared-dependency outage does not remove every replica from the pool:

| Surface | Endpoint | Healthy response | Purpose |
| --- | --- | --- | --- |
| Public Management LB | `GET /oauth2/.well-known/openid-configuration` | HTTP `200` | Load-balancer pool membership. Stays `200` during PostgreSQL, Valkey, or NATS outages. |
| Public Signal LB | `GET /` | HTTP `405` only | Load-balancer pool membership. Stays `405` during NATS outages. |
| Internal health listener | `GET /livez` | HTTP `200` | Process liveness check for orchestrators. |
| Internal health listener | `GET /readyz` | HTTP `200` (starting/draining: `503`) | Local serving readiness. `200` after migrations and listeners start; `503` on drain. Does not depend on PostgreSQL, cache, or NATS. |
| Internal health listener | `GET /healthz/dependencies` | HTTP `200` (any dependency down: `503`) | Per-dependency diagnostic status (`postgres`, `cache`, `nats`) with redacted errors. Never wire this into the public load balancer. |

### Metrics reference

Management HA metrics (exposed on the Management metrics endpoint):

- **Change hints and reconciliation:**
  - `gannet_ha_hints_published_total`, `gannet_ha_hints_publish_errors_total`
  - `gannet_ha_hints_received_total`, `gannet_ha_hints_invalid_total`, `gannet_ha_hints_self_ignored_total`
  - `gannet_ha_coalesced_rebuilds_total`, `gannet_ha_rebuilds_executed_total`, `gannet_ha_rebuilds_errors_total`
  - `gannet_ha_stream_overflows_total`, `gannet_ha_slow_stream_disconnects_total`
  - `gannet_ha_reconcile_runs_total`, `gannet_ha_reconcile_errors_total`, `gannet_ha_reconcile_peers_total`
- **Cross-replica peer jobs and reaper:**
  - `gannet_ha_jobs_routed_total`, `gannet_ha_jobs_route_errors_total`, `gannet_ha_jobs_received_total`
  - `gannet_ha_jobs_reaped_total`, `gannet_ha_jobs_reaper_errors_total`
- **Shared login filter:**
  - `gannet_ha_loginfilter_checks_total`, `gannet_ha_loginfilter_denied_total`, `gannet_ha_loginfilter_errors_total`
- **Leased singleton and keyed workers:**
  - `gannet_ha_worker_lease_acquisitions_total`, `gannet_ha_worker_lease_renewals_total`
  - `gannet_ha_worker_lease_renewal_failures_total`, `gannet_ha_worker_leadership_losses_total`
  - `gannet_ha_worker_fenced_writes_rejected_total`, `gannet_ha_worker_active_leased`

Signal HA metrics (exposed on the Signal metrics endpoint; prefixed with `signal_` in the combined binary):

- `dispatcher_messages_published_total`
- `dispatcher_publish_failures_total`
- `dispatcher_messages_dropped_total`
- `dispatcher_reconnect_resubscribes_total`

## Failure-mode and troubleshooting runbook

### One NATS node is lost

- **Expected behavior:** The surviving two NATS nodes keep routing between Management and Signal replicas. Clients automatically reconnect to surviving endpoints in `natsEndpoints` / `NATS_ENDPOINTS`.
- **Check:** Inspect `/routez` and `/jsz` on surviving NATS nodes, and verify `dispatcher_reconnect_resubscribes_total` increments as Signal replicas rebuild subscriptions. Restore the failed NATS node to regain cluster redundancy.

### Full NATS outage or NATS cluster partition

- **Expected behavior:** Load-balancer probes remain healthy (`200` / `405`) and `/readyz` stays `200`, while `/healthz/dependencies` reports `nats: unhealthy`. Local Signal connections stay up while cross-replica signaling pauses. Management change hints fail (`gannet_ha_hints_publish_errors_total` rises), and Management replicas continue converging their locally connected peers from PostgreSQL every `server.ha.reconcileInterval`.
- **Recovery:** Restore NATS connectivity. Replicas automatically reconnect, rebuild Signal and Management subscriptions, and run an immediate post-reconnect reconciliation pass.

### Valkey or Redis outage

- **Expected behavior:** Load-balancer probe stays `200` and `/readyz` stays `200`, while `/healthz/dependencies` reports `cache: unhealthy`. Existing peer tunnels and Signal routing continue. New sessions, OAuth/PKCE flows, and hard-blocking login filter checks (`NB_BLOCK_SAME_PEERS=true`) fail closed with `codes.Unavailable` (`gannet_ha_loginfilter_errors_total` rises) instead of falling back to process-local memory.
- **Recovery:** Restore Valkey/Redis health and verify `/healthz/dependencies` returns `cache: ok`.

### PostgreSQL failover or disruption

- **Expected behavior:** Existing direct WireGuard tunnels and Signal routing continue. Management's load-balancer probe (`GET /oauth2/.well-known/openid-configuration`) remains `200` and `/readyz` stays `200`, while `/healthz/dependencies` reports `postgres: unhealthy`. Management writes and database-backed reads return errors until the writable PostgreSQL endpoint recovers. Leased singleton workers stop protected work when lease renewal fails before lease expiry.
- **Recovery:** Verify the PostgreSQL HA endpoint points to the new writable primary, confirm `/healthz/dependencies` returns `postgres: ok`, and verify singleton workers re-acquire leases with incremented fencing tokens.

### Slow peer streams and queue saturation

- **Signal:** Rising `dispatcher_messages_dropped_total` indicates a peer's inbound queue (`NB_SIGNAL_PEER_QUEUE_SIZE`, default `32`) saturated because its gRPC stream could not keep up. Sender `Send` RPCs remain at-most-once and do not block; clients retry handshakes automatically. Investigate client network congestion before raising `NB_SIGNAL_PEER_QUEUE_SIZE`.
- **Management:** Rising `gannet_ha_stream_overflows_total` and `gannet_ha_slow_stream_disconnects_total` show that a peer's `Sync` stream stalled; Management coalesces updates and disconnects persistently stalled streams so the peer reconnects for a fresh full network map.

### Stuck peer jobs and expired-job reaper

- **Behavior:** PostgreSQL enforces at most one active pending job per peer and stores a `response_deadline`. If a peer never replies or its owning Management replica dies after acceptance, the leased `ha_peer_job_reaper` singleton worker marks expired pending jobs failed and releases the constraint (`gannet_ha_jobs_reaped_total`).
- **Check:** If jobs remain stuck past their deadline, inspect `gannet_ha_jobs_reaper_errors_total` and verify `worker_leases` contains an active owner for `ha_peer_job_reaper`.

### Singleton worker lease takeover and fencing

- **Behavior:** Each Management replica generates a stable process-lifetime `haInstanceID` (separate from the peer-liveness registration epoch). Singleton tasks acquire named rows in `worker_leases` with an incrementing `fencing_token`. On clean shutdown, leases are released immediately. On abrupt crash, a standby replica acquires the lease after TTL expiry with a strictly higher `fencing_token`.
- **Check:** Query `SELECT task_name, owner_id, fencing_token, expires_at FROM worker_leases;` and monitor `gannet_ha_worker_lease_renewal_failures_total`, `gannet_ha_worker_leadership_losses_total`, and `gannet_ha_worker_fenced_writes_rejected_total`.

### Secret or configuration mismatch across replicas

- **Symptoms:**
  - Different `server.store.encryptionKey`: second replica fails startup when decrypting the shared Management server WireGuard key or stored encrypted fields.
  - Different `NB_BLOCK_SAME_PEERS`: inconsistent hard-blocking vs advisory login-filter behavior depending on which replica handles a peer's `Sync` request.
  - Different Relay/TURN/peer-auth/session-cookie secrets: intermittent auth failures when requests land on different replicas.
- **Fix:** Manage one shared secret bundle across all replicas and restart mismatched replicas via the rolling upgrade procedure.

## Running the local HA end-to-end test suite

The active-active HA end-to-end suite starts disposable PostgreSQL, Valkey, Redis, and three-node NATS JetStream containers via Docker and exercises the multi-replica failure matrix under the Go race detector:

```bash
make test-ha-e2e
```

To run a single test or subtest:

```bash
HA_E2E_RUN=TestHA_RedisCompatibilitySmoke make test-ha-e2e
```
