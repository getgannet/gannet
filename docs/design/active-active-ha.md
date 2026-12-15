# Active-active high availability for Management and Signal

> Temporary design note for the active-active HA roadmap item. Delete this file before the feature PR is squash merged.

- **Status:** Draft for review
- **Scope:** self-hosted Management and Signal
- **Roadmap:** [Active-active high availability](https://github.com/orgs/getgannet/projects/1)
- **Reference:** [NetBird highly available self-hosted deployment](https://docs.netbird.io/selfhosted/maintenance/scaling/high-availability)
- **Cache reference:** Valkey, with Redis supported as a compatible alternative

## Summary

Gannet should support active-active Management and Signal pools behind separate load balancers. Any Management replica can serve any request, and any Signal replica can serve any peer.

The design has five load-bearing choices:

1. PostgreSQL is the source of truth for durable Management state. A Valkey store, compatible with the Redis protocol, is required for short-lived state shared between replicas. The reference deployment uses Valkey; Redis is supported through the same client and configuration names. Request correctness does not depend on state owned by one replica.
2. NATS Core is the cross-instance transport for Signal messages, Management change hints, and peer jobs. Delivery is at most once. It has no quorum or cross-partition guarantee. Messages are hints or live requests, not durable records.
3. A Management replica that misses a change hint recovers from PostgreSQL at startup, on NATS reconnect, and on a periodic reconcile. This bounds divergence without trying to make PostgreSQL and NATS transactional.
4. Background work that must not run concurrently on every replica uses a PostgreSQL-backed lease with a stable process identity and fencing. Schema migration uses one pinned PostgreSQL transaction per store, with a version ledger. Request handling has no global leader.
5. The Management server WireGuard key is shared across replicas. Shared-dependency outages degrade specific operations and are reported separately from the load-balancer probes; they do not drain the whole pool.

The public NetBird HA guide defines the externally visible topology and configuration names. Gannet implements the behavior independently from public documentation and the current Gannet codebase. No proprietary NetBird code is used.

## Goals

- Survive the loss of one Management replica, one Signal replica, or one NATS node while the remaining NATS cluster still routes between replicas.
- Keep committed durable state available through any healthy Management replica.
- Let any Signal replica serve any peer. Cross-instance signaling must not depend on a peer staying on the same Signal replica.
- Keep existing peer connections up through a Management outage.
- Require no application-level sticky sessions. Connection-level affinity from a load balancer remains the default; encryption correctness must not depend on it.
- Keep all cross-instance and per-peer queues bounded, with explicit coalescing, drop, backoff, or disconnect behavior.
- Run migrations and singleton background work at most once per lock or lease while request handling stays active-active.
- Treat initial HA enablement as a cutover. Support rolling upgrades only between HA-capable versions with additive internal protocols.
- Preserve standalone behavior when HA is not enabled.
- Keep shared-dependency outages from removing healthy replicas from the load-balancer pool.
- Make configuration, health, draining, metrics, and troubleshooting explicit.

## Non-goals

- Relay availability or Relay scaling. Relays remain independent instances with their own addresses.
- Operating PostgreSQL, Valkey or Redis, NATS, or their HA endpoints. The operator supplies those; Gannet defines and validates the contract.
- Traffic-flow collection, storage, or the `traffic-events` stream.
- Multi-tenancy, sharding, or multi-region active-active writes. A single writable PostgreSQL endpoint is assumed.
- A commercial license or edition check.
- New client, dashboard, or peer-facing gRPC/HTTP API features. Internal health and dependency endpoints are not client APIs.
- Runtime configuration mutation. Gannet has no runtime settings mutation surface today. Keeping configured startup settings identical across replicas is in scope; designing a runtime configuration API, its storage, and its mutation semantics is a separate feature.
- A mixed pool of standalone and HA-capable binaries during initial enablement. That transition is a cutover.
- Cross-partition delivery guarantees for NATS Core, or active NATS quorum detection inside Gannet. NATS cluster health is operator-monitored.

## Current state

Management today:

- A Management replica owns its connected peer streams. Its per-peer update channels are in memory and have a fixed buffer; a full channel drops the update (`management/internals/controllers/network_map/update_channel/updatechannel.go`). A peer connected to another replica cannot receive that update through this manager.
- Peer jobs use an in-memory per-peer channel map and an in-memory pending map (`management/server/job/manager.go`). Job creation checks `IsPeerConnected` and `IsPeerHasPendingJobs` against those maps. The five-minute timeout in `Channel.AddEvent` only bounds enqueueing into a one-slot local channel; once accepted, there is no durable response deadline or periodic reaper.
- Login throttling and ban state is in memory per gRPC server (`management/internals/shared/grpc/loginfilter.go`). `allowLogin` and `addLogin` are separate calls, and rejecting a blocked login depends on `blockPeersWithSameConfig`.
- TURN and Relay credential refresh uses per-peer in-memory cancellation maps and timers. Management also generates its server WireGuard key per process (`management/internals/shared/grpc/token_mgr.go`). A client fetches that key with `GetServerKey` and then sends an encrypted RPC, which are separate load-balanced calls.
- The scheduler keeps timers in memory (`management/server/scheduler.go`), and several managers start their own tickers.
- Peer liveness already stores Management instance heartbeats, peer ownership, and stale-instance sweeps in PostgreSQL (`management/internals/controllers/peerliveness`). That instance ID is a registration epoch: the controller re-registers under a new ID after a heartbeat lapse, so it is not a stable lease owner.
- The shared cache store uses a Redis-compatible endpoint only when configured and otherwise falls back to memory (`management/server/cache/store.go`). Sessions, OAuth state, one-time tokens, and the IdP cache use it.
- Store migrations run from `NewSqlStore` without a cross-process lock or a migration version ledger (`management/server/store/sql_store.go`).
- There is no NATS client, HA configuration, shared-dependency health surface, or runtime config mutation surface.

Signal today:

- Each Signal process owns its peer connections in an in-memory registry.
- `signal/server/signal.go` already has a two-method `messageDispatcher` interface and uses the in-memory `signal-dispatcher` package. `Send` forwards locally when the peer is in the local registry and otherwise calls `SendMessage`. Each stream calls `ListenForMessages`.
- Peer keys are validated as canonical 44-character base64 and name dispatcher subjects (`signal/server/peer_key.go`). That validation remains a precondition for every subject derived from a peer key.
- There is no NATS transport. The current dispatcher cannot reach a peer connected to another Signal instance.

The gaps are cross-instance delivery, shared security and session state, scalable background-work ownership, schema serialization, shared server-key management, durable job handling, and health and drain behavior.

## Design decisions

| Decision | Choice | Reason |
| --- | --- | --- |
| Correctness source | PostgreSQL | A replica can be replaced without copying process state. |
| Short-lived shared state | Valkey (Redis-compatible) | Sessions, OAuth verifiers, and login throttling need low-latency shared storage. Valkey is the reference deployment; Redis is supported as a compatible alternative. |
| Cross-instance transport | NATS Core | Signal messages, job requests, and invalidations are latency tools with a recovery path. No message is a durable record. |
| Durable work and leases | PostgreSQL | Leases and fencing need a durable, transactional store. The cache store is not used for correctness-critical locks. |
| Request ownership | Any replica | No global leader for Management requests or peer streams. |
| Signal ownership | Subscription per connected peer | The stream that owns a peer owns the NATS subscription for its key. |
| Management fanout | Hints plus reconciliation | PostgreSQL and NATS are not transactional together. A missed hint must not cause permanent divergence. |
| Peer encryption key | Shared stable Management server WireGuard key | GetServerKey and the following encrypted RPC can land on different replicas. Connection affinity is not a security boundary. |
| Load balancing | Stable URLs, no application sticky sessions | Any replica can serve any request or stream. |
| Load-balancer health | Public HTTP probes that test local serving | Shared-dependency health must not empty the whole pool. |
| Worker coordination | PostgreSQL lease table plus a stable process identity | Background work has one owner per named task and can be fenced. The peer-liveness registration ID is not reused for leases. |
| Schema upgrade | One pinned transaction per store, with a version ledger | Serializes migrators, makes a failed step roll back, and avoids a half-applied schema. |
| NATS and JetStream | NATS Core for control paths | Control messages are hints or live requests. The reference topology enables JetStream for traffic flow; HA control delivery does not claim Core quorum. |

### Rejected alternatives

- Cache-store pub/sub and cache-store locks for cross-replica correctness. The cache store is allowed to be lost without corrupting running peers, and pub/sub is not a durable delivery mechanism.
- Sticky sessions or account pinning to one replica. That breaks the any-replica contract and adds a failover step.
- A single active Management leader for all requests. That is not active-active.
- Forwarding peer-encrypted payloads across replicas. Encryption stays with the replica that serves the request or owns the peer stream.
- Using NATS as the source of truth for durable state. Durable records stay in PostgreSQL.
- A per-process Management server WireGuard key. That makes encrypted RPCs depend on connection affinity or on a reconnect not occurring between the key fetch and the RPC.
- Wiring shared-dependency health into the load-balancer probe. That would remove every replica during a shared cache, PostgreSQL, or NATS outage.

## Invariants

1. No request depends for correctness on a process-local map, timer, semaphore, or generated key that is not shared across replicas. Process-local state is connection context or a cache only.
2. A Management replica can be killed at any point. A committed write remains durable in PostgreSQL. A client may have to reconnect to another replica.
3. The Management server WireGuard key is shared across replicas. A `GetServerKey` response from one replica and the following encrypted RPC on another must work. Never forward an encrypted peer payload or a decryptable equivalent across NATS.
4. Configuration that affects peer access or encryption is identical on every replica: store encryption key, peer-auth signing key, Relay and TURN secrets, NATS and cache-store endpoints, and shared credential material. The Management server WireGuard key is shared through the Management store and protected by the store encryption key. A mismatch is a deployment error, not a load-balancing detail.
5. The shared cache store is not a correctness fallback. If a security check needs shared state and the cache store is unavailable, reject the operation with an unavailable error. Do not use an in-memory implementation for security state in HA mode. The login-filter blocking mode is defined by its configuration flag in the Management section.
6. NATS delivery is at most once. Consumers treat messages as hints or live requests, never as the only copy of committed state. A NATS Core partition can drop cross-partition messages; recovery does not rely on quorum.
7. No queue is unbounded. Every queue has a size limit and a defined action when full: coalesce, drop with a metric, fail the request, or stop and refresh the stream. A full queue does not make shared dependencies an instance-wide readiness failure.
8. Every worker that must not run concurrently obtains a named PostgreSQL lease and uses a stable process identity. Lease renewal failing stops side effects before expiry. Every schema migration runs through the versioned runner under a store-wide transaction and lock.
9. Standalone mode, with HA disabled, keeps the current behavior and dependencies.
10. Initial HA enablement is a cutover from standalone to HA-capable binaries. Rolling upgrades apply to HA-capable versions with compatible internal protocols and additive schema changes; standalone binaries are not mixed into an HA pool.
11. Client-facing gRPC and OpenAPI contracts do not change. Readiness and dependency health are internal operational surfaces.
12. Load-balancer health probes follow the public HTTP contract and do not depend on PostgreSQL, the cache store, or NATS. Shared-dependency failures are reported separately.

## Architecture

```mermaid
flowchart LR
    D[Clients and dashboard]
    D --> MLB[Management load balancer]
    D --> SLB[Signal load balancer]
    MLB --> ML[Management pool]
    SLB --> SL[Signal pool]
    ML --> PG[(PostgreSQL HA endpoint)]
    ML --> RC[(Valkey or Redis HA endpoint)]
    ML <-->|change hints and jobs| NT[NATS Core cluster]
    SL <-->|signal messages| NT
    ML -. leases and migrations .-> PG
```

Relay is not shown. It keeps its own per-instance addresses and has no shared state.

### Shared infrastructure

PostgreSQL is the durable source of truth. Every durable Management store, including activity, auth, and access-log stores when the binary starts them, uses a PostgreSQL HA endpoint. The optional read replica for network map data remains optional. HA mode rejects SQLite because multiple writers on a single file are not an HA topology.

A Redis-compatible store is the shared short-lived store. The reference deployment uses Valkey; Redis is also supported because both implement the protocol used by Gannet's existing cache client. In HA mode the store is required and is the only implementation of the shared cache store for Management. A cache-store outage must not silently switch login or session state to per-process memory. The store is used for state with a natural expiry, not for durable records or correctness-critical locks.

NATS is the coordination fabric. Every Management and Signal instance connects to the configured NATS cluster with explicit endpoints. The reference topology uses three NATS nodes across failure domains, with JetStream enabled for traffic-flow support. HA control paths use NATS Core and do not depend on JetStream. NATS Core has no quorum guarantee and no cross-partition delivery guarantee; a cluster partition can drop cross-instance hints and signaling until routes heal. The design accepts that degraded mode rather than claiming Core quorum. NATS TLS and authentication are supported and credentials are redacted from logs and errors.

Load balancers front Management and Signal with one stable URL each. They support HTTP/2 and gRPC, preserve gRPC trailers, and drain connections during removal. No application-level sticky sessions are required. Management's `signalUri` remains the Signal load balancer URL. Relay keeps its own per-instance URLs.

The combined binary uses the same Management and Signal components and accepts the same HA settings when it starts either role. The reference deployment and acceptance tests use separate Management and Signal pools.

The NATS client dependency is new (`github.com/nats-io/nats.go`, Apache-2.0). The existing cache client already speaks the protocol used by Valkey and Redis; the PostgreSQL drivers are already present. The integration harness uses NATS and cache-store containers and does not add a Go runtime dependency.

### Configuration

The HA configuration uses the public NetBird names where they already exist. `server.ha.reconcileInterval` is Gannet-specific.

| Service | Setting | Meaning |
| --- | --- | --- |
| Management | `server.ha.enabled` | Enables active-active mode. Default false. |
| Management | `server.ha.natsEndpoints` | Comma-separated explicit NATS endpoint URLs. Required when enabled. |
| Management | `server.ha.redisAddr` | Shared Valkey or Redis endpoint for the cache and shared state. Required when enabled. |
| Management | `server.ha.reconcileInterval` | Periodic peer reconciliation interval. Default 30s. |
| Signal | `SINGLE_NODE_MODE` | Must be `false` for HA. Unset or `true` keeps single-node mode. |
| Signal | `NATS_ENDPOINTS` | The same explicit NATS endpoint list. Required in HA. |
| Signal | `NB_SIGNAL_PEER_QUEUE_SIZE` | Per-peer inbound queue limit. Positive integer, default 32. |

- `server.ha.enabled: true` requires PostgreSQL for every Management store. SQLite is rejected.
- Missing `natsEndpoints`, `redisAddr`, or a required Signal NATS setting fails startup. Invalid or contradictory settings always fail startup. Store initialization and migrations must complete before the listeners open.
- Management fails startup if its shared cache store cannot be created, matching the public guide. NATS clients connect and reconnect in the background; an unreachable NATS cluster is reported as dependency health, not as a reason to remove a serving replica from the load-balancer pool. Once serving, a shared-dependency outage affects only operations that require that dependency.
- `server.ha.redisAddr` and the existing `NB_CACHE_REDIS_ADDRESS` may both be present during migration, but conflicting values are rejected. These names are kept for compatibility; both accept a Valkey endpoint because Valkey implements the Redis protocol. HA mode never uses the in-memory cache.
- NATS credentials may be carried in endpoint URLs for compatibility with the public guide. Every log and error path must redact userinfo. The same endpoint list and credentials apply to every Management replica and Signal instance.
- Identical configuration includes identical secrets: store encryption key, peer-auth signing key, Relay and TURN secrets, NATS and cache-store credentials, and the shared Management server WireGuard key. The server key is generated once under the migration/bootstrap lock and stored encrypted in the Management store with the store encryption key; every replica loads it.
- `blockPeersWithSameConfig` must have the same value on every Management replica. The login filter uses it as the switch between hard blocking and advisory logging.
- The combined binary passes its `server.ha` settings to both components it starts. The standalone Signal service reads its documented environment variables.

### Signal pool

Signal gains a NATS-backed implementation of the existing `messageDispatcher` interface. The local in-memory dispatcher stays the default for standalone mode. The constructor receives the dispatcher implementation through an internal option so the local and NATS paths share the same stream handling and key validation.

Each connected peer registers a NATS subscription for its key. A message for a peer that is not in the local registry is published to that peer's subject. The owning Signal instance's subscription receives it and forwards it to the peer's stream. No global Signal registry is introduced.

The NATS subject root is owned by Gannet and kept in one package; it is not derived from user input. The peer portion uses the existing canonical peer key validation. Management identifiers used in subjects are validated or hashed into a safe token rather than inserted verbatim.

Inbound messages from other Signal instances pass through a bounded per-peer queue. The queue size is `NB_SIGNAL_PEER_QUEUE_SIZE`, default 32, and invalid or non-positive values fall back to the default with a warning. If a peer's queue is full, new messages to that peer are dropped and the `dispatcher_messages_dropped_total` counter increases. Memory per queued message is bounded and monitored.

Signal delivery is at most once. A NATS transport error is returned to the caller. Once NATS accepts a message, a missing subscriber or a full remote queue is not reported to the sender; the owning Signal instance records the drop. The design does not add an end-to-end delivery acknowledgement. The existing connection attempt retry is the recovery mechanism for lost signaling messages. Tests must record what the sender observes in both cases.

If NATS is unavailable in HA mode, the instance stays in its pool and reports dependency health, but it does not silently fall back to single-node mode. Local peer connections can remain; cross-instance signaling pauses until reconnect. A reconnect resubscribes every connected peer and records a resubscribe metric.

`SINGLE_NODE_MODE=false` and a non-empty `NATS_ENDPOINTS` are required for HA. The exact public configuration names are kept so deployments can follow the existing HA guide.

### Management pool

Management request handling is active-active. Each replica serves API and gRPC traffic for any account and owns only the peer streams connected to it.

The following process-local state is addressed:

- **Server WireGuard key.** HA makes the Management server WireGuard key shared. The key is generated once under the migration/bootstrap lock and stored encrypted in the Management store using the store encryption key; a replica that finds it loads it, and every replica uses the same key before serving. This is an additive store record applied by the migration runner. The key must not be regenerated on restart or per replica. This lets `GetServerKey` be served by one replica and the following encrypted RPC by another. The private key is never logged or sent over NATS. Single-node behavior can keep using an ephemeral key.
- **Peer streams and update delivery.** A replica owns the peer update channels for its connected peers. Changes made anywhere produce an invalidation hint. The owning replica reloads authoritative state from PostgreSQL and rebuilds the latest network map for each affected local peer.
- **Per-peer update queue.** Do not send full network maps across NATS. Do not queue an unbounded series of maps. Each peer has a coalescing dirty marker and at most one pending rebuild. If the peer stream cannot keep up, it is disconnected and reconnects through the load balancer, which forces a fresh map. The existing bounded update channel can stay as the final delivery buffer, but a full buffer must no longer be a silent permanent loss; it becomes a resync or disconnect decision.
- **Peer jobs.** A job must reach the replica that owns the peer's stream. The current process-local `IsPeerConnected` and `IsPeerHasPendingJobs` checks are replaced by PostgreSQL checks: peer ownership comes from peer liveness, and one active pending job per peer is enforced in a store transaction, with a unique constraint or equivalent. A job is recorded durably with a response deadline before it is routed. If the peer has no current owner, the request fails before routing. If the NATS request cannot be delivered or the peer does not answer, the job fails by its deadline; a periodic reaper marks expired pending jobs failed and releases the one-job constraint. The local pending map becomes transport context only. The origin or owner dying after acceptance does not leave a pending job forever.
- **Login throttling and bans.** The login filter moves to shared cache-store state. The admission decision and state update must be one atomic operation, for example a Lua script, using the cache server's time. The separate `allowLogin` and `addLogin` calls cannot remain as two round trips. TTLs must cover the maximum ban-level decay and metadata-change windows, refreshed on writes, so a key expiry does not reset ban progression. `blockPeersWithSameConfig` must match on every replica. When blocking is enabled, a denied attempt is rejected and an unavailable cache store fails closed. When blocking is disabled, the existing advisory logging behavior remains and the filter is not described as a hard security ban.
- **Sessions and OAuth state.** The shared cache store is mandatory. PKCE verifiers, sessions, one-time tokens, and the IdP cache are already shared when the cache store is configured; HA removes the in-memory fallback. A request routed to a different replica must be able to complete an in-flight flow.
- **Credential refresh.** The existing TURN, Relay, and peer-auth refresh loops remain tied to the peer stream that owns them. Their signing secrets must be identical on every replica. Refreshes that push to a peer go through the owning replica's update channel, never through another replica's encrypted payload.
- **Caches.** Process-local account and network map caches are invalidated by change hints and by reconciliation. They are never the authority for a request. A cache miss reloads from PostgreSQL.
- **Scheduler and periodic work.** Scheduled work is classified as safe on every replica, singleton by a named lease, or sharded by key. The existing in-memory scheduler remains the timer facility, but each job acquires its lease before side effects and uses a fencing token if it can outlive a lease.

Cross-instance change hints use NATS Core subjects owned by Gannet. A hint contains identifiers and a change kind, not a rendered network map, encrypted payload, or secret. Multiple changes to the same account or peer coalesce. Receivers reload current state and are idempotent, so duplicate or out-of-order hints do not corrupt state.

A hint can be lost. Each Management replica therefore reconciles all peers it currently owns from PostgreSQL:

- At startup, before it begins serving peers.
- After a NATS reconnect.
- On a periodic timer, default 30 seconds, configurable in `server.ha`.

The periodic reconcile is the correctness backstop. It bounds how long a peer's network map can remain stale after a missed hint. The normal path is a fresh map immediately after the committed change. Because reconciliation reads PostgreSQL independently of NATS, missed hints do not converge only when NATS reconnects; a partition that still leaves the replica connected to PostgreSQL converges locally.

There is no distributed transaction between PostgreSQL and NATS. The design does not pretend otherwise. The API path commits to PostgreSQL and separately publishes a hint. If publication fails, the origin records a metric and marks its locally owned peers for reconciliation. Remote replicas converge through their periodic reconciliation. If the process dies between commit and publication, the periodic reconcile catches the change. A transactional outbox is not part of this first implementation; it is the next step if policy changes must propagate sooner than the reconcile bound in failure cases.

### Instance identity and leases

The peer liveness controller's instance ID is a registration epoch, not a stable process identity. Its `reRegister` path replaces the ID after a heartbeat lapse. HA therefore uses a separate process-lifetime `haInstanceID`, generated at startup and never changed while the process lives, for lease ownership, logs, and HA coordination. The peer liveness ID remains the identity for peer connection ownership, liveness sweeps, and job-owner lookup. The two identities serve different purposes and must not be conflated.

A new PostgreSQL-backed lease API in Gannet has an entry per named task with the owning `haInstanceID`, expiry, and an incrementing fencing token. A leased task is run only by its owner. Lease renewal is independent of the peer liveness heartbeat. If a worker cannot renew before its lease expires, it stops making protected side effects; another replica can acquire the lease after expiry. Clean shutdown releases the lease. A fencing check on the same transaction as a protected write, or an idempotent write, prevents a stale owner from committing non-idempotent work.

Initial work classification:

- **Every replica:** instance liveness, local peer streams, metrics reporting, local caches, and connection-scoped credential refresh.
- **Singleton lease:** global cleanup and any periodic task whose repeated execution is not safe. Each such task gets an explicit name at the call site. Schema migration uses the separate store-wide transaction and lock below.
- **Keyed lease or idempotent work:** per-account or per-peer maintenance, where the key is part of the lease name.

Before implementing workers, inventory every `time.NewTicker`, scheduler registration, and background goroutine in Management and Signal and assign one of those categories. The known candidates include the scheduler, credential refreshers, certificate challenge tracking, reverse proxy cleanup, pricing reload, and metrics workers. A task that cannot be made safe on multiple replicas gets a lease.

Leases live in PostgreSQL, not the cache store. The cache store is permitted to be unavailable without corrupting the running control plane, so it cannot be the authority that prevents duplicate workers.

### Schema migrations, enablement, and rolling upgrades

The current `NewSqlStore` path runs pre-migrations, `AutoMigrate`, and post-migrations without a cross-process lock or a version ledger. HA replaces this with a migration runner for every PostgreSQL-backed store, including activity, auth, and access-log stores.

The runner acquires a transaction-level PostgreSQL advisory lock, `pg_advisory_xact_lock`, on the same transaction and pinned connection that execute every migration statement. A lock held on a pooled connection is not enough if GORM can execute DDL on another connection. The runner keeps all pre-migrations, schema changes, and post-migrations on that one session. An explicit migration ledger records each applied step, so a second replica observes the completed version and skips it. Each step that PostgreSQL can run transactionally does so. A failed transaction rolls back the step; the lock is released with the transaction. A migration step that cannot run transactionally must be isolated, individually versioned, and idempotent before it is allowed in HA.

A replica waits for the lock, runs pending migrations, and only then opens its listeners. Other replicas start, wait on the lock or observe the completed ledger, and continue. The design does not assume that existing migration code is retry-safe; failure handling and ledger state must be proved by tests that kill the connection mid-migration.

Initial HA enablement is a cutover, not a rolling upgrade. Earlier standalone Gannet binaries have no dispatcher, no invalidations, no leases, and no migration lock. They cannot interoperate with HA-capable replicas. Every Management and Signal replica must run an HA-capable binary and validate its HA settings before the load balancer sends it traffic. A mixed pool of standalone and HA-capable binaries is unsupported. Deployment tooling must verify the HA capability of every pool member before cutover.

Rolling upgrades in this design apply only to HA-capable versions. Internal wire formats, configuration fields, and metrics are additive, and database changes stay compatible with the previous HA-capable version until all replicas are upgraded. A future release that changes the internal HA protocol must introduce protocol-version negotiation and readiness gating before it can roll through a live pool. The first HA release has one HA protocol version; this design does not claim that arbitrary old and new HA builds are compatible.

### Health, readiness, and drain

Load-balancer probes follow the public HA guide and test local serving, not shared dependencies:

| Pool | Probe | Healthy response |
| --- | --- | --- |
| Management | `GET /oauth2/.well-known/openid-configuration` | HTTP 200 |
| Signal | `GET /` | HTTP 405 only |

These are HTTP checks, not TCP or gRPC health checks. The Management probe must keep returning 200 while PostgreSQL or the cache store is unreachable. Removing every Management replica because a shared dependency is down would turn one infrastructure outage into a control-plane outage. Signal's probe likewise does not depend on NATS. Dependency state is exported separately and is not wired into the load-balancer probe.

The process exposes internal liveness and local serving readiness on its internal health listener:

- `/livez` is true while the process event loop and listeners respond.
- `/readyz` is true after startup, migrations, and listener setup are complete and false while draining. It does not include shared-dependency state.

These internal endpoints are for orchestration and diagnostics. The load balancer uses the probes above. Shared-dependency health for PostgreSQL, the cache store, and NATS is exposed through metrics and a separate internal dependency endpoint. It reports the dependency state without marking the whole replica unready. A failed dependency makes the affected operations unavailable or degraded; it does not silently switch to process-local state. NATS cluster route and JetStream quorum health are monitored through NATS monitoring, not inferred from a local connection.

At startup, configuration validation, store initialization, and migrations must complete before the listeners open. Management fails startup if its shared cache store cannot be created. A NATS connection failure is a dependency-health failure and retries in the background; it does not change the load-balancer probe. A process that cannot complete startup must not open its load-balanced listener.

On shutdown or drain, the load balancer removes the replica. The process marks `/readyz` false, stops accepting new streams, drains in-flight streams for a bounded period, stops workers, releases leases, and closes dependencies in order. The existing Management peer-draining behavior is reused. The load balancer must also drain its own connections.

### Security

- NATS uses authentication and TLS when it is not confined to a trusted network. Separate credentials for Management and Signal, with publish and subscribe permissions limited to their subject namespaces and reply inboxes, are preferred.
- NATS, cache-store, and PostgreSQL credentials are never logged. Error messages that include an endpoint strip userinfo and other credentials.
- Shared security checks fail closed when their backing store is unavailable. The in-memory login filter is never used as the HA fallback. The `blockPeersWithSameConfig` setting determines whether the login filter is a hard block or advisory; its value must match on every replica.
- Peer keys are validated before they become NATS subjects. Account and peer identifiers used in other subjects are validated or hashed, never inserted as arbitrary subject text.
- Peer-encrypted payloads and private key material never cross the NATS bus. The bus carries identifiers, invalidation hints, job commands, and already-authorized control data for internal services. A shared Management server WireGuard key means a later encrypted RPC can be served by another replica, but the encrypted request and response still stay off NATS.
- The store encryption key, peer-auth signing key, Relay and TURN secrets, shared endpoint credentials, and the shared server key material are identical across replicas. A replica with different key material must not serve traffic.
- The shared Management server WireGuard private key is stored encrypted with the store encryption key. It is never logged, exposed through `GetServerKey`, or placed in a migration or error message. `GetServerKey` returns only the public key.
- Internal dependency health endpoints are not exposed through the public load balancer. They must not reveal secrets or credential-bearing endpoint URLs.

## Process-local state audit

| State | Current location | HA treatment |
| --- | --- | --- |
| Signal peer registry | Signal process memory | Keep. Connections are owned by the replica; NATS routing makes the peer reachable from any instance. |
| Signal dispatcher | In-memory `signal-dispatcher` | Replace with the NATS dispatcher when HA is enabled. Remote queue drops are observable through metrics, not as sender errors. |
| Management server WireGuard key | Generated per process | Generate once, store encrypted in the Management store, and load the shared key on every replica. |
| Management peer update channels | Management process memory | Keep for local streams. Cross-instance changes arrive as invalidations. Coalesce and resync on overflow. |
| Management peer job channels and pending jobs | Management process memory | Make peer ownership, one-pending-job enforcement, and response deadlines authoritative in PostgreSQL. Keep local maps only for transport. |
| Login filter | Management process memory | Move to the shared cache store with one atomic decision and update per admission, full-window TTLs, and the configured blocking mode. |
| Sessions, PKCE, one-time tokens, IdP cache | Shared cache store, currently optional | Make the cache store mandatory in HA and remove the memory path. |
| Account and network map caches | Management process memory | Treat as caches. Invalidate from hints and reconciliation; reload from PostgreSQL. |
| TURN, Relay, and peer-auth token refresh | Process memory and per-stream timers | Keep tied to the owning stream. Shared secrets must match across replicas. |
| Certificate challenge refreshers | Management process memory | Keep tied to local peer streams after audit. Any cross-instance challenge flow must move to shared state. |
| Peer liveness instance ID | PostgreSQL registration epoch, changes on re-registration | Keep for peer ownership and liveness. Use the separate stable `haInstanceID` for leases and HA coordination. |
| Scheduler and background tickers | Management process memory | Classify every task. Use PostgreSQL leases for singleton work and stop on renewal failure. |
| Metrics workers | Management process memory | Run per replica and label by instance, or put under a lease if a metric must be global. |

This table is the starting list, not a substitute for a complete code audit before implementation.

## Failure matrix

| Failure | Required behavior | Guard in this design |
| --- | --- | --- |
| A Management replica is killed during a request or stream | The load balancer removes it; clients reconnect to another replica; committed writes survive. A new encrypted RPC can complete on another replica because the server key is shared. | PostgreSQL authority, shared server key, peer liveness sweep, stateless Management, bounded per-stream state. |
| A Signal replica is killed | Its peers reconnect through the load balancer to a healthy Signal replica. Cross-instance signaling continues for peers on healthy replicas. Messages for lost peer streams are lost and retried by clients. | NATS per-peer subscriptions, peer reconnect behavior, bounded queues. |
| One NATS node is lost | The remaining cluster routes between its surviving nodes; cross-instance signaling and Management invalidation continue. JetStream quorum remains for traffic-flow features when the reference three-node cluster keeps a majority. | Three-node NATS cluster requirement and multiple explicit endpoints. |
| An instance loses NATS or the NATS cluster partitions | Cross-partition signaling and hints are lost or delayed. Local Signal peers can remain connected; cross-instance signaling pauses. Management reconciles from PostgreSQL and converges once it can read the current state; NATS reconnect rebuilds subscriptions and triggers another reconcile. Load-balancer probes remain healthy. | NATS reconnect, subscription rebuild, periodic reconciliation, dependency health. The design does not claim a quorum guarantee for NATS Core. |
| The shared cache store is lost | New authentication, sessions, OAuth flows, and hard login blocking fail closed instead of using per-process state. Existing peer connections and Signal routing continue. Management's load-balancer probe stays healthy. | Cache store mandatory in HA, atomic login filter, no memory fallback, dependency metrics. |
| PostgreSQL fails over | Management loses write and read access while the endpoint is unavailable; existing direct peer connections continue; the Management load-balancer probe stays healthy. Signal is unaffected. Management reconnects to the new primary. Startup is blocked if the store cannot initialize or migrate. | Shared PostgreSQL endpoint, connection retry, pinned migration runner, dependency health. |
| A change hint is lost | The normal path is immediate; the affected peer converges from PostgreSQL within the reconcile interval or sooner after a NATS reconnect. | Startup, reconnect, and periodic reconciliation. |
| A peer's Signal queue is full or has no subscriber | New messages to that peer are dropped, the remote drop counter rises, and memory stays bounded. The sender's gRPC Send may still return success because no end-to-end acknowledgement exists. The connection-attempt retry handles lost signaling. | `NB_SIGNAL_PEER_QUEUE_SIZE`, `dispatcher_messages_dropped_total`, and sender-side tests. |
| A Management peer stream cannot keep up | Updates coalesce. A stream that remains stuck is disconnected and reconnects, which forces a current network map. | Dirty-marker coalescing, bounded send queue, stream drain or disconnect. |
| A peer job exists when two replicas create one concurrently | PostgreSQL allows one active pending job per peer. One transaction wins; the other returns a pending-job error. | Transactional store check and a unique constraint or equivalent. |
| A job owner or origin dies after accepting a job | The durable response deadline expires and the reaper marks the pending job failed and releases the one-job constraint. A job is not left pending forever. | Stored response deadline, periodic reaper, peer and instance liveness. |
| A job request cannot be routed to a peer owner | No current owner is found from peer liveness, or the NATS request fails. The request fails without creating a second pending job; an accepted job is failed by its deadline. | PostgreSQL ownership lookup, durable job row, bounded local queues. |
| A singleton worker loses its lease | The worker stops before making further protected writes after renewal fails; a new owner takes over after lease expiry; fencing prevents a stale owner from committing non-idempotent work. | Stable `haInstanceID`, PostgreSQL lease, independent renewal, fencing token. |
| A peer-liveness heartbeat lapses and the instance re-registers | The peer-liveness ID changes while the process lives. Lease ownership uses the stable `haInstanceID`, so it does not rotate. Workers stop if lease renewal fails. | Separate stable process identity and peer-liveness epoch. |
| Two replicas start for the first time | One acquires the store transaction and lock, runs pending migrations, and records the ledger. The other waits or observes the completed version and continues. A failed migration rolls back its step and does not leave a half-applied schema. | Pinned transaction, advisory lock, and migration ledger. |
| A rolling upgrade runs two HA-capable versions with the same HA protocol version | Additive schema and internal protocols let both versions interoperate. The replica being upgraded is drained first. | Backward-compatible protocol and schema rule. |
| Standalone and HA-capable binaries are mixed during enablement | Unsupported. No standalone binary can publish hints, use the dispatcher, join leases, or take the migration lock. The deployment must replace all replicas and cut over the load balancer together. | Explicit cutover requirement and deployment validation. |
| NATS partitions Management instances | PostgreSQL remains authoritative. Leases prevent two worker owners. Signal messages across the partition are dropped or delayed. Management local peers can converge from PostgreSQL even while hints are lost; remote peers wait for reconnect or reconcile. Clients retry when connectivity returns. | PostgreSQL leases, reconciliation, NATS reconnect, dependency health. |

## Test plan

Unit tests:

- Dispatcher selection, peer subject construction, and rejection of invalid peer keys.
- NATS dispatcher publish, subscribe, cancel, queue limit, drop counter, publish failure, reconnect behavior, missing subscriber, and full remote queue. Assert that a transport error is returned while a remote drop is not reported to the sender.
- Invalidation decode and coalescing, including duplicate and out-of-order hints.
- Reconciliation scheduling and peer ownership filtering.
- Cache-store login filter transitions, TTLs, atomicity across replicas, concurrent attempts, and fail-closed behavior when the cache store is unavailable. Cover both `blockPeersWithSameConfig` modes.
- Stable `haInstanceID` and lease acquisition, contention, expiry, renewal, release, and fencing. Cover a peer-liveness heartbeat lapse and re-registration while a lease is held.
- Migration runner lock acquisition, concurrent startup, ledger state, and failed transaction recovery.
- Configuration validation for HA, Redis-compatible, NATS, and PostgreSQL requirements, including conflicting `redisAddr` and `NB_CACHE_REDIS_ADDRESS` values.
- Credential redaction in logs and errors.

Integration tests:

- A disposable topology with PostgreSQL, Valkey, three NATS nodes with JetStream, two Management replicas, two Signal replicas, and load balancers or a proxy with equivalent behavior.
- Cache-store compatibility smoke coverage for Redis alongside the Valkey reference deployment.
- `GetServerKey` on one Management replica and an encrypted Login or Sync RPC on another, plus a reconnect between the key fetch and the RPC. Confirm that the shared key allows both calls to complete.
- Load-balancer probes during PostgreSQL, cache-store, and NATS outages. The Management probe remains 200 and the Signal probe remains 405; dependency health reports the failure; operations that require the failed dependency fail closed or degrade.
- Message delivery between peers connected to different Signal replicas.
- Peer update and peer job delivery when the API request and the peer stream hit different Management replicas. Cover a peer with no current owner and an API request on a non-owner replica.
- Concurrent job creation on two Management replicas, a peer that never answers, and a job owner or origin killed after acceptance. Verify deadline cleanup and the one-pending-job constraint.
- Login throttling and bans after reconnecting to another Management replica, with concurrent attempts across replicas.
- Graceful drain and a rolling upgrade with compatible HA-capable versions. Verify that a standalone binary cannot join the pool.
- Concurrent first startup with the migration runner, plus a connection killed mid-migration and a retry. Run this for the activity, auth, and access-log stores.
- Worker leader loss and stale leader fencing. Cover a peer-liveness re-registration while a worker lease is held.
- Event suppression and missed-hint recovery within the reconcile bound while NATS remains connected and while NATS is disconnected.
- NATS node loss, an instance losing NATS, NATS cluster partition, cache-store loss, and PostgreSQL connection loss. Verify load-balancer probes stay healthy and recovery actions run.
- Queue saturation on Signal and on a slow Management peer.
- Race-detector runs for the new concurrent code.

The repository has GitHub Actions disabled. The HA harness must run from a documented local command, for example a dedicated `make` target, and the feature PR records the exact commands and results.

## Implementation slices

These are ordered slices, not a requirement that all changes land in one pull request.

1. **Foundation.** Add HA configuration and validation, the NATS client and connection lifecycle, required cache-store handling, shared Management server-key storage, the stable `haInstanceID` and lease API, the PostgreSQL `worker_leases` schema, the pinned migration runner and ledger, load-balancer-compatible health probes and internal dependency health, and drain behavior. Keep `server.ha.enabled` false by default.
2. **Signal active-active.** Add the NATS dispatcher, per-peer queues, drop, missing-subscriber and reconnect metrics, Signal health and drain behavior, and Signal HA integration tests.
3. **Management fanout and shared state.** Add change hints, peer update rebuild and coalescing, durable peer-job ownership, preconditions, deadlines, and cleanup, the atomic shared login filter, and reconciliation.
4. **Workers and upgrade safety.** Classify and lease singleton background work, verify worker renewal failure handling, and add worker and migration tests.
5. **End-to-end HA.** Finish the multi-node harness, failure matrix, deployment examples, and operations guidance. Remove this temporary design note before the feature is squashed to `main`.

Each slice must keep standalone behavior unchanged and must not make Gannet depend on NATS or the shared cache store when HA is disabled.

## Open questions

- Is a default 30-second reconcile bound acceptable for peer map recovery after a lost hint, or must policy changes use a stronger path such as a transactional outbox?
- Should the combined binary be part of the first end-to-end HA acceptance run, or is separate Management and Signal pools enough for the first cut?
- Should shared runtime configuration be its own follow-up design, including an explicit mutation surface, PostgreSQL authority, and periodic version checks? Gannet has no such surface today.
- How should a future HA protocol version be negotiated so rolling upgrades can gate incompatible HA-capable replicas? The first HA release has one protocol version and treats enablement as a full cutover.
- Do we need active NATS Core partition detection inside Gannet, or is operator monitoring of the NATS cluster plus the documented degraded mode enough?
- Does the worker inventory reveal any task that cannot be made idempotent and therefore needs a stricter leader election rule than a timed lease?

## References

- [NetBird highly available self-hosted deployment](https://docs.netbird.io/selfhosted/maintenance/scaling/high-availability)
- [Gannet roadmap](https://github.com/orgs/getgannet/projects/1)
- [Valkey](https://valkey.io/)
