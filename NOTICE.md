# Notices and provenance

Gannet is an independent fork of [NetBird](https://github.com/netbirdio/netbird). Gannet is not affiliated with or endorsed by NetBird GmbH.

- Upstream snapshot: `netbirdio/netbird` `main` at `edc98079d2b42bbfa59e53e4224e811a8939204d` (2026-12-27; compatible with NetBird `v0.86.0` clients).
- Gannet development branch: `main`.
- Unmodified upstream mirror: `netbird`.
- Upstream remote: `https://github.com/netbirdio/netbird.git`.

## Modification record

- 2026-12-15: Initial Gannet repository setup. Established project identity and licensing rules, added the brand assets, added public contribution and security policies, aligned license metadata with component LICENSE files, and disabled inherited NetBird release, sync, and dependency automation. No application code changed.
- 2026-12-18: Implemented self-hosted peer approval, audit notifications (Email/Webhook/Slack), audit event streaming (Datadog/S3/Firehose/Generic HTTP), SCIM 2.0 user and group provisioning, EDR and MDM compliance integrations (CrowdStrike Falcon, Microsoft Intune, SentinelOne, Huntress, FleetDM), network traffic-flow event logging and streaming, and Google Workspace / Microsoft Entra ID pull sync.
- 2026-12-18: Implemented active-active high availability across Management and Signal (HA configuration validation, credential redaction, managed NATS Core client, mandatory Redis/Valkey cache store in HA mode, encrypted shared Management server WireGuard key bootstrap, stable `haInstanceID` and PostgreSQL worker lease manager, pinned transactional migration runner and ledger, internal `/livez`, `/readyz`, `/healthz/dependencies` endpoints, active-active Signal NATS dispatcher, Management fanout/jobs/login filter, leased HA workers, HA end-to-end suite, deployment templates, and operations guide). Added dependency `github.com/nats-io/nats.go` (Apache-2.0, `github.com/nats-io/nats.go` v1.56.0) with its `nats-io/nkeys` and `nats-io/nuid` dependencies (Apache-2.0).
- 2026-12-27: Synced `netbird` mirror and `main` with upstream `netbirdio/netbird` `main` through `edc98079d2b42bbfa59e53e4224e811a8939204d` (incorporating NetBird `v0.86.0` changes and subsequent upstream fixes).
- 2026-12-27: Hardened all self-hosted modules for production deployments: persisted standalone `combined` datastore encryption keys, routed `/ws-proxy/flow` in `combined` and reverse-proxy templates, split metadata-only reads from credential decryption across EDR/Notifications/Event Streaming/IdP Pull, fixed EDR recovery/bypass and temporary browser peer exemptions, fixed SCIM/IdP Pull user reconciliation, Dex subject encoding, and nested group syncing, added Event Streaming multi-destination `name`/`event_types` support and dedicated WAL SQLite storage for traffic events, added SMTP LAN relay auth, coordinated EDR/IdP Pull/Traffic Flow background workers and upgrade migrations in HA mode, added optional NATS TLS/mTLS client support, and expanded PR CI coverage across server packages.

Record significant Gannet modifications here with their date. Upstream copyright and license notices remain in their original files.
