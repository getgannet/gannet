# Notices and provenance

Gannet is an independent fork of [NetBird](https://github.com/netbirdio/netbird). Gannet is not affiliated with or endorsed by NetBird GmbH.

- Upstream snapshot: `netbirdio/netbird` `main` at `73d74345c08270dc6ed8621b718286eb8d8191c0` (2026-12-15).
- Gannet development branch: `main`.
- Unmodified upstream mirror: `netbird`.
- Upstream remote: `https://github.com/netbirdio/netbird.git`.

## Modification record

- 2026-12-15: Initial Gannet repository setup. Established project identity and licensing rules, added the brand assets, added public contribution and security policies, aligned license metadata with component LICENSE files, and disabled inherited NetBird release, sync, and dependency automation. No application code changed.
- 2026-12-18: Added active-active HA foundation for Management (HA configuration validation, credential redaction, managed NATS Core client, mandatory Redis/Valkey cache store in HA mode, encrypted shared Management server WireGuard key bootstrap, stable `haInstanceID` and PostgreSQL worker lease manager, pinned transactional migration runner and ledger, and internal `/livez`, `/readyz`, `/healthz/dependencies` endpoints). Added dependency `github.com/nats-io/nats.go` (Apache-2.0, `github.com/nats-io/nats.go` v1.56.0) with its `nats-io/nkeys` and `nats-io/nuid` dependencies (Apache-2.0).

Record significant Gannet modifications here with their date. Upstream copyright and license notices remain in their original files.
