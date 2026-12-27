<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/brand/svg/gannet-origami-logo-reverse.svg">
  <source media="(prefers-color-scheme: light)" srcset="docs/brand/svg/gannet-origami-logo.svg">
  <img width="420" alt="Gannet" src="docs/brand/svg/gannet-origami-logo.svg">
</picture>

**Birds weren't meant to be caged.**

Open-source, NetBird-compatible mesh networking.

</div>

Gannet is an independent, community-driven fork of [NetBird](https://github.com/netbirdio/netbird). The project aims to provide a fully open-source, self-hosted networking stack: it keeps compatibility with the official NetBird clients and independently implements functionality that upstream gates behind commercial licensing.

## Status

Gannet is in active pre-release development and tracks upstream NetBird `main` (currently synced through NetBird **`v0.86.0`** compatibility — see [`NOTICE.md`](NOTICE.md) for the exact upstream commit). All initial commercial-parity features have been independently implemented across Gannet and the [Gannet Dashboard](https://github.com/getgannet/dashboard):

- Peer approval enforcement
- Audit notifications (Email/SMTP, Webhook, Slack)
- Audit and traffic-flow event streaming (Datadog, S3/S3-compatible, Firehose, Generic HTTP)
- Network traffic-flow event ingestion, enrichment, retention, and API
- SCIM 2.0 user and group provisioning (Okta, Entra ID, JumpCloud, Generic SCIM)
- Google Workspace and Microsoft Entra ID API pull sync
- EDR and MDM compliance integrations (CrowdStrike Falcon, Microsoft Intune, SentinelOne, Huntress, FleetDM) with grace periods and bypasses
- Active-active high availability for Management and Signal (PostgreSQL, Valkey/Redis, NATS; see [`docs/ha-operations.md`](docs/ha-operations.md) and [`infrastructure_files/ha/`](infrastructure_files/ha/README.md))

## Deployment

Multi-arch container images (`linux/amd64`, `linux/arm64`) are published to GHCR (`ghcr.io/getgannet/gannet-server`, `ghcr.io/getgannet/dashboard`, plus standalone `gannet-signal`, `gannet-relay`, `gannet-management`, and `gannet-proxy`).

- **Single-host deployment & migrating from upstream NetBird**: [`docs/deployment.md`](docs/deployment.md) and [`infrastructure_files/standalone/`](infrastructure_files/standalone/README.md)
- **Active-active HA deployment**: [`docs/ha-operations.md`](docs/ha-operations.md) and [`infrastructure_files/ha/`](infrastructure_files/ha/README.md)

Interfaces and deployment templates may still evolve before the first tagged release.

Gannet PR checks live in `.github/workflows`. Inherited NetBird release, sync, and publishing workflows are disabled under `.github/workflows-disabled/` and must be reviewed before they are restored.

## Relationship to NetBird

Gannet is a fork of NetBird's open-source codebase. It preserves the upstream Git history, copyright notices, and license files. Gannet is not affiliated with or endorsed by NetBird GmbH. NetBird and the NetBird logo remain the property of their respective owners.

Gannet does not use NetBird's commercial-only implementation. Any functionality that upstream offers only under a commercial license must be implemented independently from public specifications, documentation, open-source code, and original designs.

## Brand

The Gannet mark is an origami gannet in midnight navy and amber. Logo files, icons, and usage guidance are in the [brand kit](docs/brand/README.md).

## Branch model

| Branch | Purpose |
| --- | --- |
| `main` | Gannet development. This is the default branch. |
| `netbird` | Unmodified mirror of upstream `netbirdio/netbird` `main` at the last sync. |

The repository is independent and is not part of GitHub's fork network. Upstream is available as the `upstream` remote, and tags are mirrored from upstream.

`main` is protected. Changes reach it only through pull requests, which are squash merged. Direct pushes to `main` are disabled.

```sh
git remote -v
git fetch upstream --tags
```

To refresh the mirror:

```sh
git switch netbird
git merge --ff-only upstream/main
git push origin netbird
```

Then merge `netbird` into a topic branch and open a pull request:

```sh
git switch -c sync/netbird main
git merge netbird
git push -u origin sync/netbird
```

Never modify the `netbird` branch. Keep it identical to `upstream/main`.

## Licensing

Gannet keeps NetBird's per-component licensing. See [`LICENSE`](LICENSE) and the `LICENSE` file inside each component directory for the exact terms.

- `management/`, `signal/`, `relay/`, `combined/`, `proxy/`, and `tools/idp-migrate/` contain AGPLv3 licenses.
- The client and the remaining code are BSD-3-Clause unless a directory contains its own license.

Upstream copyright and license notices must be preserved. New Gannet code follows the license of the directory it is added to. Significant changes and provenance are recorded in [`NOTICE.md`](NOTICE.md).

AGPLv3 applies when Gannet is distributed or offered to remote users. In those cases, provide the corresponding source as required by the license. Private use and private development do not require publication.

## Contributing

Read [`CONTRIBUTING.md`](CONTRIBUTING.md) for the development workflow, [`AGENTS.md`](AGENTS.md) for technical and licensing guidance, and [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md) for community standards.

Changes reach `main` only through pull requests and are squash merged. Gannet has no separate contributor license agreement; contributions are accepted under the license of the files they change.

Use the repository's issue tracker for bug reports and feature requests. Do not use NetBird's issue tracker, discussions, support channels, or security reporting channels for Gannet.

Report security vulnerabilities privately as described in [`SECURITY.md`](SECURITY.md). For everything else, see [`SUPPORT.md`](SUPPORT.md).

## Acknowledgements

Gannet builds on NetBird and the open-source projects it uses, including WireGuard, Pion ICE, and Rosenpass. Upstream documentation is available at https://docs.netbird.io/.

WireGuard is a registered trademark of Jason A. Donenfeld.
