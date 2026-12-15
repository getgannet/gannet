<div align="center">

# Gannet

**Birds weren't meant to be caged.**

Open-source, NetBird-compatible mesh networking.

</div>

Gannet is an independent, community-driven fork of [NetBird](https://github.com/netbirdio/netbird). The project aims to provide a fully open-source, self-hosted networking stack: it keeps compatibility with the official NetBird clients and independently implements functionality that upstream gates behind commercial licensing.

## Status

Gannet is in early development. This repository is initialized from the upstream NetBird codebase and does not yet contain Gannet feature work. Interfaces, layouts, and behavior may change without notice. It is not ready for production use.

## Relationship to NetBird

Gannet is a fork of NetBird's open-source codebase. It preserves the upstream Git history, copyright notices, and license files. Gannet is not affiliated with or endorsed by NetBird GmbH. NetBird and the NetBird logo remain the property of their respective owners.

Gannet does not use NetBird's commercial-only implementation. Any functionality that upstream offers only under a commercial license must be implemented independently from public specifications, documentation, open-source code, and original designs.

## Branch model

| Branch | Purpose |
| --- | --- |
| `main` | Gannet development. This is the default branch. |
| `netbird` | Unmodified mirror of upstream `netbirdio/netbird` `main` at the last sync. |

The repository is independent and is not part of GitHub's fork network. Upstream is available as the `upstream` remote, and tags are mirrored from upstream.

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

Then merge `netbird` into `main`, or rebase a topic branch onto it:

```sh
git switch main
git merge netbird
```

Never modify the `netbird` branch. Keep it identical to `upstream/main`.

## Licensing

Gannet keeps NetBird's per-component licensing. See [`LICENSE`](LICENSE) and the `LICENSE` file inside each component directory for the exact terms.

- `management/`, `signal/`, `relay/`, `combined/`, `proxy/`, and `tools/idp-migrate/` contain AGPLv3 licenses.
- The client and the remaining code are BSD-3-Clause unless a directory contains its own license.

Upstream copyright and license notices must be preserved. New Gannet code follows the license of the directory it is added to. Significant changes and provenance are recorded in [`NOTICE.md`](NOTICE.md).

AGPLv3 applies when Gannet is distributed or offered to remote users. In those cases, provide the corresponding source as required by the license. Private use and private development do not require publication.

## Getting involved

Read [`AGENTS.md`](AGENTS.md) before changing the code. It contains NetBird's technical guidance plus Gannet's licensing, provenance, and workflow rules.

Gannet is pre-release, and its contribution and security processes are not yet published. Do not use NetBird's issue tracker, discussions, support channels, or security reporting channels for Gannet.

## Acknowledgements

Gannet builds on NetBird and the open-source projects it uses, including WireGuard, Pion ICE, and Rosenpass. Upstream documentation is available at https://docs.netbird.io/.

WireGuard is a registered trademark of Jason A. Donenfeld.
