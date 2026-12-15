# Contributing to Gannet

Gannet is an independent, community-driven fork of NetBird. Bug fixes, tests, documentation, and independent implementations of missing self-hosted functionality are welcome.

Gannet is not affiliated with NetBird GmbH. Do not use NetBird's issue tracker, discussions, support channels, or security reporting channels for Gannet. If you also want to send a change upstream, do that in the NetBird repository under its own rules.

## Before you start

- Search existing issues and pull requests first.
- For a substantial feature, protocol change, or other high-risk work, open an issue to agree on the approach before writing code.
- Do not report security vulnerabilities in a public issue. See [SECURITY.md](SECURITY.md).

## High-risk areas

Discuss the design in an issue before writing code for changes to:

- public APIs and the OpenAPI schema
- gRPC protocols
- behavior that existing deployments would notice after an upgrade
- peer connectivity, including ICE, NAT traversal, relay selection, and WireGuard or Rosenpass key handling
- client system integration, including routing, firewall, DNS, and interface management
- authentication and authorization
- CLI or service flags, configuration format, and daemon IPC
- store models and migrations
- new features

Most bug fixes, internal refactors, documentation, and tests do not need a design discussion, but substantial work should still be visible in an issue.

## Workflow

Changes reach `main` only through pull requests. Do not push directly to `main`.

1. Fork the repository, or create a topic branch from `main` if you have write access.
2. Make the smallest change that solves the problem.
3. Add or update tests.
4. Run the relevant checks.
5. Open a pull request against `main`.
6. Keep the pull request focused on one purpose.

Pull requests are squash merged, and the branch is deleted after merge. PR titles use the `[scope] Subject` form, for example:

    [client] Reject unauthenticated daemon IPC callers
    [management] Add account setting validation

The squash commit uses the PR title and body. Explain why the change is needed in the body. Do not add tool-attribution trailers.

## Development

Gannet tracks the NetBird codebase, so the upstream build and test commands apply. [AGENTS.md](AGENTS.md) contains the detailed code, security, and testing guidance.

Common commands:

    go build ./...
    make test-unit
    make lint
    make lint-all

Privileged client tests mutate host networking. Run them only through the container harness:

    make test-privileged

Never run privileged tests directly on a host you depend on.

## Licensing and provenance

Gannet preserves NetBird's per-component licensing. See [LICENSE](LICENSE) and the `LICENSE` file in the directory you change. By submitting a contribution, you agree that it is licensed under the license that applies to the files you modify. No separate contributor license agreement is required.

- Do not copy proprietary NetBird source code, leaked material, or commercial binaries into Gannet.
- Do not remove or bypass commercial license checks in proprietary NetBird distributions.
- Implement additional functionality from public specifications, documentation, open-source code, and original designs.
- Record the source, commit, and license of any external code you add.
- Preserve upstream copyright and license notices.

AI-assisted contributions are allowed. The person opening the pull request remains responsible for understanding the change, verifying the tests, and confirming its provenance.

## Conduct

All participation is covered by the [Code of Conduct](CODE_OF_CONDUCT.md).
