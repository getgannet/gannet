# Security policy

Gannet is an independent fork of NetBird. This policy covers code in the Gannet repository. NetBird Cloud, NetBird's proprietary distribution, and other NetBird services are not part of Gannet.

## Reporting a vulnerability

Do not open a public issue for a security vulnerability.

Report vulnerabilities privately using [GitHub private vulnerability reporting](https://github.com/getgannet/gannet/security/advisories/new).

Include:

- the affected component, such as client, management, signal, relay, proxy, or another part of the repository
- the commit or version you tested
- the platform and deployment configuration
- steps to reproduce, a proof of concept when available, and the impact
- any suggested fix

Remove passwords, private keys, live tokens, and other secrets before submitting. If a credential was exposed, rotate it separately.

## Supported versions

Gannet is pre-release. Only the current `main` branch is maintained. There are no stable releases yet.

## Disclosure

Reports are reviewed on a best-effort basis. Gannet has no bug bounty program. Please allow time for a fix before disclosing the issue publicly.
