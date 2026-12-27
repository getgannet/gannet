# Gannet Deployment Guide

Gannet publishes multi-arch (`linux/amd64`, `linux/arm64`) container images to GitHub Container Registry (GHCR) and is a drop-in replacement for upstream NetBird server deployments while keeping full compatibility with official NetBird clients.

## Container Images and Versioning

Gannet tags follow the upstream NetBird release they are synced against:

- **Server images** (`getgannet/gannet`): `v<netbird-version>-gannet.<n>` (for example `v0.86.0-gannet.1`)
- **Dashboard image** (`getgannet/dashboard`): `v<dashboard-version>-gannet.<n>` (for example `v2.104.0-gannet.1`)

| Component | GHCR Image | Upstream Equivalent |
| --- | --- | --- |
| Combined server (Management, Signal, Relay, STUN, Embedded IdP) | `ghcr.io/getgannet/gannet-server` | `netbirdio/netbird-server` |
| Dashboard UI | `ghcr.io/getgannet/dashboard` | `netbirdio/dashboard` |
| Signal (standalone / HA) | `ghcr.io/getgannet/gannet-signal` | `netbirdio/signal` |
| Relay (standalone) | `ghcr.io/getgannet/gannet-relay` | `netbirdio/relay` |
| Management (standalone) | `ghcr.io/getgannet/gannet-management` | `netbirdio/management` |
| Reverse Proxy | `ghcr.io/getgannet/gannet-proxy` | `netbirdio/proxy` |

Always pin explicit release tags in production Compose or orchestrator manifests so upgrades are deliberate and rollbacks are a single tag change.

## Fresh Single-Host Deployment

For a single VPS or server behind Caddy, Nginx, or Traefik, use the reference template in [`infrastructure_files/standalone/`](../infrastructure_files/standalone/README.md).

## Migrating an Existing NetBird Single-Host Deployment

If you already run `netbirdio/netbird-server` and `netbirdio/dashboard` on SQLite behind a reverse proxy (Caddy, Nginx, or Traefik), switching to Gannet is an in-place two-line image swap with no changes to your clients or `config.yaml`.

### 1. Pre-flight Checks

- **Reverse proxy routes**: Verify your proxy forwards:
  - `Content-Type: application/grpc*` over `h2c` to the server container (covers Management, Signal, and `/flow.FlowService/`).
  - `/relay*`, `/ws-proxy/*`, `/api/*`, and `/oauth2/*` to the server container (covers Relay, `/ws-proxy/flow`, SCIM 2.0, EDR, Traffic Events, and Embedded IdP).
  - `/*` to the dashboard container.
  - If your proxy already matches those prefixes (the standard upstream `netbird-server` layout), **no reverse proxy changes are needed**.
- **Explicit `store.encryptionKey`**: Confirm `server.store.encryptionKey` is set in `config.yaml` (if omitted, Gannet persists a generated key to `{dataDir}/encryption.key` with mode `0600` across restarts, but keeping it in `config.yaml` avoids surprises).
- **Proxy trust headers (recommended)**: If you set `server.reverseProxy.trustedHTTPProxies` (for example your Caddy container IP `["172.30.0.10/32"]`), set `server.reverseProxy.trustedPeers` to the same CIDR list so peer real-IP checks match your proxy.

### 2. Stop the Existing Stack

Existing WireGuard peer-to-peer tunnels continue forwarding traffic while the control plane is stopped.

```sh
docker compose down
```

### 3. Back Up the SQLite Volume

Schema migrations when jumping from an older upstream NetBird version (for example `0.82.0`) to Gannet (`v0.86.0-gannet.1`) are forward-only. Always take a cold backup of the data volume while the server is stopped so you can roll back cleanly if needed.

Replace `netbird_netbird_data` with your actual Docker volume name (`docker volume ls | grep netbird`):

```sh
BACKUP_DIR="$HOME/backups/netbird-$(date +%Y%m%d-%H%M%S)"
mkdir -p "$BACKUP_DIR"

docker run --rm \
  -v netbird_netbird_data:/data:ro \
  -v "$BACKUP_DIR:/backup" \
  alpine:3.21 \
  sh -c 'cp -a /data/. /backup/'

ls -lh "$BACKUP_DIR"
```

### 4. Swap the Container Images

In your `compose.yml` (keeping your existing `container_name`, volumes, networks, and `config.yaml` intact so your reverse proxy upstream names stay identical), change only the two `image:` lines:

```yaml
services:
  netbird-server:
    image: ghcr.io/getgannet/gannet-server:v0.86.0-gannet.1
    # ... keep existing container_name, ports, volumes, networks

  netbird-dashboard:
    image: ghcr.io/getgannet/dashboard:v2.104.0-gannet.1
    # ... keep existing container_name, env_file, depends_on, networks
```

### 5. Pull, Start, and Verify

```sh
docker compose pull
docker compose up -d
docker compose logs -f --tail=100 netbird-server
```

Verify the running stack:

1. **OIDC discovery** returns HTTP `200`:
   ```sh
   curl -fsS https://your-domain.example.com/oauth2/.well-known/openid-configuration | head -c 200
   ```
2. **Traffic Flow WebSocket route** returns HTTP `426` (Upgrade Required) rather than `404`:
   ```sh
   curl -sS -o /dev/null -w '%{http_code}\n' https://your-domain.example.com/ws-proxy/flow
   ```
3. **Dashboard UI**: Open your domain in a browser, log in, and confirm peers appear online and the new settings tabs (Approvals, Event Streaming, Notifications, Integrations / EDR, Traffic Events) load cleanly.
4. **Connected peers**: Run `netbird status` on a client and confirm Management and Signal show `Connected`.

### 6. Rollback Procedure

If you need to revert to the previous NetBird version, restore the pre-upgrade SQLite snapshot before starting the older image:

```sh
docker compose down

docker run --rm \
  -v netbird_netbird_data:/data \
  -v "$BACKUP_DIR:/backup:ro" \
  alpine:3.21 \
  sh -c 'rm -rf /data/* && cp -a /backup/. /data/'

# Revert the two image: lines in compose.yml to your previous pinned NetBird tags
docker compose up -d
```

## Active-Active High Availability

For multi-replica Management and Signal pools backed by PostgreSQL, Valkey/Redis, and a three-node NATS cluster, see:

- [`docs/ha-operations.md`](ha-operations.md)
- [`infrastructure_files/ha/README.md`](../infrastructure_files/ha/README.md)

## Cutting a Container Release (Maintainers)

Both `getgannet/gannet` and `getgannet/dashboard` ship a `.github/workflows/container-release.yml` workflow:

- **Test / RC build** (no GitHub Release created, `:latest` untouched unless checked): run `container-release.yml` via `workflow_dispatch` with a tag such as `v0.86.0-gannet.1-rc.1` (and `v2.104.0-gannet.1-rc.1` on the dashboard repo).
- **Production release**: push an annotated Git tag `v0.86.0-gannet.1` on `getgannet/gannet` and `v2.104.0-gannet.1` on `getgannet/dashboard`. The workflow cross-compiles multi-arch images, pushes `<tag>`, `<version>`, and `latest` (for non-prerelease tags) to GHCR, and creates the GitHub Release.
