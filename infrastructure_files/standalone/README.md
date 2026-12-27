# Standalone Single-Host Deployment

This directory contains a minimal two-container Compose setup (`gannet-server` + `gannet-dashboard`) designed to run behind an existing TLS-terminating reverse proxy such as Caddy, Nginx, or Traefik.

For full migration steps (including moving an existing upstream NetBird deployment to Gannet), see [`docs/deployment.md`](../../docs/deployment.md). For multi-replica high availability, see [`infrastructure_files/ha/`](../ha/README.md).

## Quickstart

1. Copy the example configuration files:

   ```sh
   cp config.yaml.example config.yaml
   cp dashboard.env.example dashboard.env
   ```

2. Generate secrets and fill in your public domain in `config.yaml` and `dashboard.env`:

   ```sh
   openssl rand -base64 32   # authSecret
   openssl rand -base64 32   # store.encryptionKey
   ```

3. Configure your reverse proxy using [`Caddyfile.example`](Caddyfile.example) as a template (ensure UDP port `3478` is reachable for STUN).

4. Pin the release tags (optional `.env` file or inline env vars) and start the stack:

   ```sh
   docker compose pull
   docker compose up -d
   ```

5. Verify startup:

   ```sh
   curl -fsS https://netbird.example.com/oauth2/.well-known/openid-configuration | head -c 200
   docker compose logs --tail=50 gannet-server
   ```
