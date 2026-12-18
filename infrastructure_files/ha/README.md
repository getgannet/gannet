# Gannet Active-Active HA Reference Deployment

This directory contains a self-contained reference deployment for running Gannet Management and Signal in active-active high availability mode.

For architecture, prerequisites, cutover steps, rolling upgrades, health probes, metrics, and troubleshooting, read the full operations guide in [docs/ha-operations.md](../../docs/ha-operations.md).

## Files

- `docker-compose.yml`: Reference topology with PostgreSQL, Valkey, a three-node NATS JetStream cluster, two Management replicas, two Signal replicas, and an HAProxy HTTP/2 gRPC load balancer.
- `.env.example`: Environment variable template with secret placeholders.
- `management-config.yaml.example`: Management configuration with `server.ha.enabled: true`, explicit NATS endpoints, Valkey cache store, and PostgreSQL store DSNs.
- `nats/nats-node-{1,2,3}.conf`: Three-node NATS cluster configuration with JetStream enabled and commented TLS and per-service authorization examples.
- `lb/haproxy.cfg`: HTTP/2 + gRPC load-balancer configuration using the local-serving HTTP probes (`GET /oauth2/.well-known/openid-configuration` -> HTTP `200` for Management, `GET /` -> HTTP `405` for Signal) with no application sticky sessions.

## Quick start

1. Copy the templates and replace every `CHANGE_ME_*` placeholder with generated secrets:

   ```bash
   cp .env.example .env
   cp management-config.yaml.example management-config.yaml
   ```

2. Ensure all secrets in `.env` and `management-config.yaml` match (store encryption key, Relay auth secret, session cookie encryption key, PostgreSQL password, Valkey password, and NATS credentials).
3. Validate the Compose file:

   ```bash
   docker compose --env-file .env config >/dev/null
   ```

4. Start the stack:

   ```bash
   docker compose up -d
   ```

5. Check internal readiness and dependency health from a helper container on the private `gannet-ha` network (the server images are minimal and do not ship `wget` or `curl`; never expose port `9001` through the public load balancer):

   ```bash
   docker run --rm --network ha_gannet-ha curlimages/curl:8.11.1 -s http://management-1:9001/readyz
   docker run --rm --network ha_gannet-ha curlimages/curl:8.11.1 -s http://management-1:9001/healthz/dependencies
   docker run --rm --network ha_gannet-ha curlimages/curl:8.11.1 -s http://signal-1:9001/readyz
   docker run --rm --network ha_gannet-ha curlimages/curl:8.11.1 -s http://signal-1:9001/healthz/dependencies
   ```

## Production notes

- Replace the single PostgreSQL and Valkey containers with operator-managed HA PostgreSQL and Valkey (or Redis 7+) endpoints.
- Terminate TLS at the load balancer with HTTP/2 (`alpn h2,http/1.1`) and enable TLS + least-privilege per-service NATS users in `nats/nats-node-*.conf`.
- Deploy Relay instances separately with their own public addresses; Relays do not share state and are not placed behind the Management or Signal pools.
