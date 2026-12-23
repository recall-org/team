# Self-Hosted Multi-Replica POC Deployment and Load Test Guide

This guide describes how to deploy a multi-replica Recall Team stack for an enterprise proof of concept. It covers the high-availability topology, connection sizing, offline client distribution, rolling upgrades, and repeatable load tests. Every command in this guide runs against private self-hosted infrastructure.

## Multi-Replica Topology and Connection Rules

The high-availability bundle in `deploy/ha/docker-compose.ha.yml` runs four containers on one private network. An Nginx load balancer distributes HTTP traffic with `least_conn` across two stateless `recall-team-server` replicas. Both replicas share one PostgreSQL 17 instance with tuned memory, WAL, and autovacuum parameters in `deploy/ha/postgresql.conf`.

Each `recall-team-server` replica opens up to `RECALL_TEAM_DB_POOL_SIZE + 1` connections to PostgreSQL. The extra connection runs `LISTEN recall_team_key_epoch` to propagate key flushes and user revocations across all replicas. Because `LISTEN` requires a persistent session, point `DATABASE_URL` at a direct PostgreSQL host or a session-pooled endpoint.

Keep the Nginx body limit at 136 MiB or higher to match the 132 MiB ingest wire limit. Keep the proxy read and send timeouts at 120 seconds to cover large session uploads. Use the sizing table below as a starting baseline before you run the hardware load test.

| Team size | Active replicas | Pool per replica | Postgres `max_connections` | Postgres compute | Server compute per replica |
| --- | --- | --- | --- | --- | --- |
| 1,000 engineers | 2 | 48 | 300 | 8 vCPU, 32 GiB RAM, NVMe | 4 vCPU, 8 GiB RAM |
| 3,000 engineers | 4 | 48 | 400 | 16 vCPU, 64 GiB RAM, NVMe | 4 vCPU, 8 GiB RAM |
| 10,000 engineers | 6 to 8 | 48 | 600 | 32 vCPU, 128 GiB RAM, NVMe | 8 vCPU, 16 GiB RAM |

## Start the High-Availability Stack

Run these steps on the Linux or macOS host that runs Docker Engine and Docker Compose. Do not reuse the database volume for the single-node development stack during an isolated load test.

1. Generate strong random secrets in your current shell before you start the containers:

```bash
export POSTGRES_PASSWORD="$(openssl rand -hex 24)"
export RECALL_TEAM_MASTER_KEY_HEX="$(openssl rand -hex 32)"
export RECALL_TEAM_GITHUB_WEBHOOK_SECRET="$(openssl rand -hex 24)"
export RECALL_TEAM_PUBLIC_BASE_URL="https://recall.example.internal"
export RECALL_TEAM_HA_BIND="127.0.0.1"
export RECALL_TEAM_HA_PORT="8080"
```

2. Build the server image and start Postgres, both server replicas, and Nginx from the repository root:

```bash
docker compose -f deploy/ha/docker-compose.ha.yml up -d --build --wait
```

3. Make sure that the load balancer and both backend replicas report healthy status:

```bash
curl -fsS "http://${RECALL_TEAM_HA_BIND}:${RECALL_TEAM_HA_PORT}/lb-healthz"
curl -fsS "http://${RECALL_TEAM_HA_BIND}:${RECALL_TEAM_HA_PORT}/healthz"
```

4. Provision the initial tenant owner through the first replica and save the returned `admin_token` in a secret manager:

```bash
docker compose -f deploy/ha/docker-compose.ha.yml exec -T team-server-1 \
  recall-team-server admin provision-owner \
  --tenant "Enterprise POC" \
  --email "admin@example.internal"
```

5. If you need more than two replicas, add another service entry in `deploy/ha/docker-compose.ha.yml` and list it in `deploy/ha/nginx.conf`. Reload Nginx after the new replica passes `/healthz`.

## Distribute Offline Clients and Run Rolling Upgrades

Use Recall 1.2.0 or later. Follow the [client release procedure](client-release.md) before distribution.

1. Transfer the approved archive, notices and trusted digest through the [internal deployment process](../distribution/README.md#deploy-inside-an-organization).

2. Run these commands on each developer laptop to install and start the client. Both `recall-team` and `recall-team-server admin` trust the operating-system certificate store by default. If your internal CA is not installed in the operating-system trust store, export `RECALL_TEAM_CA_CERT=/path/to/ca.pem` before you run `recall team login` and `recall team daemon install`:

```bash
recall extension install team --from-archive <archive-path> --sha256 <sha256>
recall team login --server https://recall.example.internal --invite <invite-code>
recall team enable
recall team daemon install
```

3. For a rolling upgrade where every running replica already enforces the same `schema_version` and `/v1/sessions/ingest-v2` conflict-fork contract, rebuild `team-server-1` without dependencies and wait for `/healthz`:

```bash
docker compose -f deploy/ha/docker-compose.ha.yml up -d --no-deps --build --wait team-server-1
docker compose -f deploy/ha/docker-compose.ha.yml exec -T lb nginx -s reload
docker compose -f deploy/ha/docker-compose.ha.yml up -d --no-deps --build --wait team-server-2
docker compose -f deploy/ha/docker-compose.ha.yml exec -T lb nginx -s reload
```

Reloading Nginx refreshes the container IP address after each rebuild. On `SIGTERM`, a server container returns HTTP `503` on `/healthz` and stops accepting new connections. It drains active requests and the current webhook lineage slice within `RECALL_TEAM_SHUTDOWN_TIMEOUT_SECS` (default `25` seconds inside the `30s` `stop_grace_period`). It then flushes cached project keys from RAM before exit. Startup reads `schema_version` without DDL locks so same-contract rolling restarts complete without write pauses. When upgrading across a `schema_version` or ingest-contract boundary (such as upgrading from a pre-chunked release without conflict-fork guards), stop all old replicas before starting the upgraded replicas so clients cannot route fallback writes to a legacy replica. Start one new replica first to complete the migration, then start the remaining replicas after `/healthz` succeeds.

## Run the Repeatable Scale Benchmark

The benchmark script in `scripts/poc_load_benchmark.py` uses only the Python 3 standard library. It tests gzipped batch ingestion, incremental `/v1/sessions/ingest-v2` delta compaction, and multi-megabyte zero-loss readback. It also measures concurrent cross-repository search under active writes, live key-flush coherence, and optional `SIGTERM` rolling restarts. Always run the benchmark against a dedicated test stack rather than a production database.

1. Export the provisioned `admin_token` into `RECALL_TEAM_ADMIN_TOKEN` so the token does not appear in process arguments:

```bash
export RECALL_TEAM_ADMIN_TOKEN="<owner-token>"
```

2. Run the 50,000-session benchmark across 20 repositories and save the JSON report:

```bash
python3 scripts/poc_load_benchmark.py \
  --server "http://${RECALL_TEAM_HA_BIND}:${RECALL_TEAM_HA_PORT}" \
  --sessions 50000 \
  --projects 20 \
  --ingest-workers 16 \
  --query-workers 16 \
  --pg-container "$(docker compose -f deploy/ha/docker-compose.ha.yml ps -q postgres)" \
  --rolling-drain-container "$(docker compose -f deploy/ha/docker-compose.ha.yml ps -q team-server-2)" \
  --json-out .local/poc-benchmark/metrics.json
```

3. Inspect the JSON output for five acceptance criteria:

- Zero non-200 ingest, query, or rolling-restart errors.
- `delta_ingest_v2.sha256_match: true` across the 32-chunk compaction boundary.
- `large_zero_loss_roundtrip.sha256_match: true` on the multi-megabyte session.
- `shard_parity_ok: true` in Postgres.
- p95 search latency within your target SLA.

4. When the test completes, destroy the isolated test stack and its volume:

```bash
docker compose -f deploy/ha/docker-compose.ha.yml down -v --remove-orphans
```
