# Recall Team

`Recall Team` is the open-source (Apache-2.0) team server and client extension for Recall. `recall-org/Recall` stays MIT-licensed for individual developers. `Recall Team` adds team access control, teammate commit lineage, anti-surveillance rules, envelope encryption, and immediate offboarding on top of local AI session indexing.

## Architecture Overview

`Recall Team` separates local developer indexing from server-side enterprise governance.

![Recall Team Architecture](./docs/architecture.svg)

The self-hosted runtime splits into two container images behind one HTTP origin:

- `team-server` (`Dockerfile`): Rust API control plane exposing JSON endpoints under `/v1/*` and `/healthz`. It runs versioned PostgreSQL migrations on startup, emits structured logs, propagates `x-request-id` headers, and serves no HTML.
- `team-ui` (`web/Dockerfile`): Standalone React app served by unprivileged Nginx on port `8080`. It serves browser routes under `/` and proxies `/v1/*` and `/healthz` to `team-server`.
- `openapi/openapi.yaml`: Canonical OpenAPI 3 contract shared by `team-server`, the TypeScript client in `web/`, and `recall-teamctl`.

## Key Architectural Boundaries

- Admin Control Plane: Tenant setup, users, Groups, KMS keys, and audit logs live on the server. Administrators use the Web Admin Console in `team-ui`, `recall-teamctl`, `/v1/admin/*`, or `recall-team-server admin`. The developer `recall` CLI never adds administrative commands. `recall-team` adds `recall team` for login and opt-in, and `recall session retract --id <id>` stops uploads and requests remote removal.
- Anti-Surveillance Pact: Team Server never tracks per-developer prompt counts, active hours, token leaderboards, or abandoned-session ratios. Every read of a full teammate transcript writes an immutable audit record (`viewer`, `session_id`, `project`, `timestamp`, and `surface`).
- Group and Project RBAC: Every tenant is closed with no public self-registration. Normalized Git URLs map to four roles (`Owner`, `Maintainer`, `Developer`, `Guest`) and two visibility levels (`Private`, `Internal`). Repositories outside authorized Groups are rejected. Corporate repositories block personal `recall remote` uploads while personal repositories keep `recall remote`.
- Federated Query and Loop Prevention: Sync drops cold payloads, masks secrets and tenant regex PII rules, and strips host paths. Local `recall.db` stores zero bytes of teammate sessions. Federated MCP summaries carry `<recall-team-ephemeral ... no-ingest="true">` tags to prevent re-upload. Queries time out after 2,000 ms (`RECALL_TEAM_QUERY_TIMEOUT_MS`) and fall back to local results offline.
- Envelope Encryption and Blind Search: Per-project `AES-256-GCM` Data Encryption Keys (DEKs) wrap under a tenant Key Encryption Key (KEK) and stay in RAM under a bounded lease (`TTL <= 5 minutes` or immediate `flush-keys`). Search uses DEK-derived HMAC blind tokens with no plaintext full-text indexes on disk.
- Commit and PR Lineage: Pull request and commit lineage matches sessions across `git rebase` and Squash Merge using agent events, branches, file paths, and patch fingerprints without Git hooks or trailers.

## Documentation

API contracts, deployment guides, capacity reports, and release procedures live in this repository.

| Reference | Title | Scope |
| --- | --- | --- |
| OpenAPI Contract | [Recall Team OpenAPI Specification](./openapi/openapi.yaml) | Canonical HTTP API schema for `team-server`, `team-ui`, and `recall-teamctl` |
| POC Deployment | [Self-Hosted Multi-Replica POC Deployment and Load Test Guide](./docs/poc-deployment.md) | Multi-replica Nginx and PostgreSQL 17 topology, connection sizing, rolling upgrades, and acceptance benchmark |
| POC Benchmark | [Multi-Replica POC Load and Capacity Report](./docs/poc-benchmark-report.md) | Measured 50,000-session multi-replica load test results and hardware sizing from 1,000 to 10,000 engineers |
| Client Release | [Release the Recall Team Client](./docs/client-release.md) | Build, audit, signing, and publication checklist for `recall-team` client archives |

## Self-Hosted Two-Image Deployment

### Quick start with prebuilt images

Use `deploy/quickstart/docker-compose.yml` to run prebuilt multi-arch images from GHCR without building from source. For a prerelease tag, set `RECALL_TEAM_IMAGE_TAG` to that exact version because prereleases do not update `:latest`.

```bash
curl -fsSLO https://raw.githubusercontent.com/recall-org/team/main/deploy/quickstart/docker-compose.yml
umask 077
cat > .env <<EOF
POSTGRES_PASSWORD=$(openssl rand -hex 24)
RECALL_TEAM_MASTER_KEY_HEX=$(openssl rand -hex 32)
RECALL_TEAM_GITHUB_WEBHOOK_SECRET=$(openssl rand -hex 24)
RECALL_TEAM_PUBLIC_BASE_URL=http://127.0.0.1:8080
EOF
docker compose up -d --wait
docker compose exec team-server recall-team-server admin provision-owner \
  --tenant "Acme Engineering" \
  --email "admin@acme.internal"
```

Sign in at `http://127.0.0.1:8080/login` with the returned `admin_token`, add a repository group at `/admin/groups`, and install `recall-team` from [GitHub Releases](https://github.com/recall-org/team/releases).

### Start the local stack from source with Make

Run `make` in the repository root to list build, CLI, UI, check, packaging, and Compose targets.

1. Start PostgreSQL 17, `team-server`, and `team-ui`:

```bash
make up
```

If `.env` does not exist, `make up` creates it with mode `0600`. `team-ui` binds `${RECALL_TEAM_PORT:-8080}` and proxies `/v1/*` and `/healthz` to `team-server`.

2. Provision the initial tenant owner through the server CLI:

```bash
make provision TENANT="Acme Engineering" EMAIL="admin@acme.internal"
```

The command prints JSON with `tenant_id` and `admin_token`. Use that token to sign in to `team-ui` at `/login` or to authenticate `recall-teamctl`.

3. Create your first repository group before developers run `recall team enable`:

Sign in to `team-ui`, open `/admin/groups`, and add your Git host prefix such as `github.com/acme`. You can also create the group with `recall-teamctl`:

```bash
./bin/recall-teamctl admin create-group --host-prefix github.com/acme --visibility private
```

4. Recover a lost API token from the server host when no active session remains:

The server stores API tokens as one-way hashes and cannot show an existing token again. Run `make issue-token` on the server host to create a new token for an active user:

```bash
make issue-token EMAIL="admin@acme.internal"
```

If the same email belongs to more than one workspace, pass `TENANT` with the workspace name or tenant ID:

```bash
make issue-token EMAIL="admin@acme.internal" TENANT="Acme Engineering"
```

5. Follow logs with `make logs`, or stop the stack with `make down`. Do not run `make reset` if you need local data. The `make reset` command deletes the local Postgres volume and `.env`.

### Deploy manually with Docker Compose

For production or custom environments, export your secrets and start Docker Compose from the repository root. The table below lists the environment variables read by `team-server` and `team-ui`.

| Variable | Service | Default | Purpose |
| --- | --- | --- | --- |
| `DATABASE_URL` | `team-server` | Compose Postgres | PostgreSQL 17 connection URL |
| `RECALL_TEAM_MASTER_KEY_HEX` | `team-server` | Required | 64-character hex envelope master key |
| `RECALL_TEAM_PUBLIC_BASE_URL` | `team-server` | `http://127.0.0.1:8080` | External base URL for API links and HTTPS cookie detection |
| `RECALL_TEAM_UI_BASE_URL` | `team-server` | `RECALL_TEAM_PUBLIC_BASE_URL` | External browser origin for `/login/ticket` and `/sessions/...` links |
| `RECALL_TEAM_CORS_ORIGINS` | `team-server` | Unset (restrictive) | Comma-separated allowed cross-origin browser origins with credentials |
| `RECALL_TEAM_LOG_FORMAT` | `team-server` | `json` in containers | Structured stderr log format (`json` or `pretty`) |
| `RUST_LOG` | `team-server` | `recall_team_server=info,tower_http=info` | Tracing log filter expression |
| `RECALL_TEAM_REQUEST_TIMEOUT_SECS` | `team-server` | `30` | Timeout in seconds (`1` to `600`) for standard API routes |
| `RECALL_TEAM_INGEST_TIMEOUT_SECS` | `team-server` | `300` | Timeout in seconds (`30` to `1800`) for `/v1/sessions/ingest*` |
| `RECALL_TEAM_DB_TLS_MODE` | `team-server` | Unset | Postgres TLS mode (`disable`, `prefer`, `verify-ca`, `require`, `verify-full`) |
| `RECALL_TEAM_DB_CA_CERT` | `team-server` | Unset | PEM CA bundle path overriding `sslrootcert` for Postgres TLS |
| `RECALL_TEAM_GITHUB_WEBHOOK_SECRET` | `team-server` | Unset | Fallback global GitHub webhook secret |
| `RECALL_TEAM_WEBHOOK_INLINE_BUDGET_MS` | `team-server` | `1500` | Inline lineage processing budget in milliseconds per webhook |
| `RECALL_TEAM_INGEST_V2_CHUNKS` | `team-server` | `true` | Enables chunked appends on `/v1/sessions/ingest-v2` |
| `RECALL_TEAM_SHUTDOWN_TIMEOUT_SECS` | `team-server` | `25` | Graceful drain timeout in seconds (`1` to `300`) on `SIGTERM` or `SIGINT` |
| `RECALL_TEAM_DEK_TTL_SECS` | `team-server` | `300` | RAM lease duration in seconds for unwrapped project DEKs |
| `TEAM_SERVER_UPSTREAM` | `team-ui` | `http://team-server:8080` | Upstream URL where `team-ui` proxies `/v1/*` and `/healthz` |
| `RECALL_TEAM_PORT` | `team-ui` | `8080` | Host port mapped to container port `8080` on `team-ui` |

Operational rules for production deployments:

- PostgreSQL TLS: `RECALL_TEAM_DB_TLS_MODE` overrides `sslmode` in `DATABASE_URL`, and `require` enforces full certificate and hostname verification (`verify-full`). When `RECALL_TEAM_DB_CA_CERT` is set, `team-server` trusts only certificates in that PEM file. For an external TLS Postgres instance, mount the CA bundle into `team-server` (for example `- ./ca.pem:/etc/recall/ca.pem:ro`) and set `RECALL_TEAM_DB_CA_CERT=/etc/recall/ca.pem`.
- Versioned migrations: On startup, `recall-team-server` acquires a PostgreSQL transaction advisory lock and applies pending migrations in `schema_migrations`. Back up PostgreSQL before upgrading across schema versions, and do not roll back to older binaries after schema upgrades.
- Graceful shutdown: On `SIGTERM` or `SIGINT`, `/healthz` returns HTTP `503`. The server drains active requests and the current webhook slice within `RECALL_TEAM_SHUTDOWN_TIMEOUT_SECS`, then flushes cached project keys from RAM.
- Chunked sync upgrades: Stop all pre-chunked server replicas before starting upgraded replicas so older replicas cannot serve truncated reads or overwrite divergent branches. Across upgraded replicas, set `RECALL_TEAM_INGEST_V2_CHUNKS=false` only for full-snapshot write testing.

Export the required secrets, start both containers, and provision the initial tenant owner:

```bash
export POSTGRES_PASSWORD="$(openssl rand -hex 24)"
export RECALL_TEAM_MASTER_KEY_HEX="$(openssl rand -hex 32)"
export RECALL_TEAM_GITHUB_WEBHOOK_SECRET="$(openssl rand -hex 24)"
export RECALL_TEAM_PUBLIC_BASE_URL="https://recall.example.internal"
docker compose up -d --build --wait
docker compose exec team-server recall-team-server admin provision-owner \
  --tenant "Acme Engineering" \
  --email "admin@acme.internal"
```

### Deploy a high-availability stack

The high-availability bundle in `deploy/ha/docker-compose.ha.yml` and `deploy/ha/nginx.conf` separates browser traffic from API traffic at the load balancer. Nginx (`lb`) routes `/` to `team-ui` and load-balances `/v1/*` and `/healthz` across `team-server-1` and `team-server-2`. Both server replicas share one PostgreSQL 17 instance configured by `deploy/ha/postgresql.conf`.

Follow [Self-Hosted Multi-Replica POC Deployment and Load Test Guide](./docs/poc-deployment.md) for connection sizing, rolling restarts, and load tests with `scripts/poc_load_benchmark.py`. Read the 50,000-session measurements in [Multi-Replica POC Load and Capacity Report](./docs/poc-benchmark-report.md).

## Control Plane CLI (recall-teamctl)

`recall-teamctl` is the generated Go CLI for the Recall Team control plane API. Lathe generates its command catalog and bundled agent skill directly from `openapi/openapi.yaml` and `cli/recall-teamctl/cli.yaml`. Administrators and scripts use `recall-teamctl` with Bearer tokens to manage groups, users, invites, KMS key flushes, PII rules, webhooks, and audit logs.

Sync, build, and run contract verification on a host with Go 1.26 or later:

```bash
make cli-sync
make cli-build
./bin/recall-teamctl __lathe verify --json
```

Authenticate with an `rtk_...` API token and discover or run commands against your server:

```bash
./bin/recall-teamctl auth login --hostname http://127.0.0.1:8080
./bin/recall-teamctl auth status -o json
./bin/recall-teamctl search "invite user" --limit 5
./bin/recall-teamctl commands show admin invite-user --json
./bin/recall-teamctl admin overview -o json
./bin/recall-teamctl admin list-groups -o json
./bin/recall-teamctl admin list-users -o json
./bin/recall-teamctl admin list-audit-logs --limit 50 -o json
```

Set `RECALL_TEAMCTL_HOST` to choose the target host in scripts, and pass `-o json` for stable machine-readable output. In browser sessions, `team-ui` uses `HttpOnly` session cookies and sends `X-CSRF-Token` on state-changing requests instead of storing API tokens in browser storage.

## Development and Quality Checks

This repository combines a Rust workspace (`crates/`), a Go Lathe CLI (`cli/recall-teamctl/`), and a TypeScript React application (`web/`). Run the full gate from the repository root before opening a pull request:

```bash
make ui-install
make check
```

Key Makefile targets:

- `make cli-sync`: Runs `go -C cli/recall-teamctl tool lathe bootstrap` and updates `cli/recall-teamctl/go.mod` and `cli/recall-teamctl/go.sum`.
- `make cli-build`: Compiles `bin/recall-teamctl`.
- `make ui-install`: Installs `web/` dependencies from `web/pnpm-lock.yaml`.
- `make ui-gen`: Regenerates `web/src/api/schema.d.ts` from `openapi/openapi.yaml`.
- `make ui-typecheck`: Runs TypeScript type checks for `web/`.
- `make ui-build`: Builds the production frontend bundle in `web/dist/`.
- `make check`: Runs Rust audit, format, clippy, workspace tests, `go -C cli/recall-teamctl vet ./...`, `recall-teamctl` build and `__lathe verify`, and `team-ui` typecheck and build.

## Developer Client Installation and Usage

Use Recall 1.2.0 or later. Team reads from zero on upgrade or detected rollback and holds unverified history. A project move grants no permission to share history, and local deletion preserves shared history and pending withdrawals. Use Python 3.11 or later to package the client, because only the distribution build embeds platform notices. Run `recall team license` after installation to read notices offline.

1. Build and package an offline client archive with its SHA-256 file in `target/dist`:

```bash
make package-client
```

2. Make sure that an administrator created a matching repository group at `/admin/groups`. Then run these commands in the repository that you want to sync. If `recall services` is unavailable, replace `recall services start team` with `recall team daemon install`.

```bash
recall extension install team --from-archive <archive-path> --sha256 <sha256>
recall team login --server https://recall.example.internal --invite <invite-code>
recall team enable
recall services start team
recall team web
```

If you are a workspace owner with an `rtk_...` API token, sign in with `--token` instead of `--invite`:

```bash
recall team login --server https://recall.example.internal --token <api-token>
```

By default, `recall team enable` syncs the project once (pass `--no-initial-sync` to skip) and leaves the service configuration unchanged. Installation leaves automatic sync off. Run `recall services start team` to enable automatic sync at sign-in. Run `recall services info team` for worker status and `recall team status` for sync timestamps. Run `recall services stop team` to stop automatic sync while keeping project configuration.

Team syncs immediately and waits 60 seconds after each pass by default. With `recall export wait`, Team uploads changes between scans without shifting the next scan time. To set a 15-second interval, run `recall team daemon install --interval-secs 15`. Team queries do not trigger sync, so run `recall team sync` when you need an immediate manual sync.

### Retract a session offline

Run `recall session retract --id <id> --format json` or press `Ctrl+X` on a local session in Recall. Recall records the request and excludes the session from uploads before it contacts Team. Team tries delivery without starting a stopped service.

Run `recall team status` to inspect results. Only `deleted` proves deletion, and for `anonymized`, a maintainer must decide whether to delete the session. A running service retries pending requests before uploads, or you can run `recall team sync` to retry manually. Disabling uploads keeps pending requests, and signing out pauses them until you sign in to the original account.

Team stores upload account and project destinations in `team-retractions.sqlite3` inside its configuration directory. Keep this file across upgrades so pending requests survive moves and `recall session forget`. Use a Recall build that supports `recall session retractions` so new uploads carry destination tracking. Before server upgrades, back up PostgreSQL and stop all old replicas so only upgraded replicas enforce late-upload blocks.

### Migrate an existing Team service

If installation stops because an older Team service exists, the installer preserves the old interval.

1. On Linux, if the old unit is enabled, run `systemctl --user disable --now recall-team.service`.
2. Run `recall team daemon uninstall`. If the command times out, wait for sync to finish and retry.
3. Repeat the installation, then run `recall services start team` if you want automatic sync.

On Linux, if installation still reports a conflict, stop `recall-team.service`, remove any stale `~/.config/systemd/user/default.target.wants/recall-team.service` symlink, run `systemctl --user daemon-reload`, and retry. If you use Recall without `recall services`, record the old interval before uninstalling and pass `--interval-secs` to `recall team daemon install` after upgrading.

Both `recall-team` and `recall-team-server admin` trust the operating-system certificate store by default. Set `RECALL_TEAM_CA_CERT` to pin a PEM CA bundle file before first installation or when running `recall team daemon install`.

`recall team web` creates a 60-second single-use sign-in link targeting `/login/ticket` on `team-ui` and opens it in your browser. Pass `--print-url` or `--no-open` to print the link without launching a browser. You can also sign in at `/login` on `team-ui` with your `rtk_...` API token. Use the browser console to inspect pull request cards, search sessions, view commit lineage, or retract sessions.

### Prepare a public client release

Follow the [client release procedure](docs/client-release.md) for every candidate, including prereleases. Pushing a SemVer tag `v<version>` runs `.github/workflows/release.yml`, which validates the tag and `Cargo.toml`, builds five platform client archives, publishes multi-arch `ghcr.io/recall-org/team-server` and `ghcr.io/recall-org/team-ui` images, and creates the GitHub release. The `Client archives` workflow validates Linux client packaging on pull requests without publishing.

## License

`Recall Team` is licensed under the [Apache License, Version 2.0](./LICENSE).
