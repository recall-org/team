use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use clap::{Parser, Subcommand};
use recall_team_server::admin::{issue_token_db, provision_owner_db};
use recall_team_server::crypto::{LocalEnvelopeKms, generate_random_32};
use recall_team_server::db::{
    DEFAULT_DB_ACQUIRE_TIMEOUT_MS, DEFAULT_DB_POOL_SIZE, connect_db, connect_db_pool,
};
use recall_team_server::forge::GitHubApp;
use recall_team_server::janitor::spawn_janitor_for_state;
use recall_team_server::shutdown::{
    DEFAULT_SHUTDOWN_TIMEOUT_SECS, MAX_SHUTDOWN_TIMEOUT_SECS, build_admin_http_agent,
    serve_with_graceful_shutdown, wait_for_os_shutdown_signal,
};
use recall_team_server::state::AppState;
use team_proto::api::{
    CreateGroupRequest, DeleteRetractedRequest, FlushKeysRequest, InviteUserRequest,
    PiiPatternRule, RevokeUserRequest, Role, SetTenantForgeRequest, SetTenantPiiRequest,
    Visibility,
};
use tokio::net::TcpListener;

#[derive(Parser)]
#[command(
    name = "recall-team-server",
    version,
    about = "Recall Team control plane and admin CLI"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    Serve {
        #[arg(long, default_value = "127.0.0.1:8080")]
        listen: String,
        #[arg(long, env = "DATABASE_URL")]
        database_url: String,
        #[arg(long, env = "RECALL_TEAM_MASTER_KEY_HEX")]
        master_key_hex: Option<String>,
        #[arg(long, default_value_t = 300, env = "RECALL_TEAM_DEK_TTL_SECS")]
        dek_ttl_secs: u64,
        #[arg(long, env = "RECALL_TEAM_GITHUB_WEBHOOK_SECRET")]
        github_webhook_secret: Option<String>,
        #[arg(long, env = "RECALL_TEAM_PUBLIC_BASE_URL")]
        public_base_url: Option<String>,
        #[arg(long, env = "RECALL_TEAM_UI_BASE_URL")]
        ui_base_url: Option<String>,
        #[arg(long, env = "RECALL_TEAM_CORS_ORIGINS")]
        cors_origins: Option<String>,
        #[arg(
            long,
            default_value_t = recall_team_server::observability::DEFAULT_REQUEST_TIMEOUT_SECS,
            env = "RECALL_TEAM_REQUEST_TIMEOUT_SECS"
        )]
        request_timeout_secs: u64,
        #[arg(
            long,
            default_value_t = recall_team_server::observability::DEFAULT_INGEST_TIMEOUT_SECS,
            env = "RECALL_TEAM_INGEST_TIMEOUT_SECS"
        )]
        ingest_timeout_secs: u64,
        #[arg(long, default_value_t = DEFAULT_DB_POOL_SIZE, env = "RECALL_TEAM_DB_POOL_SIZE")]
        db_pool_size: usize,
        #[arg(
            long,
            default_value_t = DEFAULT_DB_ACQUIRE_TIMEOUT_MS,
            env = "RECALL_TEAM_DB_ACQUIRE_TIMEOUT_MS"
        )]
        db_acquire_timeout_ms: u64,
        #[arg(
            long,
            default_value_t = DEFAULT_SHUTDOWN_TIMEOUT_SECS,
            env = "RECALL_TEAM_SHUTDOWN_TIMEOUT_SECS"
        )]
        shutdown_timeout_secs: u64,
    },
    #[command(subcommand)]
    Admin(Admin),
}

#[derive(Subcommand)]
enum Admin {
    ProvisionOwner {
        #[arg(long, env = "DATABASE_URL")]
        database_url: String,
        #[arg(long)]
        tenant: String,
        #[arg(long)]
        email: String,
    },
    IssueToken {
        #[arg(long, env = "DATABASE_URL")]
        database_url: String,
        #[arg(long)]
        email: String,
        #[arg(long)]
        tenant: Option<String>,
    },
    CreateGroup {
        #[arg(long, env = "RECALL_TEAM_SERVER")]
        server: String,
        #[arg(long, env = "RECALL_TEAM_ADMIN_TOKEN")]
        token: String,
        #[arg(long)]
        prefix: String,
        #[arg(long, default_value = "private")]
        visibility: String,
        #[arg(long)]
        maintainer_only_create: bool,
    },
    InviteUser {
        #[arg(long, env = "RECALL_TEAM_SERVER")]
        server: String,
        #[arg(long, env = "RECALL_TEAM_ADMIN_TOKEN")]
        token: String,
        #[arg(long)]
        email: String,
        #[arg(long)]
        group: Option<String>,
        #[arg(long, default_value = "developer")]
        role: String,
        #[arg(long)]
        tenant_role: Option<String>,
        #[arg(long, default_value_t = 72)]
        ttl_hours: u64,
    },
    RevokeUser {
        #[arg(long, env = "RECALL_TEAM_SERVER")]
        server: String,
        #[arg(long, env = "RECALL_TEAM_ADMIN_TOKEN")]
        token: String,
        #[arg(long)]
        email: String,
    },
    FlushKeys {
        #[arg(long, env = "RECALL_TEAM_SERVER")]
        server: String,
        #[arg(long, env = "RECALL_TEAM_ADMIN_TOKEN")]
        token: String,
        #[arg(long)]
        revoke_kms: bool,
        #[arg(long)]
        restore_kms: bool,
    },
    AuditLogs {
        #[arg(long, env = "RECALL_TEAM_SERVER")]
        server: String,
        #[arg(long, env = "RECALL_TEAM_ADMIN_TOKEN")]
        token: String,
        #[arg(long)]
        limit: Option<i64>,
        #[arg(long)]
        before_id: Option<i64>,
    },
    DeleteRetracted {
        #[arg(long, env = "RECALL_TEAM_SERVER")]
        server: String,
        #[arg(long, env = "RECALL_TEAM_ADMIN_TOKEN")]
        token: String,
        #[arg(long)]
        session_id: String,
    },
    SetPii {
        #[arg(long, env = "RECALL_TEAM_SERVER")]
        server: String,
        #[arg(long, env = "RECALL_TEAM_ADMIN_TOKEN")]
        token: String,
        #[arg(long)]
        name: String,
        #[arg(long)]
        regex: String,
    },
    SetWebhookSecret {
        #[arg(long, env = "RECALL_TEAM_SERVER")]
        server: String,
        #[arg(long, env = "RECALL_TEAM_ADMIN_TOKEN")]
        token: String,
        #[arg(long)]
        secret: String,
    },
}

fn post_json<Req: serde::Serialize>(
    server: &str,
    path: &str,
    token: &str,
    body: &Req,
) -> Result<String> {
    let agent = build_admin_http_agent(Duration::from_secs(30))?;
    let url = format!("{}{}", server.trim_end_matches('/'), path);
    let mut resp = agent
        .post(&url)
        .header("Authorization", &format!("Bearer {token}"))
        .send_json(body)
        .map_err(|err| anyhow!("request to {url} failed: {err}"))?;
    let text = resp
        .body_mut()
        .read_to_string()
        .context("read response body")?;
    Ok(text)
}

fn get_json(server: &str, path: &str, token: &str) -> Result<String> {
    let agent = build_admin_http_agent(Duration::from_secs(30))?;
    let url = format!("{}{}", server.trim_end_matches('/'), path);
    let mut resp = agent
        .get(&url)
        .header("Authorization", &format!("Bearer {token}"))
        .call()
        .map_err(|err| anyhow!("request to {url} failed: {err}"))?;
    let text = resp
        .body_mut()
        .read_to_string()
        .context("read response body")?;
    Ok(text)
}

async fn run(cli: Cli) -> Result<()> {
    match cli.command {
        Command::Serve {
            listen,
            database_url,
            master_key_hex,
            dek_ttl_secs,
            github_webhook_secret,
            public_base_url,
            ui_base_url,
            cors_origins,
            request_timeout_secs,
            ingest_timeout_secs,
            db_pool_size,
            db_acquire_timeout_ms,
            shutdown_timeout_secs,
        } => {
            recall_team_server::observability::init_tracing();
            if dek_ttl_secs == 0 || dek_ttl_secs > 300 {
                bail!("--dek-ttl-secs must be between 1 and 300");
            }
            if shutdown_timeout_secs == 0 || shutdown_timeout_secs > MAX_SHUTDOWN_TIMEOUT_SECS {
                bail!("--shutdown-timeout-secs must be between 1 and {MAX_SHUTDOWN_TIMEOUT_SECS}");
            }
            let parsed_cors_origins =
                recall_team_server::observability::parse_cors_origins(cors_origins.as_deref());
            let request_timeout = Duration::from_secs(request_timeout_secs.clamp(
                recall_team_server::observability::MIN_REQUEST_TIMEOUT_SECS,
                recall_team_server::observability::MAX_REQUEST_TIMEOUT_SECS,
            ));
            let ingest_timeout = Duration::from_secs(ingest_timeout_secs.clamp(
                recall_team_server::observability::MIN_INGEST_TIMEOUT_SECS,
                recall_team_server::observability::MAX_INGEST_TIMEOUT_SECS,
            ));
            let kms = match master_key_hex {
                Some(hex_key) => Arc::new(LocalEnvelopeKms::from_hex(&hex_key)?),
                None => Arc::new(LocalEnvelopeKms::new(generate_random_32())),
            };
            let github_app = match github_webhook_secret
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                Some(secret) => Some(Arc::new(GitHubApp::new(secret.as_bytes().to_vec())?)),
                None => None,
            };
            let db = connect_db_pool(&database_url, None, db_pool_size)
                .await?
                .with_acquire_timeout_ms(db_acquire_timeout_ms);
            let state = AppState::with_full_options(
                db,
                kms,
                Duration::from_secs(dek_ttl_secs),
                github_app,
                public_base_url,
                ui_base_url,
                parsed_cors_origins,
                request_timeout,
                ingest_timeout,
            )?;
            state.spawn_cache_invalidation_listener();
            recall_team_server::lineage_queue::ensure_lineage_worker_spawned(&state);
            spawn_janitor_for_state(&state);
            let listener = TcpListener::bind(&listen)
                .await
                .with_context(|| format!("bind {listen}"))?;
            let local_addr = listener.local_addr()?;
            tracing::info!(
                listen_addr = %local_addr,
                request_timeout_secs = request_timeout.as_secs(),
                ingest_timeout_secs = ingest_timeout.as_secs(),
                cors_origin_count = state.cors_origins.len(),
                "recall-team-server listening"
            );
            serve_with_graceful_shutdown(
                listener,
                state,
                Duration::from_secs(shutdown_timeout_secs),
                wait_for_os_shutdown_signal(),
            )
            .await?;
        }
        Command::Admin(Admin::ProvisionOwner {
            database_url,
            tenant,
            email,
        }) => {
            let db = connect_db(&database_url, None).await?;
            let out = provision_owner_db(&db, &tenant, &email).await?;
            println!("{}", serde_json::to_string_pretty(&out)?);
        }
        Command::Admin(Admin::IssueToken {
            database_url,
            email,
            tenant,
        }) => {
            let db = connect_db(&database_url, None).await?;
            let out = issue_token_db(&db, &email, tenant.as_deref()).await?;
            println!("{}", serde_json::to_string_pretty(&out)?);
        }
        Command::Admin(Admin::CreateGroup {
            server,
            token,
            prefix,
            visibility,
            maintainer_only_create,
        }) => {
            let vis = Visibility::parse(&visibility)
                .ok_or_else(|| anyhow!("invalid visibility: {visibility}"))?;
            let req = CreateGroupRequest {
                host_prefix: prefix,
                visibility: vis,
                maintainer_only_create,
            };
            println!("{}", post_json(&server, "/v1/admin/groups", &token, &req)?);
        }
        Command::Admin(Admin::InviteUser {
            server,
            token,
            email,
            group,
            role,
            tenant_role,
            ttl_hours,
        }) => {
            let parsed_role = Role::parse(&role).ok_or_else(|| anyhow!("invalid role: {role}"))?;
            let parsed_tenant_role = match tenant_role {
                Some(r) => {
                    Some(Role::parse(&r).ok_or_else(|| anyhow!("invalid tenant role: {r}"))?)
                }
                None => None,
            };
            let req = InviteUserRequest {
                email,
                tenant_role: parsed_tenant_role,
                group_prefix: group.clone(),
                group_role: group.map(|_| parsed_role),
                ttl_hours: Some(ttl_hours),
            };
            println!("{}", post_json(&server, "/v1/admin/invites", &token, &req)?);
        }
        Command::Admin(Admin::RevokeUser {
            server,
            token,
            email,
        }) => {
            let req = RevokeUserRequest { email };
            println!(
                "{}",
                post_json(&server, "/v1/admin/users/revoke", &token, &req)?
            );
        }
        Command::Admin(Admin::FlushKeys {
            server,
            token,
            revoke_kms,
            restore_kms,
        }) => {
            let req = FlushKeysRequest {
                revoke_kms,
                restore_kms,
            };
            println!(
                "{}",
                post_json(&server, "/v1/admin/flush-keys", &token, &req)?
            );
        }
        Command::Admin(Admin::AuditLogs {
            server,
            token,
            limit,
            before_id,
        }) => {
            if limit.is_some() || before_id.is_some() {
                let mut params = Vec::new();
                if let Some(v) = limit {
                    params.push(format!("limit={v}"));
                }
                if let Some(v) = before_id {
                    params.push(format!("before_id={v}"));
                }
                let path = format!("/v1/admin/audit-logs?{}", params.join("&"));
                println!("{}", get_json(&server, &path, &token)?);
            } else {
                let mut pages: Vec<Vec<team_proto::api::ReadAuditEntry>> = Vec::new();
                let mut cursor: Option<i64> = None;
                loop {
                    let path = match cursor {
                        Some(id) => format!("/v1/admin/audit-logs?limit=5000&before_id={id}"),
                        None => "/v1/admin/audit-logs?limit=5000".to_string(),
                    };
                    let raw = get_json(&server, &path, &token)?;
                    let page: team_proto::api::AuditLogsResponse =
                        serde_json::from_str(&raw).context("parse audit-logs response")?;
                    pages.push(page.entries);
                    if !page.has_more {
                        break;
                    }
                    let Some(next) = page.next_before_id else {
                        break;
                    };
                    cursor = Some(next);
                }
                pages.reverse();
                let all_entries: Vec<team_proto::api::ReadAuditEntry> =
                    pages.into_iter().flatten().collect();
                let out = team_proto::api::AuditLogsResponse {
                    entries: all_entries,
                    has_more: false,
                    next_before_id: None,
                };
                println!("{}", serde_json::to_string(&out)?);
            }
        }
        Command::Admin(Admin::DeleteRetracted {
            server,
            token,
            session_id,
        }) => {
            let req = DeleteRetractedRequest { session_id };
            post_json(&server, "/v1/admin/retracted/delete", &token, &req)?;
            println!(r#"{{"deleted":true}}"#);
        }
        Command::Admin(Admin::SetPii {
            server,
            token,
            name,
            regex,
        }) => {
            let req = SetTenantPiiRequest {
                pii_patterns: vec![PiiPatternRule { name, regex }],
            };
            post_json(&server, "/v1/admin/tenant/pii", &token, &req)?;
            println!(r#"{{"updated":true}}"#);
        }
        Command::Admin(Admin::SetWebhookSecret {
            server,
            token,
            secret,
        }) => {
            let req = SetTenantForgeRequest {
                webhook_secret: secret,
            };
            println!(
                "{}",
                post_json(&server, "/v1/admin/tenant/forge", &token, &req)?
            );
        }
    }
    Ok(())
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err:#}");
            ExitCode::from(1)
        }
    }
}
