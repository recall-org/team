mod config;
mod daemon;
mod http;
mod keychain;
mod query;
mod retractions;
mod sync;
mod sync_checkpoint;
mod sync_delta;
mod tls;

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::process::ExitCode;

use anyhow::{Context, Result, anyhow, bail};
use clap::{Parser, Subcommand};
use team_proto::api::{EnableProjectRequest, Visibility};
use team_proto::federation::ExtensionManifest;
use team_proto::remote::normalize_remote;

use crate::config::{
    EnabledProjectState, TeamClientConfig, load_config, remove_config, save_config,
};
use crate::daemon::{
    daemon_status, install_daemon, is_daemon_running, run_daemon, uninstall_daemon,
};
use crate::http::{activate_invite, create_web_ticket, enable_project, fetch_me};
use crate::keychain::{delete_token, load_token, store_token};
use crate::query::run_query;
use crate::sync::{SyncTrigger, detect_repo_remote, raw_repo_remote, sync_project};

#[derive(Parser)]
#[command(name = "recall-team", version, about = "Recall Team developer client")]
struct Cli {
    #[arg(long = "recall-extension-manifest")]
    manifest: bool,

    #[arg(long = "recall-team-query")]
    query: bool,

    #[arg(
        long = "recall-service-run",
        hide = true,
        num_args = 2,
        exclusive = true
    )]
    service: Option<Vec<PathBuf>>,

    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand)]
enum Command {
    #[cfg(team_distribution)]
    #[command(about = "Show the client license and third-party notices offline")]
    License,
    Login {
        #[arg(long)]
        server: String,
        #[arg(long, conflicts_with = "token")]
        invite: Option<String>,
        #[arg(long, conflicts_with = "invite")]
        token: Option<String>,
    },
    Logout,
    Status {
        #[arg(long, default_value = "text")]
        format: String,
    },
    Projects {
        #[arg(long, default_value = "text")]
        format: String,
    },
    Enable {
        #[arg(long)]
        project: Option<PathBuf>,
        #[arg(long)]
        remote: Option<String>,
        #[arg(long)]
        alias: Vec<String>,
        #[arg(long)]
        visibility: Option<String>,
        #[arg(long)]
        no_initial_sync: bool,
    },
    Disable {
        #[arg(long)]
        project: Option<PathBuf>,
        #[arg(long)]
        remote: Option<String>,
    },
    Sync {
        #[arg(long)]
        project: Option<String>,
        #[arg(long)]
        quiet: bool,
        #[arg(long)]
        skip_local_sync: bool,
    },
    Web {
        #[arg(long)]
        no_open: bool,
        #[arg(long)]
        print_url: bool,
    },
    #[command(subcommand)]
    Daemon(DaemonCmd),
}

const DEFAULT_DAEMON_INTERVAL_SECS: u64 = 60;

#[derive(Subcommand)]
enum DaemonCmd {
    Run {
        #[arg(long, default_value_t = DEFAULT_DAEMON_INTERVAL_SECS)]
        interval_secs: u64,
        #[arg(long)]
        once: bool,
        #[cfg(windows)]
        #[arg(long, hide = true, conflicts_with = "once")]
        scheduled: Option<String>,
        #[cfg(windows)]
        #[arg(long, hide = true, requires = "scheduled")]
        supervise: bool,
    },
    Install {
        #[arg(long)]
        interval_secs: Option<u64>,
        #[arg(long)]
        dry_run: bool,
    },
    Uninstall,
    Status,
}

fn manifest(service_conflict: bool) -> ExtensionManifest {
    ExtensionManifest {
        name: "team".to_string(),
        version: env!("CARGO_PKG_VERSION").to_string(),
        protocol: 2,
        min_recall: "1.2.0".to_string(),
        service_version: 1,
        service_conflict,
    }
}

fn require_auth() -> Result<(TeamClientConfig, String)> {
    let cfg = load_config()?.ok_or_else(|| {
        anyhow!(
            "Recall Team is not configured on this machine. Run `recall team login --server <url> --invite <code>`."
        )
    })?;
    let token = load_token(&cfg.server_url)?.ok_or_else(|| {
        anyhow!(
            "Saved API token is missing. Run `recall team login --server <url> --invite <code>` or pass `--token <token>`."
        )
    })?;
    Ok((cfg, token))
}

fn open_browser(url: &str) -> Result<()> {
    #[cfg(target_os = "macos")]
    let status = std::process::Command::new("open").arg(url).status();
    #[cfg(target_os = "linux")]
    let status = std::process::Command::new("xdg-open").arg(url).status();
    #[cfg(target_os = "windows")]
    let status = std::process::Command::new("cmd")
        .args(["/C", "start", "", url])
        .status();
    let status = status.context("launch browser")?;
    if !status.success() {
        bail!("browser command exited with status {status}");
    }
    Ok(())
}

fn print_sync_guidance(running: bool) {
    println!("Team queries no longer trigger sync. Run `recall team sync` to sync now.");
    if !running {
        let command = if daemon::service::managed() {
            "recall services start team"
        } else {
            "recall team daemon install"
        };
        println!("For automatic sync, run `{command}`.");
    }
}

fn run_command(cmd: Command) -> Result<()> {
    match cmd {
        #[cfg(team_distribution)]
        Command::License => {
            use std::io::Write;

            let mut output = std::io::stdout().lock();
            output.write_all(include_bytes!("../../../distribution/LICENSE.txt"))?;
            output.write_all(b"\n")?;
            output.write_all(include_bytes!(env!("TEAM_NOTICES")))?;
        }
        Command::Login {
            server,
            invite,
            token,
        } => {
            let server_url = server.trim_end_matches('/').to_string();
            let (bearer, cfg) = if let Some(code) = invite {
                let res = activate_invite(&server_url, &code)?;
                let cfg = TeamClientConfig {
                    server_url: server_url.clone(),
                    user_id: res.user_id,
                    email: res.email,
                    tenant_name: res.tenant_name,
                    excluded_remotes: res.excluded_remotes,
                    pii_patterns: res.pii_patterns,
                    enabled_projects: BTreeMap::new(),
                };
                (res.token, cfg)
            } else if let Some(tok) = token {
                let me = fetch_me(&server_url, &tok)?;
                let cfg = TeamClientConfig {
                    server_url: server_url.clone(),
                    user_id: me.user_id,
                    email: me.email,
                    tenant_name: me.tenant_name,
                    excluded_remotes: me.excluded_remotes,
                    pii_patterns: me.pii_patterns,
                    enabled_projects: BTreeMap::new(),
                };
                (tok, cfg)
            } else {
                bail!("Pass either --invite <invite-code> or --token <api-token>.");
            };
            let _writer = config::acquire_sync_lock()?;
            let _config = config::acquire_config_lock()?;
            store_token(&server_url, &bearer)?;
            save_config(&cfg)?;
            drop(_config);
            println!(
                "Logged in to {} ({}) as {}",
                cfg.tenant_name, cfg.server_url, cfg.email
            );
        }
        Command::Logout => {
            let _writer = config::acquire_sync_lock()?;
            let _config = config::acquire_config_lock()?;
            if let Some(cfg) = load_config()? {
                delete_token(&cfg.server_url)?;
            }
            remove_config()?;
            drop(_config);
            println!("logged out");
        }
        Command::Status { format } => {
            let configured = load_config()?;
            let has_token = match configured.as_ref() {
                Some(cfg) => load_token(&cfg.server_url)?.is_some(),
                None => false,
            };
            let withdrawals = retractions::status(configured.as_ref().filter(|_| has_token))?;
            let Some(cfg) = configured else {
                if format == "json" {
                    println!(
                        "{}",
                        serde_json::json!({"configured":false, "retractions":withdrawals})
                    );
                } else {
                    println!("not configured");
                    withdrawals.print();
                }
                return Ok(());
            };
            if format == "json" {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "configured": true,
                        "retractions": withdrawals,
                        "authenticated": has_token,
                        "server_url": cfg.server_url,
                        "tenant_name": cfg.tenant_name,
                        "email": cfg.email,
                        "excluded_remotes": cfg.excluded_remotes,
                        "enabled_projects": cfg.enabled_projects.len(),
                    }))?
                );
            } else {
                let running = is_daemon_running()?;
                let daemon_line = if running { "running" } else { "stopped" };
                println!(
                    "Tenant: {} ({})\nUser: {}\nEnabled projects: {}\nExcluded remotes: {}\nBackground daemon: {}\nWeb UI: run `recall team web` to open in your browser",
                    cfg.tenant_name,
                    cfg.server_url,
                    cfg.email,
                    cfg.enabled_projects.len(),
                    cfg.excluded_remotes.join(", "),
                    daemon_line,
                );
                withdrawals.print();
                print!("{}", daemon::project_status(&cfg));
                print_sync_guidance(running);
            }
        }
        Command::Projects { format } => {
            let _writer = config::acquire_sync_lock()?;
            let (cfg, token) = require_auth()?;
            let me = fetch_me(&cfg.server_url, &token)?;
            let _config = config::acquire_config_lock()?;
            let mut cfg = load_config()?.context("Team account is no longer configured")?;
            cfg.excluded_remotes = me.excluded_remotes;
            cfg.pii_patterns = me.pii_patterns;
            save_config(&cfg)?;
            drop(_config);
            if format == "json" {
                println!("{}", serde_json::to_string_pretty(&me.projects)?);
            } else if me.projects.is_empty() {
                println!(
                    "No enabled repositories yet. Run `recall team enable` inside a Git repository to start syncing."
                );
            } else {
                for p in &me.projects {
                    let enabled = cfg.enabled_projects.contains_key(&p.canonical_remote);
                    println!(
                        "{}  role={}  visibility={}  enabled={}",
                        p.canonical_remote,
                        p.effective_role.as_str(),
                        p.visibility.as_str(),
                        enabled
                    );
                }
            }
        }
        Command::Enable {
            project,
            remote,
            alias,
            visibility,
            no_initial_sync,
        } => {
            let _writer = config::acquire_sync_lock()?;
            let (mut cfg, token) = require_auth()?;
            let dir = match project {
                Some(p) => Some(p),
                None if remote.is_none() => Some(std::env::current_dir().context("current dir")?),
                None => None,
            };
            let raw_remote = match remote {
                Some(r) => r.trim().to_string(),
                None => raw_repo_remote(dir.as_deref().unwrap())?,
            };
            let repo_remote = normalize_remote(&raw_remote);
            if repo_remote.is_empty() {
                bail!("repository remote is empty");
            }
            let vis = match visibility {
                Some(v) => {
                    Some(Visibility::parse(&v).ok_or_else(|| anyhow!("invalid visibility: {v}"))?)
                }
                None => None,
            };
            let resp = enable_project(
                &mut cfg,
                &token,
                &EnableProjectRequest {
                    repo_remote,
                    aliases: alias,
                    visibility: vis,
                },
            )?;
            let _config = config::acquire_config_lock()?;
            let mut current = load_config()?.context("Team account is no longer configured")?;
            let key = resp.project.canonical_remote.clone();
            if cfg.enabled_projects.contains_key(&key)
                && !current.enabled_projects.contains_key(&key)
            {
                bail!("Team project access changed while enabling {key}. Run enable again.");
            }
            current.excluded_remotes = resp.excluded_remotes;
            current.pii_patterns = resp.pii_patterns;
            let repo_path = dir.map(|d| d.to_string_lossy().into_owned());
            current
                .enabled_projects
                .entry(key.clone())
                .and_modify(|e| {
                    if repo_path.is_some() {
                        e.repo_path = repo_path.clone();
                    }
                    e.remote_selector = Some(raw_remote.clone());
                })
                .or_insert(EnabledProjectState {
                    project_id: resp.project.project_id,
                    canonical_remote: key.clone(),
                    repo_path,
                    remote_selector: Some(raw_remote),
                    last_cursor: 0,
                    last_synced_at_ms: None,
                });
            save_config(&current)?;
            drop(_config);
            drop(_writer);
            println!("Enabled team sync for {key}");
            if !no_initial_sync {
                retractions::retry()?.print();
                let Some(report) = sync_project(&current, &token, &key, true, SyncTrigger::Manual)?
                else {
                    return Ok(());
                };
                println!(
                    "Synced {}: exported={} accepted={} cursor={}",
                    report.repo_remote, report.exported, report.accepted, report.new_cursor
                );
            }
            print_sync_guidance(is_daemon_running()?);
            println!("Open the team Web UI with `recall team web`.");
        }
        Command::Disable { project, remote } => {
            let _writer = config::acquire_sync_lock()?;
            let key = match remote {
                Some(r) => normalize_remote(&r),
                None => {
                    let dir = match project {
                        Some(p) => p,
                        None => std::env::current_dir().context("current dir")?,
                    };
                    detect_repo_remote(&dir)?
                }
            };
            let _config = config::acquire_config_lock()?;
            let (mut cfg, _) = require_auth()?;
            cfg.enabled_projects.remove(&key);
            save_config(&cfg)?;
            drop(_config);
            println!("Disabled local team sync for {key}");
        }
        Command::Sync {
            project,
            quiet,
            skip_local_sync,
        } => {
            let (cfg, token) = require_auth()?;
            let summary = retractions::retry()?;
            if !quiet {
                summary.print();
            }
            sync::manual(&cfg, &token, project, quiet, skip_local_sync)?;
        }
        Command::Web { no_open, print_url } => {
            let writer = config::acquire_sync_lock()?;
            let (mut cfg, token) = require_auth()?;
            let ticket = create_web_ticket(&mut cfg, &token)?;
            drop(writer);
            let full_url = if ticket.login_url.starts_with('/') {
                format!(
                    "{}{}",
                    cfg.server_url.trim_end_matches('/'),
                    ticket.login_url
                )
            } else {
                ticket.login_url
            };
            if print_url {
                println!("{full_url}");
            } else if no_open {
                println!("Single-use sign-in link (valid for 60 seconds): {full_url}");
            } else if let Err(err) = open_browser(&full_url) {
                eprintln!("warning: could not open browser ({err})");
                println!("Open this single-use sign-in link (valid for 60 seconds): {full_url}");
            } else {
                println!("Opened Recall Team Web UI in your browser.");
            }
        }
        Command::Daemon(DaemonCmd::Run {
            interval_secs,
            once,
            #[cfg(windows)]
            scheduled,
            #[cfg(windows)]
            supervise,
        }) => {
            #[cfg(windows)]
            if let Some(settings) = scheduled {
                return daemon::windows::run(interval_secs, &settings, supervise);
            }
            run_daemon(interval_secs, once)?;
        }
        Command::Daemon(DaemonCmd::Install {
            interval_secs,
            dry_run,
        }) => {
            if daemon::service::managed() {
                return daemon::service::install(interval_secs, dry_run);
            }
            let path = install_daemon(
                interval_secs.unwrap_or(DEFAULT_DAEMON_INTERVAL_SECS),
                dry_run,
            )?;
            if !dry_run {
                #[cfg(windows)]
                println!("Installed daemon task {}", path.display());
                #[cfg(not(windows))]
                println!("Installed daemon unit at {}", path.display());
            }
        }
        Command::Daemon(DaemonCmd::Uninstall) => {
            if daemon::service::managed() {
                return daemon::service::uninstall();
            }
            let removed = uninstall_daemon()?;
            println!("removed={removed}");
        }
        Command::Daemon(DaemonCmd::Status) => {
            if daemon::service::managed() {
                daemon::service::control("info")?;
                if let Some(cfg) = load_config()? {
                    print!("{}", daemon::project_status(&cfg));
                }
                return Ok(());
            }
            println!("{}", daemon_status()?);
        }
    }
    Ok(())
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    if cli.manifest {
        return result(daemon::service::conflict().map(|conflict| {
            println!(
                "{}",
                serde_json::to_string(&manifest(conflict)).expect("manifest serializes")
            );
        }));
    }
    if let Some(args) = cli.service {
        return result(daemon::service::run(&args[0], &args[1]));
    }
    if cli.query {
        return result(run_query(std::io::stdin(), std::io::stdout()));
    }
    match cli.command {
        Some(cmd) => result(run_command(cmd)),
        None => {
            eprintln!("no command given; run `recall-team --help`");
            ExitCode::from(2)
        }
    }
}

fn result(outcome: Result<()>) -> ExitCode {
    match outcome {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err:#}");
            ExitCode::from(1)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn manifest_matches_contract() {
        let json = serde_json::to_string(&manifest(false)).unwrap();
        assert_eq!(
            json,
            format!(
                r#"{{"name":"team","version":"{}","protocol":2,"min_recall":"1.2.0","service_version":1}}"#,
                env!("CARGO_PKG_VERSION")
            )
        );
    }
}
