mod page;
mod progress;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{Context, Result, bail};
use regex::{NoExpand, Regex};
use serde::Deserialize;
use team_proto::api::{IngestEventPayload, IngestSessionPayload, PiiPatternRule};
use team_proto::federation::TeamMessage;
use team_proto::remote::normalize_remote;

use crate::config::{
    TeamClientConfig, acquire_sync_lock, load_config, now_ms, update_project_sync_cursor,
};
const RECALL_EXE_NAME: &str = if cfg!(windows) {
    "recall.exe"
} else {
    "recall"
};

#[cfg(unix)]
fn is_executable_file(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;

    path.metadata()
        .map(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
        .unwrap_or(false)
}

#[cfg(not(unix))]
fn is_executable_file(path: &Path) -> bool {
    path.is_file()
}

fn find_in_path(name: &str) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join(name);
        if is_executable_file(&candidate) {
            return Some(candidate);
        }
    }
    None
}

pub fn effective_home_dir() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .or_else(dirs::home_dir)
}

pub fn resolve_recall_bin_path() -> Option<PathBuf> {
    if let Ok(raw) = std::env::var("RECALL_BIN") {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            let candidate = PathBuf::from(trimmed);
            if candidate.components().count() > 1 || candidate.is_absolute() {
                if candidate.is_absolute() {
                    return Some(candidate);
                }
                if let Ok(cwd) = std::env::current_dir() {
                    return Some(cwd.join(candidate));
                }
                return Some(candidate);
            }
            if let Some(found) = find_in_path(trimmed) {
                return Some(found);
            }
        }
    }
    if let Some(found) = find_in_path(RECALL_EXE_NAME) {
        return Some(found);
    }
    if let Some(home) = effective_home_dir() {
        let cargo_bin = home.join(".cargo").join("bin").join(RECALL_EXE_NAME);
        if is_executable_file(&cargo_bin) {
            return Some(cargo_bin);
        }
    }
    for dir in ["/opt/homebrew/bin", "/usr/local/bin", "/usr/bin"] {
        let candidate = Path::new(dir).join(RECALL_EXE_NAME);
        if is_executable_file(&candidate) {
            return Some(candidate);
        }
    }
    None
}

pub fn recall_bin() -> String {
    if let Ok(bin) = std::env::var("RECALL_BIN")
        && !bin.trim().is_empty()
    {
        return bin;
    }
    resolve_recall_bin_path()
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_else(|| "recall".to_string())
}

pub(crate) fn map_recall_spawn_error(err: std::io::Error, action: &str) -> anyhow::Error {
    if err.kind() == std::io::ErrorKind::NotFound {
        return anyhow::anyhow!(
            "The `recall` command was not found in PATH. Install Recall Core or set RECALL_BIN to its full path."
        );
    }
    anyhow::Error::new(err).context(action.to_string())
}

pub fn raw_repo_remote(dir: &Path) -> Result<String> {
    let out = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(["config", "--get", "remote.origin.url"])
        .output()
        .with_context(|| format!("run git in {}", dir.display()))?;
    if !out.status.success() {
        bail!(
            "Git remote origin was not found in {}. Run this command inside a Git repository or pass --remote <url>.",
            dir.display()
        );
    }
    let raw = String::from_utf8(out.stdout)
        .context("decode git remote")?
        .trim()
        .to_string();
    if raw.is_empty() {
        bail!("git remote.origin.url is empty");
    }
    Ok(raw)
}

pub fn detect_repo_remote(dir: &Path) -> Result<String> {
    let raw = raw_repo_remote(dir)?;
    let norm = normalize_remote(&raw);
    if norm.is_empty() {
        bail!("git remote.origin.url is empty");
    }
    Ok(norm)
}

#[derive(Debug, Deserialize)]
struct RawSession {
    id: String,
    source: String,
    source_id: String,
    title: String,
    #[serde(default)]
    summary: Option<String>,
    #[serde(default)]
    repo_remote: Option<String>,
    started_at: i64,
    #[serde(default)]
    updated_at: Option<i64>,
    #[serde(default)]
    git_branch: Option<String>,
    #[serde(default)]
    head_commit: Option<String>,
    #[serde(default)]
    local_only: bool,
}

#[derive(Debug, Deserialize)]
struct RawEvent {
    #[serde(rename = "event_seq")]
    seq: u32,
    kind: String,
    #[serde(default)]
    target: Option<String>,
    files: Vec<RawFileEvidence>,
}

#[derive(Debug, Deserialize)]
struct RawFileEvidence {
    path: String,
}

pub struct CompiledPiiRules {
    rules: Vec<(String, Regex)>,
}

impl CompiledPiiRules {
    pub fn compile(patterns: &[PiiPatternRule]) -> Result<Self> {
        let mut rules = Vec::with_capacity(patterns.len());
        for rule in patterns {
            let re = Regex::new(&rule.regex)
                .with_context(|| format!("invalid tenant PII regex for {}", rule.name))?;
            rules.push((rule.name.clone(), re));
        }
        Ok(Self { rules })
    }

    pub fn redact(&self, input: &str) -> String {
        let mut out = input.to_string();
        for (name, re) in &self.rules {
            let replacement = format!("[REDACTED:{name}]");
            out = re
                .replace_all(&out, NoExpand(replacement.as_str()))
                .into_owned();
        }
        out
    }
}

pub struct SyncReport {
    pub repo_remote: String,
    pub exported: usize,
    pub accepted: usize,
    pub skipped_retracted: usize,
    pub new_cursor: String,
}

fn payload(
    sess: RawSession,
    messages: Vec<TeamMessage>,
    events: Vec<RawEvent>,
    expected_remote: &str,
    pii: &CompiledPiiRules,
) -> IngestSessionPayload {
    let messages = messages
        .into_iter()
        .map(|mut m| {
            m.content = pii.redact(&m.content);
            m
        })
        .collect();
    let events = events
        .into_iter()
        .map(|ev| IngestEventPayload {
            seq: ev.seq,
            kind: ev.kind,
            target: ev.target.map(|t| pii.redact(&t)),
            files: ev.files.into_iter().map(|f| pii.redact(&f.path)).collect(),
        })
        .collect();
    IngestSessionPayload {
        session_id: sess.id,
        source: sess.source,
        source_id: sess.source_id,
        title: pii.redact(&sess.title),
        summary: sess.summary.map(|s| pii.redact(&s)),
        repo_remote: Some(expected_remote.to_string()),
        started_at: sess.started_at,
        updated_at: sess.updated_at,
        git_branch: sess.git_branch.map(|b| pii.redact(&b)),
        head_commit: sess.head_commit,
        local_only: sess.local_only,
        is_merged_pr: false,
        outcome_badge: None,
        web_url: None,
        messages,
        events,
    }
}

pub enum SyncTrigger<'a> {
    Manual,
    Daemon(&'a dyn Fn() -> Result<bool>),
}

pub(crate) fn checkout(state: &crate::config::EnabledProjectState) -> Option<&Path> {
    state
        .repo_path
        .as_deref()
        .map(Path::new)
        .filter(|p| p.is_dir() && p.join(".git").exists())
}

pub(crate) fn manual(
    cfg: &TeamClientConfig,
    token: &str,
    project: Option<String>,
    quiet: bool,
    skip_local_sync: bool,
) -> Result<()> {
    let targets: Vec<String> = if let Some(filter) = project {
        let path = PathBuf::from(&filter);
        let key = if path.is_dir() {
            detect_repo_remote(&path)?
        } else {
            normalize_remote(&filter)
        };
        vec![key]
    } else {
        cfg.enabled_projects.keys().cloned().collect()
    };
    let mut failed = 0;
    for key in targets {
        let report = match sync_project(cfg, token, &key, !skip_local_sync, SyncTrigger::Manual) {
            Ok(Some(report)) => report,
            Ok(None) => continue,
            Err(e) => {
                failed += 1;
                eprintln!("Team sync failed for {key}. {e:#}");
                continue;
            }
        };
        if !quiet {
            println!(
                "Synced {}: exported={} accepted={} skipped={} cursor={}",
                report.repo_remote,
                report.exported,
                report.accepted,
                report.skipped_retracted,
                report.new_cursor
            );
        }
    }
    if failed != 0 {
        bail!("Team sync failed for {failed} project(s).");
    }
    Ok(())
}

pub fn sync_project(
    cfg: &TeamClientConfig,
    token: &str,
    project_key: &str,
    run_local_sync: bool,
    trigger: SyncTrigger<'_>,
) -> Result<Option<SyncReport>> {
    let _sync_lock = acquire_sync_lock()?;
    let previous = cfg
        .enabled_projects
        .get(project_key)
        .ok_or_else(|| anyhow::anyhow!("project {project_key} is not enabled locally"))?;
    let Some(mut current) = load_config()? else {
        return Ok(None);
    };
    let Some(state) = current.enabled_projects.get(project_key).cloned() else {
        return Ok(None);
    };
    if current.server_url != cfg.server_url
        || current.user_id != cfg.user_id
        || state.project_id != previous.project_id
    {
        bail!("The account or project changed while sync waited. Run sync again.");
    }
    let cfg = &mut current;
    if let SyncTrigger::Daemon(stopped) = trigger
        && stopped()?
    {
        return Ok(None);
    }
    let bin = recall_bin();
    let checkout_dir = checkout(&state);
    let remote = crate::daemon::wait::remote_selector(
        state
            .remote_selector
            .as_deref()
            .unwrap_or(&state.canonical_remote),
    )
    .context("Invalid project remote.")?;
    let project_arg = if checkout_dir.is_some() { "." } else { &remote };

    let core_command = || {
        let mut command = Command::new(&bin);
        #[cfg(windows)]
        if matches!(trigger, SyncTrigger::Daemon(_)) {
            use std::os::windows::process::CommandExt;
            command.creation_flags(windows_sys::Win32::System::Threading::CREATE_NO_WINDOW);
        }
        if let Some(dir) = checkout_dir {
            command.current_dir(dir);
        }
        command
    };
    if run_local_sync {
        let mut cmd = core_command();
        cmd.args(["sync", "--project", project_arg]);
        let status = cmd
            .status()
            .map_err(|err| map_recall_spawn_error(err, &format!("run `{bin} sync`")))?;
        if !status.success() {
            bail!("`{bin} sync` exited with status {status}");
        }
    }

    let report = progress::sync(cfg, token, &state, core_command, &trigger)?;
    update_project_sync_cursor(project_key, state.last_cursor, now_ms())?;
    Ok(Some(report))
}

#[cfg(test)]
#[path = "sync_pii_tests.rs"]
mod tests;
