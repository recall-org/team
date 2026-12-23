use std::collections::BTreeMap;
use std::fs;
use std::fs::{File, TryLockError};
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, anyhow, bail};
use serde::{Deserialize, Serialize};
use team_proto::api::PiiPatternRule;

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnabledProjectState {
    pub project_id: String,
    pub canonical_remote: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repo_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_selector: Option<String>,
    #[serde(default)]
    pub last_cursor: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_synced_at_ms: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TeamClientConfig {
    pub server_url: String,
    pub user_id: String,
    pub email: String,
    pub tenant_name: String,
    #[serde(default)]
    pub excluded_remotes: Vec<String>,
    #[serde(default)]
    pub pii_patterns: Vec<PiiPatternRule>,
    #[serde(default)]
    pub enabled_projects: BTreeMap<String, EnabledProjectState>,
}

#[derive(Debug, Serialize)]
struct TeamPolicyFile<'a> {
    excluded_remotes: &'a [String],
}

pub fn recall_config_dir() -> Result<PathBuf> {
    if let Ok(override_dir) = std::env::var("RECALL_TEAM_CONFIG_DIR")
        && !override_dir.trim().is_empty()
    {
        return Ok(PathBuf::from(override_dir));
    }
    let base = dirs::config_dir().ok_or_else(|| anyhow!("cannot determine config directory"))?;
    Ok(base.join("recall"))
}

pub fn team_config_path() -> Result<PathBuf> {
    Ok(recall_config_dir()?.join("team.json"))
}

pub fn load_config_in(dir: &Path) -> Result<Option<TeamClientConfig>> {
    let path = dir.join("team.json");
    if !path.exists() {
        return Ok(None);
    }
    let raw = fs::read_to_string(&path).with_context(|| format!("read {}", path.display()))?;
    let cfg: TeamClientConfig =
        serde_json::from_str(&raw).with_context(|| format!("parse {}", path.display()))?;
    Ok(Some(cfg))
}

pub fn load_config() -> Result<Option<TeamClientConfig>> {
    load_config_in(&recall_config_dir()?)
}

pub fn save_config_in(dir: &Path, cfg: &TeamClientConfig) -> Result<()> {
    fs::create_dir_all(dir).with_context(|| format!("create {}", dir.display()))?;
    let path = dir.join("team.json");
    let bytes = serde_json::to_vec_pretty(cfg)?;
    write_atomic_private(&path, &bytes)?;
    write_team_policy(dir, &cfg.excluded_remotes)?;
    Ok(())
}

pub fn save_config(cfg: &TeamClientConfig) -> Result<()> {
    save_config_in(&recall_config_dir()?, cfg)
}

pub fn remove_config() -> Result<()> {
    let path = team_config_path()?;
    if path.exists() {
        fs::remove_file(&path).with_context(|| format!("remove {}", path.display()))?;
    }
    Ok(())
}

pub fn write_team_policy(dir: &Path, excluded_remotes: &[String]) -> Result<()> {
    let path = dir.join("team-policy.json");
    let bytes = serde_json::to_vec_pretty(&TeamPolicyFile { excluded_remotes })?;
    write_atomic_private(&path, &bytes)?;
    Ok(())
}

pub fn write_atomic_private(path: &Path, bytes: &[u8]) -> Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| anyhow!("path has no parent: {}", path.display()))?;
    fs::create_dir_all(parent).with_context(|| format!("create {}", parent.display()))?;
    let name = path.file_name().and_then(|s| s.to_str()).unwrap_or("file");
    let pid = std::process::id();
    for _ in 0..32 {
        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let ns = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let tmp = parent.join(format!(".{name}.tmp.{pid}.{ns}.{seq}"));
        let mut opts = fs::OpenOptions::new();
        opts.create_new(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        match opts.open(&tmp) {
            Ok(mut file) => {
                if let Err(err) = file.write_all(bytes).and_then(|()| file.sync_all()) {
                    let _ = fs::remove_file(&tmp);
                    return Err(err).with_context(|| format!("write {}", tmp.display()));
                }
                if let Err(err) = fs::rename(&tmp, path) {
                    let _ = fs::remove_file(&tmp);
                    return Err(err).with_context(|| format!("rename to {}", path.display()));
                }
                return Ok(());
            }
            Err(err) if err.kind() == ErrorKind::AlreadyExists => continue,
            Err(err) => return Err(err).with_context(|| format!("create {}", tmp.display())),
        }
    }
    bail!("exhausted temp file attempts for {}", path.display());
}

const DEFAULT_SYNC_LOCK_WAIT: Duration = Duration::from_secs(30);
const SYNC_LOCK_POLL_INTERVAL: Duration = Duration::from_millis(50);

pub fn try_lock(path: &Path) -> Result<Option<File>> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut options = File::options();
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let file = options
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(path)
        .with_context(|| format!("open {}", path.display()))?;
    match file.try_lock() {
        Ok(()) => Ok(Some(file)),
        Err(TryLockError::WouldBlock) => Ok(None),
        Err(TryLockError::Error(e)) => Err(e).with_context(|| format!("lock {}", path.display())),
    }
}

pub fn acquire_sync_lock() -> Result<File> {
    acquire_sync_lock_in(&recall_config_dir()?, DEFAULT_SYNC_LOCK_WAIT)
}

fn acquire_sync_lock_in(dir: &Path, timeout: Duration) -> Result<File> {
    wait_for_lock(dir.join("team-writer.lock"), timeout)
}

pub fn acquire_config_lock() -> Result<File> {
    wait_for_lock(
        recall_config_dir()?.join("team-config.lock"),
        DEFAULT_SYNC_LOCK_WAIT,
    )
}

pub fn acquire_revocation_lock() -> Result<File> {
    wait_for_lock(
        recall_config_dir()?.join("team-config.lock"),
        Duration::from_millis(150),
    )
}

fn wait_for_lock(path: PathBuf, timeout: Duration) -> Result<File> {
    let deadline = Instant::now() + timeout;
    loop {
        if let Some(lock) = try_lock(&path)? {
            return Ok(lock);
        }
        if Instant::now() >= deadline {
            bail!("timed out waiting for sync lock {}", path.display());
        }
        std::thread::sleep(SYNC_LOCK_POLL_INTERVAL);
    }
}

pub fn update_project_sync_cursor_in(
    dir: &Path,
    project_key: &str,
    new_cursor: i64,
    synced_at_ms: i64,
) -> Result<bool> {
    let Some(mut disk_cfg) = load_config_in(dir)? else {
        return Ok(false);
    };
    let Some(entry) = disk_cfg.enabled_projects.get_mut(project_key) else {
        return Ok(false);
    };
    entry.last_cursor = entry.last_cursor.max(new_cursor);
    entry.last_synced_at_ms = Some(synced_at_ms);
    save_config_in(dir, &disk_cfg)?;
    Ok(true)
}

pub fn update_project_sync_cursor(
    project_key: &str,
    new_cursor: i64,
    synced_at_ms: i64,
) -> Result<bool> {
    let _config = acquire_config_lock()?;
    update_project_sync_cursor_in(&recall_config_dir()?, project_key, new_cursor, synced_at_ms)
}

pub fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_project(id: &str, remote: &str, cursor: i64) -> EnabledProjectState {
        EnabledProjectState {
            project_id: id.to_string(),
            canonical_remote: remote.to_string(),
            repo_path: None,
            remote_selector: None,
            last_cursor: cursor,
            last_synced_at_ms: None,
        }
    }

    fn sample_config() -> TeamClientConfig {
        let mut enabled_projects = BTreeMap::new();
        enabled_projects.insert(
            "github.com/acme/repo-a".to_string(),
            sample_project("p1", "github.com/acme/repo-a", 10),
        );
        enabled_projects.insert(
            "github.com/acme/repo-c".to_string(),
            sample_project("p3", "github.com/acme/repo-c", 5),
        );
        TeamClientConfig {
            server_url: "http://127.0.0.1:8080".to_string(),
            user_id: "u1".to_string(),
            email: "dev@acme.io".to_string(),
            tenant_name: "Acme".to_string(),
            excluded_remotes: vec!["github.com/acme".to_string()],
            pii_patterns: Vec::new(),
            enabled_projects,
        }
    }

    #[test]
    fn update_project_sync_cursor_preserves_concurrent_enable_and_disable() {
        let dir = tempfile::tempdir().unwrap();
        let initial = sample_config();
        save_config_in(dir.path(), &initial).unwrap();

        let mut concurrent = load_config_in(dir.path()).unwrap().unwrap();
        concurrent.enabled_projects.insert(
            "github.com/acme/repo-b".to_string(),
            sample_project("p2", "github.com/acme/repo-b", 0),
        );
        concurrent.enabled_projects.remove("github.com/acme/repo-c");
        save_config_in(dir.path(), &concurrent).unwrap();

        let updated =
            update_project_sync_cursor_in(dir.path(), "github.com/acme/repo-a", 42, 123_456)
                .unwrap();
        assert!(updated);

        let reloaded = load_config_in(dir.path()).unwrap().unwrap();
        let repo_a = reloaded
            .enabled_projects
            .get("github.com/acme/repo-a")
            .unwrap();
        assert_eq!(repo_a.last_cursor, 42);
        assert_eq!(repo_a.last_synced_at_ms, Some(123_456));
        assert!(
            reloaded
                .enabled_projects
                .contains_key("github.com/acme/repo-b")
        );
        assert!(
            !reloaded
                .enabled_projects
                .contains_key("github.com/acme/repo-c")
        );

        let skipped =
            update_project_sync_cursor_in(dir.path(), "github.com/acme/repo-c", 99, 200_000)
                .unwrap();
        assert!(!skipped);
        let reloaded_after = load_config_in(dir.path()).unwrap().unwrap();
        assert!(
            !reloaded_after
                .enabled_projects
                .contains_key("github.com/acme/repo-c")
        );
    }

    #[test]
    fn sync_lock_blocks_concurrent_holder_until_release() {
        let dir = tempfile::tempdir().unwrap();
        let guard = acquire_sync_lock_in(dir.path(), Duration::from_millis(200)).unwrap();
        let err = acquire_sync_lock_in(dir.path(), Duration::from_millis(120)).unwrap_err();
        assert!(err.to_string().contains("timed out waiting for sync lock"));
        drop(guard);

        let guard2 = acquire_sync_lock_in(dir.path(), Duration::from_millis(200)).unwrap();
        drop(guard2);
    }
}
