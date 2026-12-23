use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::thread;
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};

use crate::config::{load_config, recall_config_dir, try_lock};
use crate::keychain::load_token;
use crate::sync::{effective_home_dir, resolve_recall_bin_path, sync_project};

const LAUNCHD_LABEL: &str = "io.recall.team.daemon";

pub(crate) mod service;
pub(crate) mod wait;
#[cfg(windows)]
pub(crate) mod windows;

fn daemon_lock() -> Result<Option<fs::File>> {
    try_lock(&recall_config_dir()?.join("team-daemon.lock"))
}

pub fn is_daemon_running() -> Result<bool> {
    Ok(daemon_lock()?.is_none())
}

pub fn run_daemon(interval_secs: u64, once: bool) -> Result<()> {
    let _guard = daemon_lock()?.context("recall-team daemon is already running")?;
    run_until_stopped(interval_secs, once, || Ok(false))
}

fn run_until_stopped(
    interval_secs: u64,
    once: bool,
    stopped: impl Fn() -> Result<bool>,
) -> Result<()> {
    let delay = Duration::from_secs(interval_secs.max(5));
    while !stopped()? {
        let mut watch = None;
        if let Some(initial) = load_config()? {
            retry_retractions();
            if !once {
                watch = wait::Watch::start(&initial, &stopped)?;
            }
            for key in initial.enabled_projects.keys() {
                if stopped()? {
                    return Ok(());
                }
                sync_enabled(key, true, &stopped)?;
            }
        }
        if once {
            break;
        }
        let start = std::time::Instant::now();
        while start.elapsed() < delay && !stopped()? {
            let remaining = delay.saturating_sub(start.elapsed());
            let Some(active) = &mut watch else {
                thread::sleep(remaining.min(Duration::from_millis(500)));
                continue;
            };
            let Some(keys) = active.next(remaining, &stopped)? else {
                watch = None;
                continue;
            };
            if !keys.is_empty() && !stopped()? {
                retry_retractions();
            }
            for key in keys {
                if start.elapsed() >= delay || stopped()? {
                    break;
                }
                sync_enabled(&key, false, &stopped)?;
            }
        }
    }
    Ok(())
}

fn retry_retractions() {
    if let Err(err) = crate::retractions::retry() {
        eprintln!("recall-team daemon retraction warning: {err:#}");
    }
}

fn sync_enabled(key: &str, scan: bool, stopped: &impl Fn() -> Result<bool>) -> Result<()> {
    if let Some(cfg) = load_config()?
        && cfg.enabled_projects.contains_key(key)
        && let Some(token) = load_token(&cfg.server_url)?
        && let Err(err) = sync_project(
            &cfg,
            &token,
            key,
            scan,
            crate::sync::SyncTrigger::Daemon(stopped),
        )
    {
        eprintln!("recall-team daemon sync warning ({key}): {err:#}");
    }
    Ok(())
}

fn service_directory_override() -> Option<PathBuf> {
    std::env::var_os("RECALL_TEAM_SERVICE_DIR")
        .filter(|dir| !dir.to_string_lossy().trim().is_empty())
        .map(PathBuf::from)
}

fn service_unit_path() -> Result<PathBuf> {
    if let Some(dir) = service_directory_override() {
        let filename = if cfg!(target_os = "macos") {
            format!("{LAUNCHD_LABEL}.plist")
        } else {
            "recall-team.service".to_string()
        };
        return Ok(dir.join(filename));
    }
    let home = dirs::home_dir().ok_or_else(|| anyhow!("cannot determine home directory"))?;
    if cfg!(target_os = "macos") {
        Ok(home
            .join("Library")
            .join("LaunchAgents")
            .join(format!("{LAUNCHD_LABEL}.plist")))
    } else {
        Ok(home
            .join(".config")
            .join("systemd")
            .join("user")
            .join("recall-team.service"))
    }
}

fn escape_xml(input: &str) -> Result<String> {
    if !input.chars().all(|c| {
        matches!(c, '\t' | '\n' | '\r') || (c >= ' ' && c != '\u{fffe}' && c != '\u{ffff}')
    }) {
        bail!("LaunchAgent value contains a character unsupported by XML");
    }
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            '\r' => out.push_str("&#13;"),
            _ => out.push(ch),
        }
    }
    Ok(out)
}

fn ensure_systemd_safe(input: &str) -> Result<()> {
    if !input.chars().all(|c| c >= ' ' && c != '\u{7f}') {
        bail!("systemd unit value contains an unsupported control character");
    }
    Ok(())
}

fn escape_systemd_arg(input: &str) -> Result<String> {
    ensure_systemd_safe(input)?;
    let mut out = String::with_capacity(input.len() + 2);
    out.push('"');
    for ch in input.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '%' => out.push_str("%%"),
            '$' => out.push_str("$$"),
            _ => out.push(ch),
        }
    }
    out.push('"');
    Ok(out)
}

fn escape_systemd_env(name: &str, value: &str) -> Result<String> {
    ensure_systemd_safe(name)?;
    ensure_systemd_safe(value)?;
    let mut out = String::with_capacity(name.len() + value.len() + 4);
    out.push('"');
    out.push_str(name);
    out.push('=');
    for ch in value.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '%' => out.push_str("%%"),
            _ => out.push(ch),
        }
    }
    out.push('"');
    Ok(out)
}

fn build_service_path(recall_bin: Option<&Path>, home: Option<&Path>) -> String {
    let mut dirs: Vec<String> = Vec::new();
    let mut push_unique = |entry: String| {
        if !entry.is_empty() && !dirs.iter().any(|existing| existing == &entry) {
            dirs.push(entry);
        }
    };
    if let Some(parent) = recall_bin.and_then(Path::parent)
        && let Some(text) = parent.to_str()
    {
        push_unique(text.to_string());
    }
    if let Some(home_dir) = home {
        let cargo_bin = home_dir.join(".cargo").join("bin");
        if let Some(text) = cargo_bin.to_str() {
            push_unique(text.to_string());
        }
    }
    for base in [
        "/opt/homebrew/bin",
        "/usr/local/bin",
        "/usr/bin",
        "/bin",
        "/usr/sbin",
        "/sbin",
    ] {
        push_unique(base.to_string());
    }
    dirs.join(":")
}

fn normalize_env_path(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let path = PathBuf::from(trimmed);
    let resolved = if path.is_absolute() {
        path
    } else {
        std::env::current_dir().ok()?.join(path)
    };
    resolved.to_str().map(str::to_string)
}

fn service_environment() -> BTreeMap<&'static str, String> {
    let home = effective_home_dir();
    let recall_bin = resolve_recall_bin_path();
    let mut env = BTreeMap::new();
    if let Some(home_dir) = home.as_deref()
        && let Some(text) = home_dir.to_str()
    {
        env.insert("HOME", text.to_string());
    }
    env.insert(
        "PATH",
        build_service_path(recall_bin.as_deref(), home.as_deref()),
    );
    if let Some(bin) = recall_bin.as_deref()
        && bin.is_absolute()
        && let Some(text) = bin.to_str()
    {
        env.insert("RECALL_BIN", text.to_string());
    }
    if let Ok(ca_raw) = std::env::var(crate::tls::CA_CERT_ENV)
        && let Some(abs) = normalize_env_path(&ca_raw)
    {
        env.insert(crate::tls::CA_CERT_ENV, abs);
    }
    #[cfg(all(unix, not(target_vendor = "apple")))]
    for key in ["SSL_CERT_FILE", "SSL_CERT_DIR"] {
        if let Ok(val) = std::env::var(key)
            && let Some(abs) = normalize_env_path(&val)
        {
            env.insert(key, abs);
        }
    }
    env
}

pub fn render_service_unit_with_env(
    exe: &Path,
    interval_secs: u64,
    env: &BTreeMap<&str, String>,
) -> Result<String> {
    let exe_str = exe.to_string_lossy();
    if cfg!(target_os = "macos") {
        let escaped = escape_xml(&exe_str)?;
        let mut env_block = String::new();
        if !env.is_empty() {
            env_block.push_str("  <key>EnvironmentVariables</key>\n  <dict>\n");
            for (k, v) in env {
                env_block.push_str(&format!(
                    "    <key>{}</key>\n    <string>{}</string>\n",
                    escape_xml(k)?,
                    escape_xml(v)?
                ));
            }
            env_block.push_str("  </dict>\n");
        }
        Ok(format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>{LAUNCHD_LABEL}</string>
  <key>ProgramArguments</key>
  <array>
    <string>{escaped}</string>
    <string>daemon</string>
    <string>run</string>
    <string>--interval-secs</string>
    <string>{interval_secs}</string>
  </array>
{env_block}  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <true/>
</dict>
</plist>
"#
        ))
    } else {
        let quoted = escape_systemd_arg(&exe_str)?;
        let mut env_lines = String::new();
        for (k, v) in env {
            env_lines.push_str(&format!("Environment={}\n", escape_systemd_env(k, v)?));
        }
        Ok(format!(
            "[Unit]\nDescription=Recall Team background sync daemon\n\n[Service]\n{env_lines}ExecStart={quoted} daemon run --interval-secs {interval_secs}\nRestart=on-failure\n\n[Install]\nWantedBy=default.target\n"
        ))
    }
}

pub fn render_service_unit(exe: &Path, interval_secs: u64) -> Result<String> {
    let env = service_environment();
    render_service_unit_with_env(exe, interval_secs, &env)
}

pub fn install_daemon(interval_secs: u64, dry_run: bool) -> Result<PathBuf> {
    let _guard = if dry_run {
        None
    } else {
        Some(service::legacy_install_lock()?)
    };
    #[cfg(windows)]
    if service_directory_override().is_none() {
        return windows::install(interval_secs, dry_run);
    }
    let exe = std::env::current_exe().context("resolve recall-team binary path")?;
    let unit_path = service_unit_path()?;
    let unit_body = render_service_unit(&exe, interval_secs)?;
    if dry_run {
        println!("{unit_body}");
        return Ok(unit_path);
    }
    if let Some(parent) = unit_path.parent() {
        fs::create_dir_all(parent)?;
    }
    let manage_launchd = cfg!(target_os = "macos") && service_directory_override().is_none();
    if manage_launchd && unit_path.exists() {
        let _ = Command::new("/bin/launchctl")
            .args(["unload", "-w", &unit_path.to_string_lossy()])
            .status();
        for _ in 0..40 {
            if !is_daemon_running()? {
                break;
            }
            thread::sleep(Duration::from_millis(50));
        }
    }
    fs::write(&unit_path, unit_body)?;
    if manage_launchd {
        let _ = Command::new("/bin/launchctl")
            .args(["load", "-w", &unit_path.to_string_lossy()])
            .status();
    }
    Ok(unit_path)
}

pub fn uninstall_daemon() -> Result<bool> {
    #[cfg(windows)]
    if service_directory_override().is_none() {
        return windows::uninstall();
    }
    let unit_path = service_unit_path()?;
    #[cfg(target_os = "linux")]
    if service_directory_override().is_none() {
        return service::remove_linux_unit(&unit_path);
    }
    if !unit_path.exists() {
        return Ok(false);
    }
    if cfg!(target_os = "macos") && service_directory_override().is_none() {
        let _ = Command::new("/bin/launchctl")
            .args(["unload", "-w", &unit_path.to_string_lossy()])
            .status();
    }
    fs::remove_file(&unit_path)?;
    Ok(true)
}

fn service_status() -> Result<String> {
    #[cfg(windows)]
    if service_directory_override().is_none() {
        return windows::status();
    }
    let unit = service_unit_path()?;
    Ok(format!(
        "installed={} unit={}",
        unit.exists(),
        unit.display()
    ))
}

pub fn daemon_status() -> Result<String> {
    let service = service_status()?;
    let mut status = format!("running={} {service}", is_daemon_running()?);
    if let Some(cfg) = load_config()?
        && !cfg.enabled_projects.is_empty()
    {
        status.push('\n');
        status.push_str(project_status(&cfg).trim_end());
    }
    Ok(status)
}

pub(crate) fn project_status(cfg: &crate::config::TeamClientConfig) -> String {
    let mut status = String::new();
    for (project, state) in &cfg.enabled_projects {
        let last = state
            .last_synced_at_ms
            .map_or_else(|| "never".to_string(), |ms| ms.to_string());
        status.push_str(&format!("project={project:?} last_synced_at_ms={last}\n"));
    }
    status
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn service_unit_escapes_special_path_characters() {
        assert_eq!(
            escape_xml("/opt/a&b/<r>").unwrap(),
            "/opt/a&amp;b/&lt;r&gt;"
        );
        assert_eq!(
            escape_systemd_arg(r#"/opt/a"b\c%d$e"#).unwrap(),
            r#""/opt/a\"b\\c%%d$$e""#
        );
        assert_eq!(
            escape_systemd_env("RECALL_BIN", r#"/opt/a"b\c%d"#).unwrap(),
            r#""RECALL_BIN=/opt/a\"b\\c%%d""#
        );
        let env = BTreeMap::from([("RECALL_BIN", "/opt/a&b/recall".to_string())]);
        let unit =
            render_service_unit_with_env(Path::new(r#"/opt/a&b/"recall-team""#), 15, &env).unwrap();
        assert!(!unit.contains(r#"/opt/a&b/"recall-team""#));
        assert!(unit.contains("RECALL_BIN"));
    }

    #[test]
    fn service_unit_embeds_normalized_ca_cert_path() {
        assert_eq!(normalize_env_path(""), None);
        assert_eq!(normalize_env_path("   "), None);
        assert_eq!(
            normalize_env_path(" /etc/ssl/corp.pem "),
            Some("/etc/ssl/corp.pem".to_string())
        );
        let rel = normalize_env_path("certs/corp.pem").unwrap();
        assert!(Path::new(&rel).is_absolute());
        assert!(rel.ends_with("certs/corp.pem"));

        let env = BTreeMap::from([(crate::tls::CA_CERT_ENV, "/etc/ssl/corp&ca.pem".to_string())]);
        let unit = render_service_unit_with_env(Path::new("/usr/local/bin/recall-team"), 15, &env)
            .unwrap();
        assert!(unit.contains(crate::tls::CA_CERT_ENV));
        if cfg!(target_os = "macos") {
            assert!(unit.contains("/etc/ssl/corp&amp;ca.pem"));
        } else {
            assert!(unit.contains("/etc/ssl/corp&ca.pem"));
        }
    }
}
