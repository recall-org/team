use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};

use super::{
    daemon_lock, is_daemon_running, run_until_stopped, service_directory_override,
    service_unit_path,
};
use crate::config::{load_config, recall_config_dir, try_lock, write_atomic_private};
use crate::tls::{CA_CERT_ENV, resolve_ca_cert_env};

#[derive(Deserialize, Serialize)]
struct Settings {
    directory: PathBuf,
    interval: u64,
    ca: Option<PathBuf>,
}

impl Settings {
    fn load(root: &Path) -> Result<Self> {
        let path = root.join("team-service.json");
        match fs::read(&path) {
            Ok(bytes) => {
                serde_json::from_slice(&bytes).with_context(|| format!("Parse {}", path.display()))
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(Self {
                directory: std::path::absolute(recall_config_dir()?)?,
                interval: crate::DEFAULT_DAEMON_INTERVAL_SECS,
                ca: None,
            }),
            Err(error) => Err(error).with_context(|| format!("Read {}", path.display())),
        }
    }

    fn save(&self, root: &Path) -> Result<()> {
        write_atomic_private(&root.join("team-service.json"), &serde_json::to_vec(self)?)
    }
}

pub(crate) fn managed() -> bool {
    std::env::var("RECALL_SERVICE_VERSION").as_deref() == Ok("1")
}

fn directory() -> Result<PathBuf> {
    let path = PathBuf::from(
        std::env::var_os("RECALL_SERVICE_DIR").context("Missing RECALL_SERVICE_DIR")?,
    );
    ensure!(path.is_absolute(), "Invalid service directory");
    Ok(path)
}

struct Legacy {
    interval: u64,
    ca: Option<PathBuf>,
}

fn legacy_settings() -> Result<Option<Legacy>> {
    #[cfg(windows)]
    if service_directory_override().is_none() {
        let value = super::windows::scheduler("legacy", 0)?;
        return if value.is_empty() {
            Ok(None)
        } else {
            let (interval, encoded) = value
                .split_once(' ')
                .context("Invalid legacy task settings")?;
            let settings: super::windows::Settings =
                serde_json::from_slice(&hex::decode(encoded)?)?;
            Ok(Some(Legacy {
                interval: interval.parse()?,
                ca: settings.ca,
            }))
        };
    }
    let unit = service_unit_path()?;
    if !unit.try_exists()? {
        return Ok(None);
    }
    let definition = fs::read_to_string(&unit)?;
    let text = if cfg!(target_os = "macos") {
        definition
            .split_once("<string>--interval-secs</string>")
            .and_then(|(_, rest)| rest.trim_start().strip_prefix("<string>"))
            .and_then(|value| value.split_once("</string>"))
            .map(|(value, _)| value)
    } else {
        definition
            .lines()
            .find(|line| line.starts_with("ExecStart="))
            .and_then(|line| line.rsplit_once(" daemon run --interval-secs "))
            .map(|(_, value)| value.trim())
    };
    let interval = text
        .and_then(|text| text.parse().ok())
        .with_context(|| format!("Cannot read the sync interval from {}", unit.display()))?;
    let ca = if cfg!(target_os = "macos") {
        definition
            .split_once("<key>RECALL_TEAM_CA_CERT</key>")
            .map(|(_, rest)| {
                let path = rest
                    .trim_start()
                    .strip_prefix("<string>")
                    .and_then(|value| value.split_once("</string>"))
                    .context("Cannot read the Team CA path from the LaunchAgent")?
                    .0;
                Ok::<_, anyhow::Error>(PathBuf::from(
                    path.replace("&lt;", "<")
                        .replace("&gt;", ">")
                        .replace("&apos;", "'")
                        .replace("&quot;", "\"")
                        .replace("&#13;", "\r")
                        .replace("&amp;", "&"),
                ))
            })
            .transpose()?
    } else {
        definition
            .lines()
            .find_map(|line| line.strip_prefix("Environment=\"RECALL_TEAM_CA_CERT="))
            .map(|rest| {
                serde_json::from_str::<PathBuf>(&format!("\"{}", rest.replace("%%", "%")))
                    .context("Cannot read the Team CA path from the service unit")
            })
            .transpose()?
    };
    Ok(Some(Legacy { interval, ca }))
}

#[cfg(target_os = "macos")]
fn legacy_loaded(allow_offline: bool) -> Result<bool> {
    if service_directory_override().is_some() {
        return Ok(false);
    }
    let uid = Command::new("/usr/bin/id").arg("-u").output()?;
    let uid: u32 = std::str::from_utf8(&uid.stdout)?.trim().parse()?;
    let target = format!("gui/{uid}/{}", super::LAUNCHD_LABEL);
    let output = Command::new("/bin/launchctl")
        .args(["print", &target])
        .output()?;
    if output.status.code() == Some(113) || (allow_offline && output.status.code() == Some(112)) {
        return Ok(false);
    }
    ensure!(output.status.success(), "Cannot inspect {target}");
    let text = std::str::from_utf8(&output.stdout)?;
    let path = text
        .lines()
        .find_map(|line| line.trim_start().strip_prefix("path = "))
        .with_context(|| format!("Missing LaunchAgent path for {target}"))?;
    let unit = service_unit_path()?;
    let suffix = Path::new("Library/LaunchAgents/io.recall.team.daemon.plist");
    let home = |path: &Path| -> Result<PathBuf> {
        let prefix = path
            .ancestors()
            .nth(3)
            .context("Invalid LaunchAgent path")?;
        ensure!(
            prefix.is_absolute() && path.ends_with(suffix),
            "Unexpected LaunchAgent path for {target}"
        );
        Ok(prefix.canonicalize()?)
    };
    Ok(home(Path::new(path))? == home(&unit)?)
}

#[cfg(target_os = "linux")]
fn linux_link(unit: &Path) -> PathBuf {
    unit.with_file_name("default.target.wants")
        .join("recall-team.service")
}

#[cfg(target_os = "linux")]
fn legacy_loaded(allow_offline: bool) -> Result<bool> {
    if service_directory_override().is_some() {
        return Ok(false);
    }
    let unit = service_unit_path()?;
    let link = linux_link(&unit);
    Ok(link.is_symlink() || link.try_exists()? || linux_active(&unit, allow_offline)?)
}

#[cfg(target_os = "linux")]
fn linux_active(unit: &Path, allow_offline: bool) -> Result<bool> {
    if allow_offline
        && std::env::var_os("DBUS_SESSION_BUS_ADDRESS").is_none()
        && std::env::var_os("XDG_RUNTIME_DIR").is_none()
    {
        return Ok(false);
    }
    let output = match Command::new("systemctl")
        .args([
            "--user",
            "show",
            "recall-team.service",
            "--property=ActiveState,FragmentPath,Description,ExecStart",
        ])
        .output()
    {
        Err(error) if allow_offline && error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(false);
        }
        result => result.context("Inspect recall-team.service with systemctl --user")?,
    };
    let properties = std::str::from_utf8(&output.stdout)?;
    if allow_offline && !output.status.success() && properties.trim().is_empty() {
        return Ok(false);
    }
    let property = |key: &str| properties.lines().find_map(|line| line.strip_prefix(key));
    let state = property("ActiveState=")
        .context("Cannot inspect recall-team.service with systemctl --user")?;
    if matches!(state, "inactive" | "failed") {
        return Ok(false);
    }
    ensure!(
        property("FragmentPath=").map(Path::new) == Some(unit)
            && property("Description=") == Some("Recall Team background sync daemon")
            && property("ExecStart=")
                .is_some_and(|line| line.contains(" daemon run --interval-secs ")),
        "Cannot confirm that the active recall-team.service belongs to Team at {}. If you recognize the old Team service, run `systemctl --user stop recall-team.service` and retry.",
        unit.display()
    );
    Ok(true)
}

#[cfg(target_os = "linux")]
pub(super) fn remove_linux_unit(unit: &Path) -> Result<bool> {
    let _guard = managed_lock()?.context("Another Team service operation is in progress")?;
    let link = linux_link(unit);
    let linked = link.is_symlink();
    let installed = unit.try_exists()?;
    ensure!(
        !unit.is_symlink(),
        "Refusing to remove the symbolic link at {}",
        unit.display()
    );
    if installed {
        let definition = fs::read_to_string(unit)?;
        ensure!(
            definition.starts_with(
                "[Unit]\nDescription=Recall Team background sync daemon\n\n[Service]\n"
            ) && definition.lines().any(|line| line.starts_with("ExecStart=")
                && line.contains(" daemon run --interval-secs ")),
            "Cannot confirm that {} belongs to Team",
            unit.display()
        );
    }
    if linked {
        let target = fs::read_link(&link)?;
        ensure!(
            !link.parent().is_some_and(Path::is_symlink)
                && (target == unit || target == Path::new("../recall-team.service")),
            "Cannot confirm that {} points to {}",
            link.display(),
            unit.display()
        );
    } else {
        ensure!(
            !link.try_exists()?,
            "Expected a symbolic link at {}",
            link.display()
        );
    }
    let active = linux_active(unit, false)?;
    if active {
        let stopped = Command::new("systemctl")
            .args(["--user", "stop", "recall-team.service"])
            .status()?;
        ensure!(
            stopped.success() && !linux_active(unit, false)?,
            "Could not stop recall-team.service"
        );
    }
    if linked {
        fs::remove_file(link)?;
    }
    if installed {
        fs::remove_file(unit)?;
    }
    Ok(installed || linked || active)
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
fn legacy_loaded(_allow_offline: bool) -> Result<bool> {
    Ok(false)
}

pub(crate) fn conflict() -> Result<bool> {
    if !managed() {
        return Ok(false);
    }
    let root = directory()?;
    let mut settings = Settings::load(&root)?;
    let legacy = legacy_settings()?;
    let mut changed = !root.join("team-service.json").try_exists()?;
    if changed {
        settings.ca = resolve_ca_cert_env().map(std::path::absolute).transpose()?;
    }
    if let Some(previous) = &legacy {
        changed |= settings.interval != previous.interval
            || (settings.ca.is_none() && previous.ca.is_some());
        settings.interval = previous.interval;
        if settings.ca.is_none() {
            settings.ca = previous.ca.clone();
        }
    }
    if changed {
        settings.save(&root)?;
    }
    if legacy.is_some() || legacy_loaded(true)? {
        return Ok(true);
    }
    match managed_lock()? {
        Some(_managed) => is_daemon_running(),
        None => Ok(false),
    }
}

fn ensure_no_legacy_service() -> Result<()> {
    ensure!(
        legacy_settings()?.is_none() && !legacy_loaded(false)?,
        if cfg!(target_os = "linux") {
            "For a previous Team unit, run `systemctl --user disable --now recall-team.service` and then `recall team daemon uninstall`."
        } else {
            "Run `recall team daemon uninstall` to remove the previous Team service first."
        }
    );
    Ok(())
}

fn managed_lock() -> Result<Option<fs::File>> {
    try_lock(&recall_config_dir()?.join("team-managed.lock"))
}

pub(super) fn legacy_install_lock() -> Result<fs::File> {
    let mut lock =
        managed_lock()?.context("Recall manages this service. Run `recall services info team`.")?;
    let mut saved = String::new();
    lock.read_to_string(&mut saved)?;
    if !saved.is_empty() {
        let directory: PathBuf = serde_json::from_str(&saved)?;
        ensure!(
            !directory.join("registration.json").try_exists()?,
            "Recall manages this service. Run `recall team daemon install`."
        );
    }
    Ok(lock)
}

pub(crate) fn uninstall() -> Result<()> {
    control("stop")?;
    if legacy_settings()?.is_some() {
        conflict()?;
    } else if !cfg!(target_os = "linux") || service_directory_override().is_some() {
        return Ok(());
    }
    if super::uninstall_daemon()? {
        println!("removed=true");
    }
    Ok(())
}

pub(crate) fn control(operation: &str) -> Result<()> {
    let recall = std::env::var_os("RECALL_BIN").context("Missing RECALL_BIN")?;
    let status = Command::new(recall)
        .args(["services", operation, "team"])
        .status()?;
    ensure!(status.success(), "recall services {operation} team failed");
    Ok(())
}

pub(crate) fn install(interval: Option<u64>, dry_run: bool) -> Result<()> {
    let root = directory()?;
    let mut settings = Settings::load(&root)?;
    if let Some(value) = interval {
        settings.interval = value;
    }
    if dry_run {
        println!(
            "recall services restart team (interval={}s)",
            settings.interval.max(5)
        );
        return Ok(());
    }
    ensure_no_legacy_service()?;
    settings.directory = std::path::absolute(recall_config_dir()?)?;
    if let Some(ca) = resolve_ca_cert_env() {
        settings.ca = Some(std::path::absolute(ca)?);
    }
    settings.save(&root)?;
    control("restart")
}

pub(crate) fn run(launch: &Path, recall: &Path) -> Result<()> {
    ensure!(
        launch.is_absolute() && launch.is_dir() && recall.is_absolute() && recall.is_file(),
        "Invalid service directory or Recall executable"
    );
    let root = launch.parent().context("Missing service directory")?;
    let settings = Settings::load(root)?;
    #[cfg(windows)]
    {
        unsafe {
            windows_sys::Win32::System::Console::FreeConsole();
        }
        super::windows::contain_children()?;
    }
    unsafe {
        std::env::set_var("RECALL_BIN", recall);
        std::env::set_var("RECALL_TEAM_CONFIG_DIR", settings.directory);
        if let Some(ca) = settings.ca {
            std::env::set_var(CA_CERT_ENV, ca);
        }
    }
    let mut managed = managed_lock()?.context("Another Team service operation is in progress")?;
    let _guard = daemon_lock()?.context("recall-team daemon is already running")?;
    let owner = serde_json::to_vec(root)?;
    managed.write_all(&owner)?;
    managed.set_len(owner.len() as u64)?;
    managed.sync_all()?;
    ensure_no_legacy_service()?;
    let stopped = || {
        launch
            .join("stop")
            .try_exists()
            .context("Read the service stop request")
    };
    load_config()?;
    if !stopped()? {
        write_atomic_private(
            &launch.join("ready"),
            std::process::id().to_string().as_bytes(),
        )?;
        run_until_stopped(settings.interval, false, stopped)?;
    }
    Ok(())
}
