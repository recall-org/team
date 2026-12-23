use std::fs;
use std::os::windows::io::{AsRawHandle, FromRawHandle, IntoRawHandle, OwnedHandle};
use std::os::windows::process::CommandExt;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation,
    SetInformationJobObject,
};
use windows_sys::Win32::System::Threading::GetCurrentProcess;

use crate::config::{recall_config_dir, try_lock, write_atomic_private};
use crate::sync::resolve_recall_bin_path;
use crate::tls::{CA_CERT_ENV, resolve_ca_cert_env};

#[derive(Serialize, Deserialize)]
pub(super) struct Settings {
    directory: PathBuf,
    recall: Option<PathBuf>,
    pub(super) ca: Option<PathBuf>,
}

pub(super) fn scheduler(operation: &str, interval: u64) -> Result<String> {
    let directory = std::path::absolute(recall_config_dir()?)?;
    let _control = if matches!(operation, "install" | "uninstall") {
        Some(
            try_lock(&directory.join("team-service.lock"))?
                .context("Another service change is in progress")?,
        )
    } else {
        None
    };
    let settings = Settings {
        directory: directory.clone(),
        recall: resolve_recall_bin_path()
            .map(std::path::absolute)
            .transpose()?,
        ca: resolve_ca_cert_env().map(std::path::absolute).transpose()?,
    };
    let key = hex::encode(Sha256::digest(directory.to_string_lossy().to_lowercase()));
    let system = PathBuf::from(std::env::var_os("SystemRoot").context("Missing SystemRoot")?)
        .join("System32");
    let output = Command::new(system.join(r"WindowsPowerShell\v1.0\powershell.exe"))
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            include_str!("scheduler.ps1"),
        ])
        .creation_flags(windows_sys::Win32::System::Threading::CREATE_NO_WINDOW)
        .env("TEAM_OPERATION", operation)
        .env("TEAM_TASK_KEY", &key[..24])
        .env("TEAM_DIRECTORY", directory)
        .env("TEAM_BINARY", std::env::current_exe()?)
        .env("TEAM_INTERVAL", interval.to_string())
        .env("TEAM_SETTINGS", hex::encode(serde_json::to_vec(&settings)?))
        .output()
        .context("Start Windows PowerShell for Task Scheduler")?;
    if !output.status.success() {
        bail!(
            "Task Scheduler {operation} failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    Ok(String::from_utf8(output.stdout)?.trim().to_string())
}

pub(super) fn install(interval: u64, dry_run: bool) -> Result<PathBuf> {
    if dry_run {
        println!("{}", scheduler("preview", interval)?);
        return Ok(PathBuf::new());
    }
    Ok(scheduler("install", interval)?.into())
}

pub(super) fn uninstall() -> Result<bool> {
    Ok(scheduler("uninstall", 0)? == "removed")
}

pub(super) fn status() -> Result<String> {
    scheduler("status", 0)
}

pub(super) fn contain_children() -> Result<()> {
    let raw = unsafe { CreateJobObjectW(std::ptr::null(), std::ptr::null()) };
    if raw.is_null() {
        return Err(std::io::Error::last_os_error()).context("Create the daemon job");
    }
    let job = unsafe { OwnedHandle::from_raw_handle(raw) };
    let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
    limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    if unsafe {
        SetInformationJobObject(
            job.as_raw_handle(),
            JobObjectExtendedLimitInformation,
            (&raw const limits).cast(),
            size_of_val(&limits) as u32,
        ) == 0
            || AssignProcessToJobObject(job.as_raw_handle(), GetCurrentProcess()) == 0
    } {
        return Err(std::io::Error::last_os_error())
            .context("Attach the daemon to the Windows job");
    }
    let _process_lifetime_handle = job.into_raw_handle();
    Ok(())
}

fn supervise(interval: u64, launch: &str, stopped: impl Fn() -> Result<bool>) -> Result<()> {
    let mut worker = Command::new(std::env::current_exe()?);
    worker
        .args([
            "daemon",
            "run",
            "--interval-secs",
            &interval.to_string(),
            "--scheduled",
            launch,
        ])
        .creation_flags(windows_sys::Win32::System::Threading::CREATE_NO_WINDOW)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    for attempt in 0..=3 {
        if attempt > 0 {
            let start = Instant::now();
            while start.elapsed() < Duration::from_secs(60) {
                if stopped()? {
                    return Ok(());
                }
                std::thread::sleep(Duration::from_millis(500));
            }
        }
        if stopped()? {
            return Ok(());
        }
        let result = worker.status().context("Start the Team sync process")?;
        if result.success() || stopped()? {
            return Ok(());
        }
    }
    bail!("The Team daemon failed after three restarts")
}

pub(crate) fn run(interval: u64, launch: &str, supervisor: bool) -> Result<()> {
    unsafe {
        windows_sys::Win32::System::Console::FreeConsole();
    }
    let (generation, encoded) = launch.split_once(':').context("Missing daemon settings")?;
    let settings: Settings = serde_json::from_slice(&hex::decode(encoded)?)?;
    let active = settings.directory.join("team-daemon.active");
    let ready = settings.directory.join("team-daemon.ready");
    ensure!(settings.directory.is_absolute(), "Invalid daemon directory");
    contain_children()?;
    let stopped = || match fs::read_to_string(&active) {
        Ok(value) => Ok(value != generation),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(true),
        Err(e) => Err(e).with_context(|| format!("Read {}", active.display())),
    };
    if supervisor {
        return supervise(interval, launch, stopped);
    }
    unsafe {
        std::env::set_var("RECALL_TEAM_CONFIG_DIR", &settings.directory);
        if let Some(path) = settings.recall {
            std::env::set_var("RECALL_BIN", path);
        }
        if let Some(path) = settings.ca {
            std::env::set_var(CA_CERT_ENV, path);
        }
    }
    let _guard = super::daemon_lock()?.context("recall-team daemon is already running")?;
    if !stopped()? {
        write_atomic_private(&ready, generation.as_bytes())?;
        super::run_until_stopped(interval, false, stopped)?;
    }
    Ok(())
}
