use std::collections::BTreeSet;
use std::io::Read;
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use anyhow::Result;
use serde::Deserialize;

use crate::config::TeamClientConfig;
use crate::sync::{checkout, recall_bin};

#[derive(Deserialize)]
struct Notification {
    wait_version: u32,
    status: String,
    watermark: String,
    changed: Vec<usize>,
}

pub(super) struct Watch {
    selectors: Vec<(String, String)>,
    watermark: Option<String>,
}

impl Watch {
    pub(super) fn start(
        cfg: &TeamClientConfig,
        stopped: &impl Fn() -> Result<bool>,
    ) -> Result<Option<Self>> {
        let mut selectors = Vec::new();
        for (key, project) in &cfg.enabled_projects {
            if let Some(dir) = checkout(project)
                && let Ok(path) = std::path::absolute(dir)
            {
                selectors.push((key.clone(), path.to_string_lossy().into_owned()));
            }
            let remote = project
                .remote_selector
                .as_deref()
                .unwrap_or(&project.canonical_remote);
            if let Some(selector) = remote_selector(remote) {
                selectors.push((key.clone(), selector));
            }
        }
        let mut watch = Self {
            selectors,
            watermark: None,
        };
        if watch.selectors.is_empty() || watch.next(Duration::from_secs(2), stopped)?.is_none() {
            return Ok(None);
        }
        Ok(Some(watch))
    }

    pub(super) fn next(
        &mut self,
        remaining: Duration,
        stopped: &impl Fn() -> Result<bool>,
    ) -> Result<Option<BTreeSet<String>>> {
        if stopped()? {
            return Ok(None);
        }
        let mut command = Command::new(recall_bin());
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            command.creation_flags(windows_sys::Win32::System::Threading::CREATE_NO_WINDOW);
        }
        command.args(["export", "wait"]);
        for (_, selector) in &self.selectors {
            command.arg("--project").arg(selector);
        }
        if let Some(mark) = &self.watermark {
            command
                .arg("--after")
                .arg(mark)
                .arg("--timeout-ms")
                .arg(remaining.as_millis().min(300000).to_string());
        }
        let Some(result) = receive(command, remaining, stopped)? else {
            return Ok(None);
        };
        Ok(self.apply(result))
    }

    fn apply(&mut self, result: Notification) -> Option<BTreeSet<String>> {
        if result.wait_version != 1 || result.watermark.is_empty() {
            return None;
        }
        let mut projects = BTreeSet::new();
        match (self.watermark.as_deref(), result.status.as_str()) {
            (None, "initial") if result.changed.is_empty() => {}
            (Some(old), "timeout") if old == result.watermark && result.changed.is_empty() => {}
            (Some(old), "changed") if old != result.watermark && !result.changed.is_empty() => {
                for index in result.changed {
                    let (key, _) = self.selectors.get(index)?;
                    projects.insert(key.clone());
                }
            }
            _ => return None,
        }
        self.watermark = Some(result.watermark);
        Some(projects)
    }
}

pub(crate) fn remote_selector(remote: &str) -> Option<String> {
    let remote = remote.trim();
    if remote.contains(['?', '#']) || remote.starts_with('-') {
        return None;
    }
    let (scheme, rest) = remote.split_at(remote.find("://").map_or(0, |index| index + 3));
    if !matches!(
        scheme,
        "" | "https://" | "http://" | "ssh://" | "git://" | "git+ssh://"
    ) {
        return None;
    }
    let authority = rest.split('/').next()?;
    let host_path = authority
        .rfind('@')
        .map_or(rest, |index| &rest[index + 1..]);
    if host_path.is_empty()
        || host_path.contains('@')
        || host_path.starts_with('-')
        || host_path == "all"
    {
        return None;
    }
    Some(format!("{scheme}{host_path}"))
}

fn receive(
    mut command: Command,
    remaining: Duration,
    stopped: &impl Fn() -> Result<bool>,
) -> Result<Option<Notification>> {
    let start = Instant::now();
    let Ok(mut child) = command.stdout(Stdio::piped()).stderr(Stdio::null()).spawn() else {
        return Ok(None);
    };
    let stdout = child.stdout.take().unwrap();
    let output = thread::spawn(move || {
        let mut bytes = Vec::new();
        stdout.take(1024 * 1024).read_to_end(&mut bytes).ok()?;
        serde_json::from_slice::<Notification>(&bytes).ok()
    });
    let status = (|| -> Result<bool> {
        while start.elapsed() < remaining && !stopped()? {
            match child.try_wait()? {
                Some(status) => return Ok(status.success()),
                None => thread::sleep(Duration::from_millis(50)),
            }
        }
        Ok(false)
    })();
    if !matches!(status, Ok(true)) {
        let _ = child.kill();
        child.wait()?;
    }
    let result = output.join().ok().flatten();
    Ok(if status? { result } else { None })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wait_selectors_exclude_user_information_and_query_strings() {
        let host_path = "example.org:2222/Org/Repo.git";
        let remote = format!("ssh://{}@{host_path}", std::process::id());
        assert_eq!(remote_selector(&remote), Some(format!("ssh://{host_path}")));
        assert!(remote_selector(&format!("{remote}?ref=branch")).is_none());
        assert!(remote_selector(&format!("-ssh://{host_path}")).is_none());
        assert!(remote_selector(&format!("{}@ssh://{host_path}", std::process::id())).is_none());
    }

    #[test]
    fn only_valid_notifications_advance_the_observation_watermark() {
        let mut watch = Watch {
            selectors: vec![
                ("first".into(), "/checkout".into()),
                ("first".into(), "example.org/org/first".into()),
                ("second".into(), "example.org/org/second".into()),
            ],
            watermark: None,
        };
        let response = |status: &str, watermark: &str, changed| Notification {
            wait_version: 1,
            status: status.into(),
            watermark: watermark.into(),
            changed,
        };
        assert_eq!(
            watch.apply(response("initial", "a", vec![])),
            Some(BTreeSet::new())
        );
        assert_eq!(
            watch.apply(response("changed", "b", vec![0, 1])),
            Some(BTreeSet::from(["first".into()]))
        );
        assert_eq!(watch.apply(response("changed", "c", vec![2, 3])), None);
        assert_eq!(watch.apply(response("reset", "d", vec![])), None);
        assert_eq!(
            watch.apply(response("timeout", "b", vec![])),
            Some(BTreeSet::new())
        );
        assert_eq!(watch.watermark.as_deref(), Some("b"));
    }
}
