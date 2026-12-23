#[cfg(unix)]
mod support;
use std::io::Write;
use std::process::{Command, Stdio};

use tempfile::tempdir;

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_recall-team")
}

#[test]
fn manifest_is_valid_protocol_2() {
    let out = Command::new(bin())
        .arg("--recall-extension-manifest")
        .output()
        .unwrap();
    assert!(out.status.success());
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["name"], "team");
    assert_eq!(v["protocol"], 2);
    assert_eq!(v["min_recall"], "1.2.0");
}

#[test]
fn admin_subcommand_is_rejected() {
    let out = Command::new(bin()).arg("admin").output().unwrap();
    assert!(!out.status.success());
}

#[test]
fn status_reports_not_configured() {
    let dir = tempdir().unwrap();
    let out = Command::new(bin())
        .arg("status")
        .env("RECALL_TEAM_CONFIG_DIR", dir.path())
        .env("RECALL_TEAM_NO_KEYCHAIN", "1")
        .output()
        .unwrap();
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stdout).contains("not configured"));
}

#[test]
fn query_returns_not_configured() {
    let dir = tempdir().unwrap();
    let mut child = Command::new(bin())
        .arg("--recall-team-query")
        .env("RECALL_TEAM_CONFIG_DIR", dir.path())
        .env("RECALL_TEAM_NO_KEYCHAIN", "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(br#"{"operation":"search_sessions","query":"auth"}"#)
        .unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success());
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["error"]["code"], "not_configured");
}

#[test]
fn daemon_install_and_uninstall_use_isolated_service_dir() {
    let cfg_dir = tempdir().unwrap();
    let svc_dir = tempdir().unwrap();
    let out = Command::new(bin())
        .args(["daemon", "install", "--interval-secs", "20"])
        .env("RECALL_TEAM_CONFIG_DIR", cfg_dir.path())
        .env("RECALL_TEAM_SERVICE_DIR", svc_dir.path())
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let entries: Vec<_> = std::fs::read_dir(svc_dir.path()).unwrap().collect();
    assert_eq!(entries.len(), 1);

    let out = Command::new(bin())
        .args(["daemon", "uninstall"])
        .env("RECALL_TEAM_CONFIG_DIR", cfg_dir.path())
        .env("RECALL_TEAM_SERVICE_DIR", svc_dir.path())
        .output()
        .unwrap();
    assert!(out.status.success());
    assert_eq!(std::fs::read_dir(svc_dir.path()).unwrap().count(), 0);
}

#[cfg(unix)]
#[test]
fn daemon_install_embeds_recall_bin_and_path_from_minimal_env() {
    use std::os::unix::fs::PermissionsExt;

    let home_dir = tempdir().unwrap();
    let cargo_bin = home_dir.path().join(".cargo").join("bin");
    std::fs::create_dir_all(&cargo_bin).unwrap();
    let fake_recall = cargo_bin.join("recall");
    std::fs::write(&fake_recall, "#!/bin/sh\nexit 0\n").unwrap();
    std::fs::set_permissions(&fake_recall, std::fs::Permissions::from_mode(0o755)).unwrap();

    let cfg_dir = tempdir().unwrap();
    let svc_dir = tempdir().unwrap();
    let out = Command::new(bin())
        .args(["daemon", "install", "--interval-secs", "15"])
        .env("HOME", home_dir.path())
        .env("PATH", "/usr/bin:/bin")
        .env_remove("RECALL_BIN")
        .env("RECALL_TEAM_CONFIG_DIR", cfg_dir.path())
        .env("RECALL_TEAM_SERVICE_DIR", svc_dir.path())
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let entry = std::fs::read_dir(svc_dir.path())
        .unwrap()
        .next()
        .unwrap()
        .unwrap();
    let unit = std::fs::read_to_string(entry.path()).unwrap();
    let expected_bin = fake_recall.to_string_lossy();
    let expected_dir = cargo_bin.to_string_lossy();
    assert!(
        unit.contains("RECALL_BIN") && unit.contains(expected_bin.as_ref()),
        "missing RECALL_BIN in unit:\n{unit}"
    );
    assert!(
        unit.contains("PATH") && unit.contains(expected_dir.as_ref()),
        "missing cargo bin PATH in unit:\n{unit}"
    );
}

#[cfg(unix)]
#[test]
fn sync_uses_dot_project_in_git_checkout_and_preserves_remote_case() {
    use std::os::unix::fs::PermissionsExt;

    let home_dir = tempdir().unwrap();
    let cargo_bin = home_dir.path().join(".cargo").join("bin");
    std::fs::create_dir_all(&cargo_bin).unwrap();
    let log_file = home_dir.path().join("recall-invocations.log");
    let fake_recall = cargo_bin.join("recall");
    std::fs::write(
        &fake_recall,
        format!(
            r#"#!/bin/sh
printf '%s|%s\n' "$(pwd)" "$*" >> '{}'
case "$1" in
  session) echo '{{"protocol_version":2,"retraction_version":1,"index_id":"test","records":[],"has_more":false,"reset":false}}' ;;
  sync) exit 0 ;;
  export) case "$*" in
    *Repo-With-Checkout) printf '%s' '{}' ;;
    *Mixed-Remote-Only) printf '%s' '{}' ;;
    *) exit 1 ;;
  esac ;;
esac
"#,
            log_file.display(),support::page("github.com/Acme/Repo-With-Checkout",0,None),support::page("github.com/Acme/Mixed-Remote-Only",0,None)
        ),
    )
    .unwrap();
    std::fs::set_permissions(&fake_recall, std::fs::Permissions::from_mode(0o755)).unwrap();

    let repo_dir = tempdir().unwrap();
    assert!(
        Command::new("git")
            .arg("-C")
            .arg(repo_dir.path())
            .arg("init")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .unwrap()
            .success()
    );
    let canonical_repo = std::fs::canonicalize(repo_dir.path()).unwrap();

    assert!(
        Command::new("git")
            .current_dir(&canonical_repo)
            .args([
                "config",
                "remote.origin.url",
                "https://github.com/Acme/Repo-With-Checkout.git"
            ])
            .status()
            .unwrap()
            .success()
    );
    let cfg_dir = tempdir().unwrap();
    std::fs::write(cfg_dir.path().join("team.token"), "rtk_test_token").unwrap();
    std::fs::write(
        cfg_dir.path().join("team.json"),
        serde_json::to_vec_pretty(&serde_json::json!({
            "server_url": "http://127.0.0.1:9",
            "user_id": "u1",
            "email": "dev@acme.io",
            "tenant_name": "Acme",
            "excluded_remotes": ["github.com/acme"],
            "pii_patterns": [],
            "enabled_projects": {
                "github.com/acme/repo-with-checkout": {
                    "project_id": "p1",
                    "canonical_remote": "github.com/acme/repo-with-checkout",
                    "repo_path": canonical_repo.to_string_lossy(),
                    "last_cursor": 0
                },
                "github.com/acme/mixed-remote-only": {
                    "project_id": "p2",
                    "canonical_remote": "github.com/acme/mixed-remote-only",
                    "remote_selector": "https://github.com/Acme/Mixed-Remote-Only.git",
                    "last_cursor": 0
                }
            }
        }))
        .unwrap(),
    )
    .unwrap();

    let out = Command::new(bin())
        .args(["sync"])
        .env("HOME", home_dir.path())
        .env("PATH", "/usr/bin:/bin")
        .env_remove("RECALL_BIN")
        .env("RECALL_TEAM_CONFIG_DIR", cfg_dir.path())
        .env("RECALL_TEAM_NO_KEYCHAIN", "1")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let lines: Vec<String> = std::fs::read_to_string(&log_file)
        .unwrap()
        .lines()
        .map(ToString::to_string)
        .collect();
    let expected_cwd = canonical_repo.to_string_lossy();
    assert!(
        lines
            .iter()
            .any(|l| l == &format!("{expected_cwd}|sync --project .")),
        "expected dot-scoped sync in checkout cwd, got:\n{lines:?}"
    );
    assert!(
        lines.iter().any(|l| {
            l.starts_with(&format!("{expected_cwd}|export "))
                && l.ends_with(" --project github.com/Acme/Repo-With-Checkout")
        }),
        "expected remote-scoped export in checkout cwd, got:\n{lines:?}"
    );
    assert!(
        lines
            .iter()
            .any(|l| l.ends_with("|sync --project https://github.com/Acme/Mixed-Remote-Only.git")),
        "expected case-preserved remote selector on sync, got:\n{lines:?}"
    );
    assert!(
        lines.iter().any(|l| {
            l.contains("|export ") && l.ends_with(" --project github.com/Acme/Mixed-Remote-Only")
        }),
        "expected case-preserved remote selector on export, got:\n{lines:?}"
    );
}

#[test]
fn web_print_url_mints_ticket_and_never_prints_bearer_token() {
    use std::io::Read;
    use std::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut buf = [0u8; 4096];
        let n = stream.read(&mut buf).unwrap_or(0);
        let req = String::from_utf8_lossy(&buf[..n]);
        assert!(req.starts_with("POST /v1/auth/web-ticket "));
        assert!(
            req.to_ascii_lowercase()
                .contains("authorization: bearer rtk_super_secret_token"),
            "missing auth header in request:\n{req}"
        );
        let body =
            r#"{"login_url":"/login/ticket?t=wtk_one_time_123","expires_at_ms":1900000000000}"#;
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        stream.write_all(resp.as_bytes()).unwrap();
    });

    let cfg_dir = tempdir().unwrap();
    std::fs::write(cfg_dir.path().join("team.token"), "rtk_super_secret_token").unwrap();
    std::fs::write(
        cfg_dir.path().join("team.json"),
        serde_json::to_vec_pretty(&serde_json::json!({
            "server_url": format!("http://{addr}"),
            "user_id": "u1",
            "email": "dev@acme.io",
            "tenant_name": "Acme",
            "excluded_remotes": [],
            "pii_patterns": [],
            "enabled_projects": {}
        }))
        .unwrap(),
    )
    .unwrap();

    let out = Command::new(bin())
        .args(["web", "--print-url"])
        .env("RECALL_TEAM_CONFIG_DIR", cfg_dir.path())
        .env("RECALL_TEAM_NO_KEYCHAIN", "1")
        .output()
        .unwrap();
    handle.join().unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stdout.trim() == format!("http://{addr}/login/ticket?t=wtk_one_time_123"),
        "unexpected stdout: {stdout}"
    );
    assert!(!stdout.contains("rtk_super_secret_token"));
    assert!(!stderr.contains("rtk_super_secret_token"));
}

#[test]
fn projects_prints_guidance_when_empty_in_text_mode() {
    use std::io::Read;
    use std::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut buf = [0u8; 4096];
        let _ = stream.read(&mut buf);
        let body = r#"{"user_id":"u1","email":"dev@acme.io","tenant_id":"t1","tenant_name":"Acme","tenant_role":"owner","is_admin":true,"excluded_remotes":[],"pii_patterns":[],"projects":[]}"#;
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        stream.write_all(resp.as_bytes()).unwrap();
    });

    let cfg_dir = tempdir().unwrap();
    std::fs::write(cfg_dir.path().join("team.token"), "rtk_test_token").unwrap();
    std::fs::write(
        cfg_dir.path().join("team.json"),
        serde_json::to_vec_pretty(&serde_json::json!({
            "server_url": format!("http://{addr}"),
            "user_id": "u1",
            "email": "dev@acme.io",
            "tenant_name": "Acme",
            "excluded_remotes": [],
            "pii_patterns": [],
            "enabled_projects": {}
        }))
        .unwrap(),
    )
    .unwrap();

    let out = Command::new(bin())
        .args(["projects"])
        .env("RECALL_TEAM_CONFIG_DIR", cfg_dir.path())
        .env("RECALL_TEAM_NO_KEYCHAIN", "1")
        .output()
        .unwrap();
    handle.join().unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("No enabled repositories yet. Run `recall team enable` inside a Git repository to start syncing."),
        "unexpected stdout: {stdout}"
    );
}

#[test]
fn sync_reports_actionable_error_when_recall_binary_missing() {
    let cfg_dir = tempdir().unwrap();
    std::fs::write(cfg_dir.path().join("team.token"), "rtk_test_token").unwrap();
    std::fs::write(
        cfg_dir.path().join("team.json"),
        serde_json::to_vec_pretty(&serde_json::json!({
            "server_url": "http://127.0.0.1:9",
            "user_id": "u1",
            "email": "dev@acme.io",
            "tenant_name": "Acme",
            "excluded_remotes": ["github.com/acme"],
            "pii_patterns": [],
            "enabled_projects": {
                "github.com/acme/demo": {
                    "project_id": "p1",
                    "canonical_remote": "github.com/acme/demo",
                    "remote_selector": "https://github.com/acme/demo.git",
                    "last_cursor": 0
                }
            }
        }))
        .unwrap(),
    )
    .unwrap();

    let out = Command::new(bin())
        .args(["sync"])
        .env("RECALL_BIN", "/nonexistent-recall-binary-for-test")
        .env("RECALL_TEAM_CONFIG_DIR", cfg_dir.path())
        .env("RECALL_TEAM_NO_KEYCHAIN", "1")
        .output()
        .unwrap();
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("The `recall` command was not found in PATH. Install Recall Core or set RECALL_BIN to its full path."),
        "unexpected stderr: {stderr}"
    );
}
