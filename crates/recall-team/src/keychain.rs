use std::fs;
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};

use anyhow::{Context, Result, bail};
use zeroize::Zeroize;

use crate::config::{recall_config_dir, write_atomic_private};

const KEYCHAIN_SERVICE: &str = "io.recall.team";

fn use_macos_keychain() -> bool {
    cfg!(target_os = "macos") && std::env::var_os("RECALL_TEAM_NO_KEYCHAIN").is_none()
}

fn token_file_path() -> Result<PathBuf> {
    Ok(recall_config_dir()?.join("team.token"))
}

fn validate_account_key(server_url: &str) -> Result<()> {
    if server_url.is_empty()
        || server_url
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || c == '"' || c == '\\')
    {
        bail!("invalid server_url for keychain storage");
    }
    Ok(())
}

pub fn store_token(server_url: &str, token: &str) -> Result<()> {
    validate_account_key(server_url)?;
    if use_macos_keychain() {
        let mut child = Command::new("/usr/bin/security")
            .arg("-i")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .context("spawn macOS security tool")?;
        let mut hex_token = hex::encode(token.as_bytes());
        let mut line = format!(
            "add-generic-password -U -s \"{KEYCHAIN_SERVICE}\" -a \"{server_url}\" -X {hex_token}\n"
        );
        hex_token.zeroize();
        let write_res = child
            .stdin
            .as_mut()
            .ok_or_else(|| anyhow::anyhow!("security stdin unavailable"))
            .and_then(|stdin| {
                stdin
                    .write_all(line.as_bytes())
                    .context("write keychain cmd")
            });
        line.zeroize();
        drop(child.stdin.take());
        write_res?;
        let status = child.wait().context("wait for macOS security tool")?;
        if !status.success() {
            bail!("failed to store token in macOS Keychain");
        }
        return Ok(());
    }
    let path = token_file_path()?;
    write_atomic_private(&path, token.as_bytes())?;
    Ok(())
}

pub fn load_token(server_url: &str) -> Result<Option<String>> {
    validate_account_key(server_url)?;
    if use_macos_keychain() {
        let out = Command::new("/usr/bin/security")
            .args([
                "find-generic-password",
                "-s",
                KEYCHAIN_SERVICE,
                "-a",
                server_url,
                "-w",
            ])
            .output()
            .context("run macOS security tool")?;
        if !out.status.success() {
            return Ok(None);
        }
        let token = String::from_utf8(out.stdout)
            .context("decode keychain token")?
            .trim()
            .to_string();
        if token.is_empty() {
            return Ok(None);
        }
        return Ok(Some(token));
    }
    let path = token_file_path()?;
    if !path.exists() {
        return Ok(None);
    }
    let mut raw = fs::read_to_string(&path).with_context(|| format!("read {}", path.display()))?;
    let trimmed = raw.trim().to_string();
    raw.zeroize();
    if trimmed.is_empty() {
        return Ok(None);
    }
    Ok(Some(trimmed))
}

pub fn delete_token(server_url: &str) -> Result<()> {
    if use_macos_keychain() && validate_account_key(server_url).is_ok() {
        let _ = Command::new("/usr/bin/security")
            .args([
                "delete-generic-password",
                "-s",
                KEYCHAIN_SERVICE,
                "-a",
                server_url,
            ])
            .output();
    }
    let path = token_file_path()?;
    if path.exists() {
        fs::remove_file(&path).with_context(|| format!("remove {}", path.display()))?;
    }
    Ok(())
}
