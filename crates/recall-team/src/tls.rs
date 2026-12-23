use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use ureq::tls::{Certificate, PemItem, RootCerts, TlsConfig, parse_pem};

pub const CA_CERT_ENV: &str = "RECALL_TEAM_CA_CERT";

pub fn resolve_ca_cert_env_from(raw: Option<OsString>) -> Option<PathBuf> {
    let raw = raw?;
    match raw.to_str() {
        Some(text) => {
            let trimmed = text.trim();
            if trimmed.is_empty() {
                None
            } else {
                Some(PathBuf::from(trimmed))
            }
        }
        None => {
            if raw.is_empty() {
                None
            } else {
                Some(PathBuf::from(raw))
            }
        }
    }
}

pub fn resolve_ca_cert_env() -> Option<PathBuf> {
    resolve_ca_cert_env_from(std::env::var_os(CA_CERT_ENV))
}

pub fn load_pem_certificates(path: &Path) -> Result<Vec<Certificate<'static>>> {
    let pem_bytes = fs::read(path)
        .with_context(|| format!("read CA certificate bundle '{}'", path.display()))?;
    let mut certs = Vec::new();
    for item in parse_pem(&pem_bytes) {
        let item =
            item.map_err(|err| anyhow::anyhow!("invalid PEM data in '{}': {err}", path.display()))?;
        if let PemItem::Certificate(cert) = item {
            certs.push(cert.to_owned());
        }
    }
    if certs.is_empty() {
        bail!("no X.509 certificates found in '{}'", path.display());
    }
    Ok(certs)
}

pub fn build_tls_config_from_ca_path(ca_cert_path: Option<&Path>) -> Result<TlsConfig> {
    match ca_cert_path {
        None => Ok(TlsConfig::builder()
            .root_certs(RootCerts::PlatformVerifier)
            .build()),
        Some(path) => {
            let certs = load_pem_certificates(path)?;
            let roots = RootCerts::new_with_certs(&certs);
            Ok(TlsConfig::builder().root_certs(roots).build())
        }
    }
}

pub fn build_client_tls_config() -> Result<TlsConfig> {
    let ca_path = resolve_ca_cert_env();
    build_tls_config_from_ca_path(ca_path.as_deref())
}

#[cfg(test)]
mod tests {
    use std::process::Command;

    use tempfile::tempdir;

    use super::*;

    fn generate_self_signed_pem(dir: &Path, name: &str) -> PathBuf {
        let key = dir.join(format!("{name}.key"));
        let crt = dir.join(format!("{name}.crt"));
        let status = Command::new("openssl")
            .args([
                "req",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-days",
                "2",
                "-subj",
                &format!("/CN={name}.internal"),
                "-keyout",
                &key.to_string_lossy(),
                "-out",
                &crt.to_string_lossy(),
            ])
            .status()
            .expect("run openssl");
        assert!(status.success(), "openssl failed for {name}");
        crt
    }

    #[test]
    fn default_tls_config_uses_platform_verifier_with_verification_enabled() {
        let tls = build_tls_config_from_ca_path(None).unwrap();
        assert!(matches!(tls.root_certs(), RootCerts::PlatformVerifier));
        assert!(!tls.disable_verification());
    }

    #[test]
    fn resolve_ca_cert_env_trims_and_ignores_blank_values() {
        assert_eq!(resolve_ca_cert_env_from(None), None);
        assert_eq!(resolve_ca_cert_env_from(Some(OsString::from(""))), None);
        assert_eq!(
            resolve_ca_cert_env_from(Some(OsString::from("   \t\n "))),
            None
        );
        assert_eq!(
            resolve_ca_cert_env_from(Some(OsString::from(" /etc/ssl/corp.pem "))),
            Some(PathBuf::from("/etc/ssl/corp.pem"))
        );
    }

    #[test]
    fn load_pem_certificates_accepts_multi_cert_bundle_and_rejects_invalid_inputs() {
        let dir = tempdir().unwrap();
        let crt_a = generate_self_signed_pem(dir.path(), "ca-a");
        let crt_b = generate_self_signed_pem(dir.path(), "ca-b");

        let single = build_tls_config_from_ca_path(Some(&crt_a)).unwrap();
        match single.root_certs() {
            RootCerts::Specific(certs) => assert_eq!(certs.len(), 1),
            other => panic!("expected Specific roots, got {other:?}"),
        }

        let mut combined = fs::read(&crt_a).unwrap();
        combined.push(b'\n');
        combined.extend_from_slice(&fs::read(&crt_b).unwrap());
        let bundle = dir.path().join("bundle.pem");
        fs::write(&bundle, combined).unwrap();
        let multi = build_tls_config_from_ca_path(Some(&bundle)).unwrap();
        match multi.root_certs() {
            RootCerts::Specific(certs) => assert_eq!(certs.len(), 2),
            other => panic!("expected Specific roots, got {other:?}"),
        }

        let missing = dir.path().join("missing.pem");
        assert!(build_tls_config_from_ca_path(Some(&missing)).is_err());

        let empty = dir.path().join("empty.pem");
        fs::write(&empty, b"").unwrap();
        assert!(build_tls_config_from_ca_path(Some(&empty)).is_err());

        let key_only = dir.path().join("ca-a.key");
        assert!(build_tls_config_from_ca_path(Some(&key_only)).is_err());

        let corrupt = dir.path().join("corrupt.pem");
        fs::write(
            &corrupt,
            b"-----BEGIN CERTIFICATE-----\n!!!not-base64!!!\n-----END CERTIFICATE-----\n",
        )
        .unwrap();
        assert!(build_tls_config_from_ca_path(Some(&corrupt)).is_err());
    }
}
