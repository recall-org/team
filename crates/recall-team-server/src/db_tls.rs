use std::future::poll_fn;
use std::path::Path;
use std::str::FromStr;
use std::sync::Arc;

use anyhow::{Context, Result, bail};
use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{
    CertificateError, ClientConfig, DigitallySignedStruct, Error as RustlsError, OtherError,
    RootCertStore, SignatureScheme,
};
use tokio::sync::mpsc;
use tokio_postgres::config::SslMode as PgSslMode;
use tokio_postgres::{AsyncMessage, Client, Config as PgConfig, NoTls};
use tokio_postgres_rustls::MakeRustlsConnect;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PgTlsMode {
    Disable,
    Prefer,
    VerifyCa,
    VerifyFull,
}

impl PgTlsMode {
    pub fn parse(raw: &str) -> Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "disable" => Ok(Self::Disable),
            "prefer" => Ok(Self::Prefer),
            "verify-ca" | "verify_ca" => Ok(Self::VerifyCa),
            "require" | "verify-full" | "verify_full" => Ok(Self::VerifyFull),
            other => bail!(
                "unsupported PostgreSQL TLS mode '{other}' (expected disable, prefer, verify-ca, require, or verify-full)"
            ),
        }
    }

    fn tokio_pg_sslmode(self) -> PgSslMode {
        match self {
            Self::Disable => PgSslMode::Disable,
            Self::Prefer => PgSslMode::Prefer,
            Self::VerifyCa | Self::VerifyFull => PgSslMode::Require,
        }
    }
}

#[derive(Debug)]
struct VerifyCaChainVerifier {
    roots: Arc<RootCertStore>,
    inner: Arc<WebPkiServerVerifier>,
    provider: Arc<CryptoProvider>,
}

impl VerifyCaChainVerifier {
    fn new(roots: Arc<RootCertStore>, provider: Arc<CryptoProvider>) -> Result<Self> {
        let inner =
            WebPkiServerVerifier::builder_with_provider(Arc::clone(&roots), Arc::clone(&provider))
                .build()
                .context("build webpki verifier for verify-ca")?;
        Ok(Self {
            roots,
            inner,
            provider,
        })
    }
}

impl ServerCertVerifier for VerifyCaChainVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, RustlsError> {
        let cert = webpki::EndEntityCert::try_from(end_entity)
            .map_err(|_| RustlsError::InvalidCertificate(CertificateError::BadEncoding))?;
        cert.verify_for_usage(
            self.provider.signature_verification_algorithms.all,
            &self.roots.roots,
            intermediates,
            now,
            webpki::KeyUsage::server_auth(),
            None,
            None,
        )
        .map_err(|err| {
            RustlsError::InvalidCertificate(CertificateError::Other(OtherError(Arc::new(err))))
        })?;
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, RustlsError> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, RustlsError> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

#[derive(Clone)]
pub struct PgTlsConfig {
    pg_config: PgConfig,
    mode: PgTlsMode,
    client_config: Option<ClientConfig>,
}

struct ParsedDsnExtras {
    cleaned_dsn: String,
    sslmode: Option<String>,
    sslrootcert: Option<String>,
}

fn percent_decode_utf8(raw: &str) -> Result<String> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (
                (bytes[i + 1] as char).to_digit(16),
                (bytes[i + 2] as char).to_digit(16),
            )
        {
            out.push(((hi << 4) | lo) as u8);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8(out).context("invalid UTF-8 in percent-encoded PostgreSQL DSN parameter")
}

fn split_uri_after_authority_query(uri: &str) -> (&str, Option<&str>) {
    let scheme_end = if uri.starts_with("postgres://") {
        "postgres://".len()
    } else if uri.starts_with("postgresql://") {
        "postgresql://".len()
    } else {
        0
    };
    let after_scheme = &uri[scheme_end..];
    let authority_end = after_scheme
        .find('@')
        .map_or(scheme_end, |at| scheme_end + at + 1);
    if let Some(rel_q) = uri[authority_end..].find('?') {
        let q_idx = authority_end + rel_q;
        (&uri[..q_idx], Some(&uri[q_idx + 1..]))
    } else {
        (uri, None)
    }
}

fn strip_kv_dsn_tls_params(dsn: &str) -> ParsedDsnExtras {
    let mut chars = dsn.char_indices().peekable();
    let mut kept = String::new();
    let mut sslmode = None;
    let mut sslrootcert = None;
    while let Some(&(idx, ch)) = chars.peek() {
        if ch.is_whitespace() {
            chars.next();
            continue;
        }
        let start = idx;
        let mut key_end = dsn.len();
        while let Some(&(i, c)) = chars.peek() {
            if c == '=' || c.is_whitespace() {
                key_end = i;
                break;
            }
            chars.next();
        }
        let key = &dsn[start..key_end];
        while chars.peek().is_some_and(|&(_, c)| c.is_whitespace()) {
            chars.next();
        }
        if !chars.peek().is_some_and(|&(_, c)| c == '=') {
            if !kept.is_empty() {
                kept.push(' ');
            }
            kept.push_str(&dsn[start..]);
            break;
        }
        chars.next();
        while chars.peek().is_some_and(|&(_, c)| c.is_whitespace()) {
            chars.next();
        }
        let mut unquoted = String::new();
        let mut val_end = dsn.len();
        if chars.peek().is_some_and(|&(_, c)| c == '\'') {
            chars.next();
            while let Some((i, c)) = chars.next() {
                if c == '\\' {
                    if let Some((ni, nc)) = chars.next() {
                        unquoted.push(nc);
                        val_end = ni + nc.len_utf8();
                    }
                } else if c == '\'' {
                    val_end = i + 1;
                    break;
                } else {
                    unquoted.push(c);
                    val_end = i + c.len_utf8();
                }
            }
        } else {
            while let Some(&(i, c)) = chars.peek() {
                if c.is_whitespace() {
                    val_end = i;
                    break;
                }
                chars.next();
                if c == '\\' {
                    if let Some((ni, nc)) = chars.next() {
                        unquoted.push(nc);
                        val_end = ni + nc.len_utf8();
                    }
                } else {
                    unquoted.push(c);
                    val_end = i + c.len_utf8();
                }
            }
        }
        if key.eq_ignore_ascii_case("sslmode") {
            let trimmed = unquoted.trim();
            if !trimmed.is_empty() {
                sslmode = Some(trimmed.to_string());
            }
        } else if key.eq_ignore_ascii_case("sslrootcert") {
            let trimmed = unquoted.trim();
            if !trimmed.is_empty() {
                sslrootcert = Some(trimmed.to_string());
            }
        } else {
            if !kept.is_empty() {
                kept.push(' ');
            }
            kept.push_str(&dsn[start..val_end]);
        }
    }
    ParsedDsnExtras {
        cleaned_dsn: kept,
        sslmode,
        sslrootcert,
    }
}

fn parse_dsn_tls_params(database_url: &str) -> Result<ParsedDsnExtras> {
    let trimmed = database_url.trim();
    if trimmed.starts_with("postgres://") || trimmed.starts_with("postgresql://") {
        let (base, query_opt) = split_uri_after_authority_query(trimmed);
        let mut kept: Vec<&str> = Vec::new();
        let mut sslmode = None;
        let mut sslrootcert = None;
        if let Some(query) = query_opt {
            for pair in query.split('&') {
                if pair.is_empty() {
                    continue;
                }
                if let Some((raw_k, raw_v)) = pair.split_once('=') {
                    let k = percent_decode_utf8(raw_k)?;
                    if k.eq_ignore_ascii_case("sslmode") {
                        let v = percent_decode_utf8(raw_v)?;
                        let tv = v.trim();
                        if !tv.is_empty() {
                            sslmode = Some(tv.to_string());
                        }
                        continue;
                    }
                    if k.eq_ignore_ascii_case("sslrootcert") {
                        let v = percent_decode_utf8(raw_v)?;
                        let tv = v.trim();
                        if !tv.is_empty() {
                            sslrootcert = Some(tv.to_string());
                        }
                        continue;
                    }
                }
                kept.push(pair);
            }
        }
        let mut cleaned = base.to_string();
        if !kept.is_empty() {
            cleaned.push('?');
            cleaned.push_str(&kept.join("&"));
        }
        Ok(ParsedDsnExtras {
            cleaned_dsn: cleaned,
            sslmode,
            sslrootcert,
        })
    } else {
        Ok(strip_kv_dsn_tls_params(trimmed))
    }
}

fn build_root_store(ca_cert_path: Option<&str>) -> Result<RootCertStore> {
    let mut roots = RootCertStore::empty();
    if let Some(raw_path) = ca_cert_path.map(str::trim).filter(|s| !s.is_empty()) {
        let path = Path::new(raw_path);
        let iter = CertificateDer::pem_file_iter(path)
            .with_context(|| format!("read PostgreSQL CA certificate file {}", path.display()))?;
        let mut added = 0usize;
        for cert in iter {
            let der =
                cert.with_context(|| format!("parse PEM certificate in {}", path.display()))?;
            roots
                .add(der)
                .with_context(|| format!("add CA certificate from {}", path.display()))?;
            added += 1;
        }
        if added == 0 {
            bail!(
                "no PEM certificates found in PostgreSQL CA file {}",
                path.display()
            );
        }
    } else {
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    }
    Ok(roots)
}

fn spawn_notify_task<S, T>(
    mut connection: tokio_postgres::Connection<S, T>,
    tx: mpsc::UnboundedSender<String>,
    label: &'static str,
) -> tokio::task::JoinHandle<()>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    tokio::spawn(async move {
        loop {
            match poll_fn(|cx| connection.poll_message(cx)).await {
                Some(Ok(AsyncMessage::Notification(n))) => {
                    if tx.send(n.payload().to_string()).is_err() {
                        break;
                    }
                }
                Some(Ok(_)) => {}
                Some(Err(err)) => {
                    tracing::error!(label = label, error = %err, "postgres notification stream error");
                    break;
                }
                None => break,
            }
        }
    })
}

impl PgTlsConfig {
    pub fn from_env_and_url(database_url: &str) -> Result<Self> {
        let env_mode = std::env::var("RECALL_TEAM_DB_TLS_MODE").ok();
        let env_ca = std::env::var("RECALL_TEAM_DB_CA_CERT").ok();
        Self::from_parts(database_url, env_mode.as_deref(), env_ca.as_deref())
    }

    pub fn from_parts(
        database_url: &str,
        mode_override: Option<&str>,
        ca_cert_path: Option<&str>,
    ) -> Result<Self> {
        let trimmed_mode = mode_override.map(str::trim).filter(|s| !s.is_empty());
        let extras = parse_dsn_tls_params(database_url)?;
        let effective_ca = ca_cert_path
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .or(extras.sslrootcert.as_deref());

        let mode = if let Some(raw) = trimmed_mode {
            PgTlsMode::parse(raw)?
        } else if let Some(raw) = extras.sslmode.as_deref() {
            PgTlsMode::parse(raw)?
        } else if effective_ca.is_some() {
            PgTlsMode::VerifyFull
        } else {
            PgTlsMode::Disable
        };

        let mut pg_config = PgConfig::from_str(&extras.cleaned_dsn)
            .context("parse PostgreSQL connection string")?;
        if trimmed_mode.is_none()
            && mode == PgTlsMode::Disable
            && pg_config.get_ssl_mode() == PgSslMode::Require
        {
            bail!("refusing to downgrade PostgreSQL TLS mode from require to disable");
        }
        pg_config.ssl_mode(mode.tokio_pg_sslmode());

        let client_config = match mode {
            PgTlsMode::Disable => None,
            PgTlsMode::Prefer | PgTlsMode::VerifyFull => {
                let roots = build_root_store(effective_ca)?;
                let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
                Some(
                    ClientConfig::builder_with_provider(provider)
                        .with_safe_default_protocol_versions()
                        .context("configure rustls protocol versions")?
                        .with_root_certificates(roots)
                        .with_no_client_auth(),
                )
            }
            PgTlsMode::VerifyCa => {
                let roots = Arc::new(build_root_store(effective_ca)?);
                let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
                let verifier = Arc::new(VerifyCaChainVerifier::new(
                    Arc::clone(&roots),
                    Arc::clone(&provider),
                )?);
                Some(
                    ClientConfig::builder_with_provider(provider)
                        .with_safe_default_protocol_versions()
                        .context("configure rustls protocol versions")?
                        .dangerous()
                        .with_custom_certificate_verifier(verifier)
                        .with_no_client_auth(),
                )
            }
        };

        Ok(Self {
            pg_config,
            mode,
            client_config,
        })
    }

    pub fn mode(&self) -> PgTlsMode {
        self.mode
    }

    pub async fn connect_client(&self) -> Result<Client> {
        if let Some(tls_cfg) = &self.client_config {
            let (client, connection) = self
                .pg_config
                .connect(MakeRustlsConnect::new(tls_cfg.clone()))
                .await
                .context("connect to postgres with TLS")?;
            tokio::spawn(async move {
                if let Err(err) = connection.await {
                    tracing::error!(error = %err, "postgres TLS connection error");
                }
            });
            Ok(client)
        } else {
            let (client, connection) = self
                .pg_config
                .connect(NoTls)
                .await
                .context("connect to postgres")?;
            tokio::spawn(async move {
                if let Err(err) = connection.await {
                    tracing::error!(error = %err, "postgres connection error");
                }
            });
            Ok(client)
        }
    }

    pub async fn connect_notification_stream(
        &self,
    ) -> Result<(
        Client,
        mpsc::UnboundedReceiver<String>,
        tokio::task::JoinHandle<()>,
    )> {
        let (tx, rx) = mpsc::unbounded_channel::<String>();
        if let Some(tls_cfg) = &self.client_config {
            let (client, connection) = self
                .pg_config
                .connect(MakeRustlsConnect::new(tls_cfg.clone()))
                .await
                .context("connect postgres TLS notification listener")?;
            Ok((
                client,
                rx,
                spawn_notify_task(connection, tx, "postgres TLS listener"),
            ))
        } else {
            let (client, connection) = self
                .pg_config
                .connect(NoTls)
                .await
                .context("connect postgres notification listener")?;
            Ok((
                client,
                rx,
                spawn_notify_task(connection, tx, "postgres listener"),
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tls_mode_precedence_and_url_normalization() {
        let ok = |u, m| PgTlsConfig::from_parts(u, m, None).unwrap();
        let qp = ok(
            "postgres://u:ab?cd@db.internal:5432/recall?sslmode=require",
            None,
        );
        assert_eq!(qp.mode(), PgTlsMode::VerifyFull);
        assert_eq!(qp.pg_config.get_password(), Some(b"ab?cd".as_slice()));
        let hp = ok(
            "postgres://u:a#b@db.internal:5432/recall?sslmode=require",
            None,
        );
        assert_eq!(hp.mode(), PgTlsMode::VerifyFull);
        assert_eq!(hp.pg_config.get_password(), Some(b"a#b".as_slice()));
        let kv = ok(
            "host=db.internal port=5432 user=u password='ab?cd' dbname=recall sslmode=verify-ca",
            None,
        );
        assert_eq!(kv.mode(), PgTlsMode::VerifyCa);
        assert_eq!(kv.pg_config.get_password(), Some(b"ab?cd".as_slice()));
        assert_eq!(
            parse_dsn_tls_params(
                "postgres://u:pw@db.internal/recall?sslmode=verify-full&sslrootcert=%2Fetc%2Fmy%20ca%2Froot.pem"
            )
            .unwrap()
            .sslrootcert
            .as_deref(),
            Some("/etc/my ca/root.pem")
        );
        assert_eq!(
            parse_dsn_tls_params(
                "host=db.internal dbname=recall sslmode=verify-ca sslrootcert='/tmp/证书/ca.pem'"
            )
            .unwrap()
            .sslrootcert
            .as_deref(),
            Some("/tmp/证书/ca.pem")
        );
        let esc = parse_dsn_tls_params(
            r"host=db.internal dbname=recall sslmode=verify-ca sslrootcert=/etc/my\ ca/root.pem",
        )
        .unwrap();
        assert_eq!(esc.sslrootcert.as_deref(), Some("/etc/my ca/root.pem"));
        assert_eq!(esc.cleaned_dsn, "host=db.internal dbname=recall");
    }
}
