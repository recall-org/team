use std::collections::BTreeMap;
use std::ops::{Deref, DerefMut};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use tokio::sync::{Mutex as AsyncMutex, OwnedSemaphorePermit, Semaphore};
use tokio_postgres::Client;
use tracing::info;

use crate::db_tls::PgTlsConfig;
use crate::schema_migrations::{LATEST_MIGRATION_VERSION, MIGRATIONS};

pub const DEFAULT_DB_POOL_SIZE: usize = 32;
pub const MIN_DB_POOL_SIZE: usize = 1;
pub const MAX_DB_POOL_SIZE: usize = 256;
pub const DEFAULT_DB_ACQUIRE_TIMEOUT_MS: u64 = 5_000;
pub const MIN_DB_ACQUIRE_TIMEOUT_MS: u64 = 100;
pub const MAX_DB_ACQUIRE_TIMEOUT_MS: u64 = 60_000;
pub const DEFAULT_DB_STATEMENT_TIMEOUT_MS: u64 = 15_000;
pub const MIN_DB_STATEMENT_TIMEOUT_MS: u64 = 200;
pub const MAX_DB_STATEMENT_TIMEOUT_MS: u64 = 300_000;
pub const DEFAULT_DB_LOCK_TIMEOUT_MS: u64 = 5_000;
pub const DEFAULT_DB_BOOTSTRAP_LOCK_TIMEOUT_MS: u64 = 15_000;
pub const MIN_DB_LOCK_TIMEOUT_MS: u64 = 100;
pub const MAX_DB_LOCK_TIMEOUT_MS: u64 = 60_000;
pub const DEFAULT_DB_IDLE_IN_TX_TIMEOUT_MS: u64 = 30_000;
pub const MIN_DB_IDLE_IN_TX_TIMEOUT_MS: u64 = 1_000;
pub const MAX_DB_IDLE_IN_TX_TIMEOUT_MS: u64 = 300_000;
pub const SCHEMA_BOOTSTRAP_LOCK_KEY: i64 = 8_192_004_719_283_746_101;
pub const DB_POOL_ACQUIRE_TIMEOUT_MSG: &str = "database connection pool acquire timeout";

pub fn clamp_pool_size(size: usize) -> usize {
    size.clamp(MIN_DB_POOL_SIZE, MAX_DB_POOL_SIZE)
}

pub fn clamp_acquire_timeout_ms(ms: u64) -> u64 {
    ms.clamp(MIN_DB_ACQUIRE_TIMEOUT_MS, MAX_DB_ACQUIRE_TIMEOUT_MS)
}

fn env_clamped_ms(name: &str, default: u64, min: u64, max: u64) -> u64 {
    std::env::var(name)
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .map(|v| v.clamp(min, max))
        .unwrap_or(default)
}

fn env_acquire_timeout() -> Duration {
    Duration::from_millis(env_clamped_ms(
        "RECALL_TEAM_DB_ACQUIRE_TIMEOUT_MS",
        DEFAULT_DB_ACQUIRE_TIMEOUT_MS,
        MIN_DB_ACQUIRE_TIMEOUT_MS,
        MAX_DB_ACQUIRE_TIMEOUT_MS,
    ))
}

fn session_settings_sql() -> String {
    let stmt_ms = env_clamped_ms(
        "RECALL_TEAM_DB_STATEMENT_TIMEOUT_MS",
        DEFAULT_DB_STATEMENT_TIMEOUT_MS,
        MIN_DB_STATEMENT_TIMEOUT_MS,
        MAX_DB_STATEMENT_TIMEOUT_MS,
    );
    let lock_ms = env_clamped_ms(
        "RECALL_TEAM_DB_LOCK_TIMEOUT_MS",
        DEFAULT_DB_LOCK_TIMEOUT_MS,
        MIN_DB_LOCK_TIMEOUT_MS,
        MAX_DB_LOCK_TIMEOUT_MS,
    );
    let idle_ms = env_clamped_ms(
        "RECALL_TEAM_DB_IDLE_IN_TX_TIMEOUT_MS",
        DEFAULT_DB_IDLE_IN_TX_TIMEOUT_MS,
        MIN_DB_IDLE_IN_TX_TIMEOUT_MS,
        MAX_DB_IDLE_IN_TX_TIMEOUT_MS,
    );
    format!(
        "SET statement_timeout = '{stmt_ms}ms';\nSET lock_timeout = '{lock_ms}ms';\nSET idle_in_transaction_session_timeout = '{idle_ms}ms';\nSET gin_pending_list_limit = '128kB';"
    )
}

fn validate_search_path(schema: &str) -> Result<()> {
    if schema.is_empty()
        || !schema
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_')
    {
        bail!("invalid search_path schema identifier: {schema}");
    }
    Ok(())
}

pub fn classify_pg_error(err: &tokio_postgres::Error) -> (bool, String) {
    if let Some(db_err) = err.as_db_error() {
        let code = db_err.code().code();
        let is_busy = matches!(code, "40P01" | "40001" | "55P03" | "53300");
        return (is_busy, format!("SQLSTATE {code}: {}", db_err.message()));
    }
    (false, format!("{err:?}"))
}

fn validate_applied_migrations(applied: &BTreeMap<i64, (String, String)>) -> Result<bool> {
    for (&version, (name, checksum)) in applied {
        if version > LATEST_MIGRATION_VERSION {
            bail!(
                "database schema version {version} is newer than this server binary ({LATEST_MIGRATION_VERSION}); upgrade recall-team-server"
            );
        }
        let Some(expected) = MIGRATIONS.iter().find(|m| m.version == version) else {
            bail!("unknown applied database migration version {version} ({name})");
        };
        let expected_checksum = expected.checksum();
        if checksum != &expected_checksum {
            bail!(
                "checksum mismatch for database migration {version} ({name}): expected {expected_checksum}, found {checksum}"
            );
        }
    }
    Ok(MIGRATIONS.iter().all(|m| applied.contains_key(&m.version)))
}

async fn read_applied_migrations(client: &Client) -> Result<BTreeMap<i64, (String, String)>> {
    let rows = client
        .query(
            "SELECT version, name, checksum FROM schema_migrations ORDER BY version ASC",
            &[],
        )
        .await
        .context("read schema_migrations")?;
    let mut applied = BTreeMap::new();
    for row in rows {
        let version: i64 = row.get(0);
        let name: String = row.get(1);
        let checksum: String = row.get(2);
        applied.insert(version, (name, checksum));
    }
    Ok(applied)
}

async fn is_schema_at_current_version(client: &Client, search_path: Option<&str>) -> Result<bool> {
    if let Some(schema) = search_path {
        let exists = client
            .query_opt(
                "SELECT 1 FROM pg_namespace WHERE nspname = lower($1)",
                &[&schema],
            )
            .await
            .context("check target schema existence")?
            .is_some();
        if !exists {
            return Ok(false);
        }
        client
            .batch_execute(&format!("SET search_path TO {schema};"))
            .await
            .context("set search_path for schema version check")?;
    }
    let tbl: Option<String> = client
        .query_one(
            "SELECT CASE WHEN current_schema() IS NULL THEN NULL ELSE to_regclass(format('%I.schema_migrations', current_schema()))::text END",
            &[],
        )
        .await
        .context("check schema_migrations table")?
        .get(0);
    if tbl.is_none() {
        return Ok(false);
    }
    let applied = read_applied_migrations(client).await?;
    validate_applied_migrations(&applied)
}

async fn bootstrap_schema_if_needed(client: &Client, search_path: Option<&str>) -> Result<()> {
    if is_schema_at_current_version(client, search_path).await? {
        return Ok(());
    }
    let ddl_lock_ms = env_clamped_ms(
        "RECALL_TEAM_DB_BOOTSTRAP_LOCK_TIMEOUT_MS",
        DEFAULT_DB_BOOTSTRAP_LOCK_TIMEOUT_MS,
        MIN_DB_LOCK_TIMEOUT_MS,
        MAX_DB_LOCK_TIMEOUT_MS,
    );
    client
        .batch_execute("BEGIN;\nSET LOCAL statement_timeout = '300000ms';")
        .await
        .context("begin schema bootstrap")?;
    let res: Result<()> = async {
        client
            .query_one(
                "SELECT pg_advisory_xact_lock($1)",
                &[&SCHEMA_BOOTSTRAP_LOCK_KEY],
            )
            .await
            .context("acquire schema bootstrap advisory lock")?;
        client
            .batch_execute(&format!("SET LOCAL lock_timeout = '{ddl_lock_ms}ms';"))
            .await
            .context("set bootstrap lock_timeout")?;
        if let Some(schema) = search_path {
            client
                .batch_execute(&format!(
                    "CREATE SCHEMA IF NOT EXISTS {schema};\nSET search_path TO {schema};"
                ))
                .await
                .context("create isolated postgres schema")?;
        }
        client
            .batch_execute(
                "CREATE TABLE IF NOT EXISTS schema_migrations (
                    version BIGINT PRIMARY KEY,
                    name TEXT NOT NULL,
                    checksum TEXT NOT NULL,
                    applied_at_ms BIGINT NOT NULL
                );",
            )
            .await
            .context("create schema_migrations table")?;
        let applied = read_applied_migrations(client).await?;
        let up_to_date = validate_applied_migrations(&applied)?;
        if !up_to_date {
            for migration in MIGRATIONS {
                if applied.contains_key(&migration.version) {
                    continue;
                }
                for statement in migration.statements {
                    client
                        .batch_execute(statement)
                        .await
                        .with_context(|| {
                            format!(
                                "apply database migration {} ({})",
                                migration.version, migration.name
                            )
                        })?;
                }
                let checksum = migration.checksum();
                client
                    .execute(
                        "INSERT INTO schema_migrations (version, name, checksum, applied_at_ms)
                         VALUES ($1, $2, $3, (EXTRACT(EPOCH FROM clock_timestamp()) * 1000)::BIGINT)",
                        &[&migration.version, &migration.name, &checksum],
                    )
                    .await
                    .with_context(|| {
                        format!(
                            "record database migration {} ({})",
                            migration.version, migration.name
                        )
                    })?;
                info!(
                    version = migration.version,
                    name = migration.name,
                    "applied database migration"
                );
            }
        }
        client
            .batch_execute("COMMIT;")
            .await
            .context("commit schema bootstrap")?;
        Ok(())
    }
    .await;
    if let Err(err) = res {
        let _ = client.batch_execute("ROLLBACK;").await;
        return Err(err);
    }
    Ok(())
}

async fn connect_raw(
    tls: &PgTlsConfig,
    search_path: Option<&str>,
    bootstrap_schema: bool,
    connect_timeout: Duration,
) -> Result<Client> {
    let client = tokio::time::timeout(connect_timeout, tls.connect_client())
        .await
        .map_err(|_| {
            anyhow!(
                "{DB_POOL_ACQUIRE_TIMEOUT_MSG} during connect after {} ms",
                connect_timeout.as_millis()
            )
        })??;
    if let Some(schema) = search_path {
        validate_search_path(schema)?;
    }
    if bootstrap_schema {
        bootstrap_schema_if_needed(&client, search_path)
            .await
            .context("bootstrap team server schema")?;
    } else if let Some(schema) = search_path {
        client
            .batch_execute(&format!("SET search_path TO {schema};"))
            .await
            .context("set isolated postgres search_path")?;
    }
    client
        .batch_execute(&session_settings_sql())
        .await
        .context("configure postgres session settings")?;
    Ok(client)
}

pub async fn connect_db(database_url: &str, search_path: Option<&str>) -> Result<Client> {
    let tls = PgTlsConfig::from_env_and_url(database_url)?;
    connect_raw(&tls, search_path, true, env_acquire_timeout()).await
}

#[derive(Clone)]
pub struct DbPool {
    database_url: Arc<String>,
    tls: Arc<PgTlsConfig>,
    search_path: Option<Arc<String>>,
    max_size: usize,
    acquire_timeout: Duration,
    permits: Arc<Semaphore>,
    idle: Arc<AsyncMutex<Vec<Client>>>,
}

impl DbPool {
    pub async fn connect(
        database_url: &str,
        search_path: Option<&str>,
        max_size: usize,
    ) -> Result<Self> {
        let tls = PgTlsConfig::from_env_and_url(database_url)?;
        Self::connect_with_tls(database_url, search_path, max_size, tls).await
    }

    pub async fn connect_with_tls(
        database_url: &str,
        search_path: Option<&str>,
        max_size: usize,
        tls: PgTlsConfig,
    ) -> Result<Self> {
        if let Some(schema) = search_path {
            validate_search_path(schema)?;
        }
        let max_size = clamp_pool_size(max_size);
        let acquire_timeout = env_acquire_timeout();
        let tls = Arc::new(tls);
        let initial = connect_raw(&tls, search_path, true, acquire_timeout).await?;
        Ok(Self {
            database_url: Arc::new(database_url.to_string()),
            tls,
            search_path: search_path.map(|s| Arc::new(s.to_string())),
            max_size,
            acquire_timeout,
            permits: Arc::new(Semaphore::new(max_size)),
            idle: Arc::new(AsyncMutex::new(vec![initial])),
        })
    }

    pub fn tls_config(&self) -> &Arc<PgTlsConfig> {
        &self.tls
    }

    pub fn with_acquire_timeout_ms(mut self, timeout_ms: u64) -> Self {
        self.acquire_timeout = Duration::from_millis(clamp_acquire_timeout_ms(timeout_ms));
        self
    }

    pub fn max_size(&self) -> usize {
        self.max_size
    }

    pub fn acquire_timeout(&self) -> Duration {
        self.acquire_timeout
    }

    pub fn database_url(&self) -> &str {
        &self.database_url
    }

    pub fn search_path(&self) -> Option<&str> {
        self.search_path.as_deref().map(String::as_str)
    }

    pub async fn get(&self) -> Result<PooledClient> {
        let permit = tokio::time::timeout(
            self.acquire_timeout,
            Arc::clone(&self.permits).acquire_owned(),
        )
        .await
        .map_err(|_| {
            anyhow!(
                "{DB_POOL_ACQUIRE_TIMEOUT_MSG} after {} ms (pool size {})",
                self.acquire_timeout.as_millis(),
                self.max_size
            )
        })?
        .context("db pool closed")?;
        loop {
            let candidate = {
                let mut guard = self.idle.lock().await;
                guard.pop()
            };
            match candidate {
                Some(client) if !client.is_closed() => {
                    return Ok(PooledClient {
                        client: Some(client),
                        idle: Arc::clone(&self.idle),
                        permit: Some(permit),
                    });
                }
                Some(_) => continue,
                None => break,
            }
        }
        let client = connect_raw(
            &self.tls,
            self.search_path.as_deref().map(String::as_str),
            false,
            self.acquire_timeout,
        )
        .await?;
        Ok(PooledClient {
            client: Some(client),
            idle: Arc::clone(&self.idle),
            permit: Some(permit),
        })
    }
}

pub struct PooledClient {
    client: Option<Client>,
    idle: Arc<AsyncMutex<Vec<Client>>>,
    permit: Option<OwnedSemaphorePermit>,
}

impl Deref for PooledClient {
    type Target = Client;

    fn deref(&self) -> &Self::Target {
        self.client.as_ref().expect("pooled client available")
    }
}

impl DerefMut for PooledClient {
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.client.as_mut().expect("pooled client available")
    }
}

impl Drop for PooledClient {
    fn drop(&mut self) {
        let Some(client) = self.client.take() else {
            return;
        };
        let permit = self.permit.take();
        if client.is_closed() {
            drop(permit);
            return;
        }
        if let Ok(mut guard) = self.idle.try_lock() {
            guard.push(client);
            drop(guard);
            drop(permit);
        } else if let Ok(handle) = tokio::runtime::Handle::try_current() {
            let idle = Arc::clone(&self.idle);
            handle.spawn(async move {
                let mut guard = idle.lock().await;
                guard.push(client);
                drop(guard);
                drop(permit);
            });
        } else {
            drop(permit);
        }
    }
}

pub async fn connect_db_pool(
    database_url: &str,
    search_path: Option<&str>,
    max_size: usize,
) -> Result<DbPool> {
    DbPool::connect(database_url, search_path, max_size).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clamp_pool_size_bounds_range() {
        assert_eq!(clamp_pool_size(0), MIN_DB_POOL_SIZE);
        assert_eq!(clamp_pool_size(1), 1);
        assert_eq!(clamp_pool_size(32), DEFAULT_DB_POOL_SIZE);
        assert_eq!(clamp_pool_size(64), 64);
        assert_eq!(clamp_pool_size(256), MAX_DB_POOL_SIZE);
        assert_eq!(clamp_pool_size(512), MAX_DB_POOL_SIZE);
    }

    #[test]
    fn clamp_acquire_timeout_ms_bounds_range() {
        assert_eq!(clamp_acquire_timeout_ms(0), MIN_DB_ACQUIRE_TIMEOUT_MS);
        assert_eq!(clamp_acquire_timeout_ms(99), MIN_DB_ACQUIRE_TIMEOUT_MS);
        assert_eq!(
            clamp_acquire_timeout_ms(5_000),
            DEFAULT_DB_ACQUIRE_TIMEOUT_MS
        );
        assert_eq!(clamp_acquire_timeout_ms(60_000), MAX_DB_ACQUIRE_TIMEOUT_MS);
        assert_eq!(clamp_acquire_timeout_ms(120_000), MAX_DB_ACQUIRE_TIMEOUT_MS);
    }

    #[test]
    fn validate_search_path_rejects_invalid_identifiers() {
        assert!(validate_search_path("valid_schema_1").is_ok());
        assert!(validate_search_path("").is_err());
        assert!(validate_search_path("bad;drop table").is_err());
        assert!(validate_search_path("bad-name").is_err());
    }
}
