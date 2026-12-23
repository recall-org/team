use std::fs::{self, File};
use std::path::PathBuf;
use std::process::Command;
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use team_proto::api::{
    IngestSessionPayload, MeResponse, RetractOutcome, RetractRequest, RetractResponse,
};

use crate::config::{self, EnabledProjectState, TeamClientConfig};
use crate::http::{build_agent, fetch_me};
use crate::keychain::load_token;
use crate::sync::recall_bin;

#[derive(Deserialize)]
#[serde(tag = "operation")]
pub(crate) enum Notification {
    #[serde(rename = "deliver_retraction")]
    Deliver {
        index_id: String,
        operation_id: String,
        session_key: String,
    },
}

#[derive(Deserialize)]
struct Record {
    operation_id: String,
    session_key: String,
}

#[derive(Deserialize)]
struct Page {
    protocol_version: u32,
    retraction_version: u32,
    index_id: String,
    reset: bool,
    records: Vec<Record>,
    has_more: bool,
}

fn path() -> Result<PathBuf> {
    Ok(config::recall_config_dir()?.join("team-retractions.sqlite3"))
}

pub(crate) fn account(cfg: &TeamClientConfig) -> String {
    hex::encode(Sha256::digest(format!(
        "{}\0{}",
        cfg.server_url.trim_end_matches('/'),
        cfg.user_id
    )))
}

pub(crate) fn key(id: &str) -> String {
    hex::encode(Sha256::digest(id.as_bytes()))
}

fn open() -> Result<Connection> {
    let path = path()?;
    fs::create_dir_all(path.parent().unwrap())?;
    let mut options = File::options();
    options.create(true).truncate(false).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options
        .open(&path)
        .with_context(|| format!("open {}", path.display()))?;
    let db = Connection::open(&path)?;
    db.execute_batch(
        "CREATE TABLE IF NOT EXISTS uploads (
            index_id TEXT NOT NULL, session_key TEXT NOT NULL, session_id TEXT NOT NULL,
            account TEXT NOT NULL, project_id TEXT NOT NULL,
            PRIMARY KEY(index_id,session_key,account,project_id)
         );
         CREATE TABLE IF NOT EXISTS operations (
            operation_id TEXT PRIMARY KEY, index_id TEXT NOT NULL, session_key TEXT NOT NULL
         );
         CREATE INDEX IF NOT EXISTS withdrawn_sessions ON operations(session_key);
         CREATE TABLE IF NOT EXISTS deliveries (
            operation_id TEXT NOT NULL, account TEXT NOT NULL, project_id TEXT NOT NULL,
            session_id TEXT NOT NULL, state TEXT NOT NULL,
            PRIMARY KEY(operation_id,account,project_id)
         );
         CREATE TABLE IF NOT EXISTS progress (
            singleton INTEGER PRIMARY KEY CHECK(singleton = 1), cursor TEXT
         );",
    )
    .with_context(|| format!("initialize {}", path.display()))?;
    Ok(db)
}

fn read_page(after: Option<&str>) -> Result<Option<Page>> {
    let mut cmd = Command::new(recall_bin());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(windows_sys::Win32::System::Threading::CREATE_NO_WINDOW);
    }
    cmd.args(["session", "retractions"]);
    if let Some(cursor) = after {
        cmd.args(["--after", cursor]);
    }
    let out = cmd.output().map_err(|err| {
        crate::sync::map_recall_spawn_error(err, "run recall session retractions")
    })?;
    if !out.status.success() {
        if out.status.code() == Some(2)
            && String::from_utf8_lossy(&out.stderr)
                .contains("unrecognized subcommand 'retractions'")
        {
            return Ok(None);
        }
        bail!("recall session retractions failed ({})", out.status);
    }
    let page: Page =
        serde_json::from_slice(&out.stdout).context("read recall session retractions")?;
    ensure!(
        page.protocol_version == 2 && page.retraction_version == 1 && !page.index_id.is_empty(),
        "unsupported Recall retraction protocol"
    );
    Ok(Some(page))
}

fn replay(db: &mut Connection) -> Result<Option<String>> {
    let mut after: Option<String> = db
        .query_row("SELECT cursor FROM progress", [], |row| row.get(0))
        .optional()?
        .flatten();
    let mut index = None;
    loop {
        let Some(page) = read_page(after.as_deref())? else {
            ensure!(index.is_none(), "Recall changed during replay");
            return Ok(None);
        };
        ensure!(
            index.as_ref().is_none_or(|id| id == &page.index_id)
                && (!page.reset || index.is_none()),
            "Recall index changed during replay"
        );
        if page.records.is_empty() && !page.reset && !page.has_more {
            return Ok(Some(page.index_id));
        }
        if page.reset {
            after = None;
        }
        let previous = after.clone();
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        for record in page.records {
            ensure!(
                !record.operation_id.is_empty() && record.session_key.len() == 64,
                "invalid retraction record"
            );
            if tx.execute(
                "INSERT INTO operations VALUES (?1,?2,?3) ON CONFLICT DO NOTHING",
                params![record.operation_id, page.index_id, record.session_key],
            )? != 0
            {
                tx.execute(
                    "INSERT INTO deliveries
                     SELECT ?1, account, project_id, session_id, 'pending' FROM uploads
                     WHERE index_id=?2 AND session_key=?3",
                    params![record.operation_id, page.index_id, record.session_key],
                )?;
            }
            after = Some(record.operation_id);
        }
        ensure!(
            !page.has_more || previous != after,
            "Recall retraction cursor did not advance"
        );
        tx.execute("INSERT OR REPLACE INTO progress VALUES (1,?1)", [&after])?;
        tx.commit()?;
        if !page.has_more {
            return Ok(Some(page.index_id));
        }
        index = Some(page.index_id);
    }
}

pub(crate) struct Uploads {
    pub(crate) db: Connection,
    pub(crate) index: Option<String>,
    verified: bool,
}

impl Uploads {
    pub(crate) fn start() -> Result<Self> {
        let mut db = open()?;
        let index = replay(&mut db)?;
        if index.is_none() {
            eprintln!(
                "This Recall version cannot replay retractions. Upgrade Recall to track withdrawals."
            );
        }
        Ok(Self {
            db,
            index,
            verified: false,
        })
    }

    pub(crate) fn prepare(
        &mut self,
        cfg: &TeamClientConfig,
        token: &str,
        project: &EnabledProjectState,
        selector: &str,
        sessions: &mut Vec<IngestSessionPayload>,
    ) -> Result<usize> {
        if !self.verified {
            let me = fetch_me(&cfg.server_url, token)?;
            if me.user_id == cfg.user_id
                && !me
                    .projects
                    .iter()
                    .any(|p| p.project_id == project.project_id)
            {
                crate::http::apply_revocation(
                    &cfg.server_url,
                    token,
                    &team_proto::federation::TeamErrorCode::ProjectRevoked,
                    Some(&project.canonical_remote),
                )?;
                bail!("Team access to {} was revoked.", project.canonical_remote);
            }
            ensure!(
                me.user_id == cfg.user_id
                    && me
                        .projects
                        .iter()
                        .any(|p| p.project_id == project.project_id
                            && p.canonical_remote == project.canonical_remote
                            && (p.canonical_remote == selector
                                || p.aliases.iter().any(|a| a == selector))),
                "The Team account or project changed. Check the project before syncing again."
            );
            self.verified = true;
        }
        if let Some(index) = &self.index {
            let owner = account(cfg);
            let tx = self
                .db
                .transaction_with_behavior(TransactionBehavior::Immediate)?;
            for session in &*sessions {
                tx.execute(
                    "INSERT OR IGNORE INTO uploads
                     SELECT ?1,?2,?3,?4,?5 WHERE NOT EXISTS (SELECT 1 FROM operations WHERE session_key=?2)",
                    params![index, key(&session.session_id), session.session_id, owner, project.project_id],
                )?;
            }
            tx.commit()?;
            ensure!(
                replay(&mut self.db)? == self.index,
                "Recall index changed during upload"
            );
        }
        let before = sessions.len();
        let mut withdrawn = self
            .db
            .prepare("SELECT 1 FROM operations WHERE session_key=?1")?;
        let mut keep = Vec::with_capacity(before);
        for session in sessions.drain(..) {
            if !withdrawn.exists([key(&session.session_id)])? {
                keep.push(session);
            }
        }
        *sessions = keep;
        Ok(before - sessions.len())
    }
}

#[derive(Default, Serialize)]
pub(crate) struct Summary {
    pending: usize,
    deleted: usize,
    anonymized: usize,
    action_required: usize,
    unconfirmed: usize,
    paused: usize,
}

impl Summary {
    fn load(db: &Connection, cfg: Option<&TeamClientConfig>, op: Option<&str>) -> Result<Self> {
        let mut summary = Self::default();
        let mut stmt = db.prepare(
            "SELECT CASE WHEN d.account IS NULL THEN 'unconfirmed'
                         WHEN d.account IS NOT ?1 AND d.state IN ('pending','action_required') THEN 'paused'
                         WHEN d.account IS NOT ?1 AND ?2 IS NULL THEN 'hidden'
                         ELSE d.state END, count(*)
             FROM operations o LEFT JOIN deliveries d USING(operation_id)
             WHERE ?2 IS NULL OR o.operation_id=?2 GROUP BY 1",
        )?;
        let mut rows = stmt.query(params![cfg.map(account), op])?;
        while let Some(row) = rows.next()? {
            let count = usize::try_from(row.get::<_, i64>(1)?)?;
            match row.get::<_, String>(0)?.as_str() {
                "pending" => summary.pending = count,
                "deleted" => summary.deleted = count,
                "anonymized" => summary.anonymized = count,
                "action_required" => summary.action_required = count,
                "paused" => summary.paused = count,
                "hidden" => {}
                _ => summary.unconfirmed = count,
            }
        }
        Ok(summary)
    }

    fn outcome(&self) -> &'static str {
        if self.action_required + self.paused > 0 {
            "action_required"
        } else if self.pending > 0 {
            "pending"
        } else if self.unconfirmed > 0 {
            "unconfirmed"
        } else if self.anonymized > 0 {
            "anonymized"
        } else if self.deleted > 0 {
            "deleted"
        } else {
            "unconfirmed"
        }
    }

    pub(crate) fn print(&self) {
        let Self {
            pending,
            deleted,
            anonymized,
            action_required,
            unconfirmed,
            paused,
        } = *self;
        if pending + deleted + anonymized + action_required + unconfirmed + paused == 0 {
            return;
        }
        println!(
            "Retractions: {pending} pending, {deleted} deleted, {anonymized} anonymized pending maintainer action, {action_required} need attention, {unconfirmed} unconfirmed, {paused} paused"
        );
        if paused > 0 {
            println!("Sign in to the original account to resume paused retractions.");
        }
        if action_required > 0 {
            println!("Check Team access and server compatibility, then run `recall team sync`.");
        }
        if unconfirmed > 0 {
            println!("Team could not confirm removal. Check the original Team project.");
        }
    }
}

pub(crate) fn status(cfg: Option<&TeamClientConfig>) -> Result<Summary> {
    if !path()?.try_exists()? {
        return Ok(Summary::default());
    }
    let db = Connection::open_with_flags(path()?, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    Summary::load(&db, cfg, None)
}

fn post(
    agent: &ureq::Agent,
    cfg: &TeamClientConfig,
    token: &str,
    req: &RetractRequest,
) -> Result<&'static str> {
    let mut response = agent
        .post(format!(
            "{}/v1/sessions/retract",
            cfg.server_url.trim_end_matches('/')
        ))
        .config()
        .max_redirects(0)
        .build()
        .header("Authorization", &format!("Bearer {token}"))
        .send_json(req)?;
    if response.status().as_u16() != 200 {
        return Ok(
            if response.status().is_client_error()
                && !matches!(response.status().as_u16(), 408 | 429)
            {
                "action_required"
            } else {
                "pending"
            },
        );
    }
    let body = response.body_mut().read_to_vec()?;
    let Ok(reply) = serde_json::from_slice::<RetractResponse>(&body) else {
        return Ok("action_required");
    };
    if reply.operation_id != req.operation_id
        || reply.project_id != req.project_id
        || reply.session_id != req.session_id
    {
        return Ok("action_required");
    }
    Ok(match reply.outcome {
        RetractOutcome::Deleted => "deleted",
        RetractOutcome::AnonymizedPendingMaintainer => "anonymized",
        RetractOutcome::NotFound => "unconfirmed",
    })
}

fn deliver(db: &Connection, op: Option<&str>) -> Result<Summary> {
    let guard = config::acquire_config_lock()?;
    let Some(cfg) = config::load_config()? else {
        return Summary::load(db, None, op);
    };
    let owner = account(&cfg);
    let mut stmt = db.prepare(
        "SELECT operation_id,project_id,session_id FROM deliveries
         WHERE account=?1 AND state IN ('pending','action_required') AND (?2 IS NULL OR operation_id=?2)",
    )?;
    let pending = stmt
        .query_map(params![owner, op], |row| {
            Ok(RetractRequest {
                user_id: cfg.user_id.clone(),
                operation_id: row.get(0)?,
                project_id: row.get(1)?,
                session_id: row.get(2)?,
            })
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    if !pending.is_empty() {
        let Some(token) = load_token(&cfg.server_url)? else {
            return Summary::load(db, None, op);
        };
        drop(guard);
        let agent = build_agent(Duration::from_secs(2))?;
        let response = agent
            .get(format!("{}/v1/me", cfg.server_url.trim_end_matches('/')))
            .config()
            .max_redirects(0)
            .build()
            .header("Authorization", &format!("Bearer {token}"))
            .call();
        let me = match response {
            Ok(mut resp) if resp.status().is_success() => {
                let Ok(body) = resp.body_mut().read_to_vec() else {
                    return Summary::load(db, Some(&cfg), op);
                };
                serde_json::from_slice::<MeResponse>(&body).ok()
            }
            Ok(resp)
                if resp.status().is_client_error()
                    && !matches!(resp.status().as_u16(), 408 | 429) =>
            {
                None
            }
            _ => return Summary::load(db, Some(&cfg), op),
        };
        for req in pending {
            let _config = config::acquire_config_lock()?;
            if config::load_config()?.as_ref().map(account).as_ref() != Some(&owner)
                || load_token(&cfg.server_url)?.as_ref() != Some(&token)
            {
                break;
            }
            let state = if me.as_ref().is_some_and(|m| {
                m.user_id == cfg.user_id
                    && m.projects.iter().any(|p| p.project_id == req.project_id)
            }) {
                post(&agent, &cfg, &token, &req).unwrap_or("pending")
            } else {
                "action_required"
            };
            db.execute(
                "UPDATE deliveries SET state=?1 WHERE operation_id=?2 AND account=?3
                 AND project_id=?4 AND state IN ('pending','action_required')",
                params![state, req.operation_id, owner, req.project_id],
            )?;
        }
    }
    Summary::load(db, Some(&cfg), op)
}

pub(crate) fn retry() -> Result<Summary> {
    let mut db = open()?;
    let result = replay(&mut db);
    let summary = deliver(&db, None)?;
    result?;
    Ok(summary)
}

pub(crate) fn immediate(index: &str, operation: &str, session_key: &str) -> Result<&'static str> {
    let mut db = open()?;
    replay(&mut db)?;
    if !db
        .prepare(
            "SELECT 1 FROM operations WHERE index_id=?1 AND operation_id=?2 AND session_key=?3",
        )?
        .exists(params![index, operation, session_key])?
    {
        return Ok("unconfirmed");
    }
    Ok(deliver(&db, Some(operation))?.outcome())
}
