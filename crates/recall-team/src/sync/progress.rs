use super::page::{self, Page, hash};
use super::*;
use crate::config::EnabledProjectState;
use crate::retractions::{Uploads, account, key};
use crate::sync_checkpoint::checkpoint_is_prefix_of;
use crate::sync_delta::{
    IncrementalExportRun, SessionCheckpoint, SyncCheckpointStore, ensure_all_sessions_persisted,
    flush_deferred_export_run, ingest_batch_incremental_streaming, load_sync_checkpoints,
};
use anyhow::ensure;
use rusqlite::{Connection, OptionalExtension, params};
use serde::Serialize;
use std::collections::BTreeMap;

#[derive(Default, Serialize, Deserialize)]
struct CopyState {
    checkpoint: Option<SessionCheckpoint>,
    metadata: Option<String>,
    selector: Option<String>,
    held: bool,
    removed: bool,
}

struct Stream {
    account: String,
    project: String,
    index: String,
    remote: String,
    cursor: String,
    reconciling: bool,
    recovering: bool,
}

fn scope(raw: &str) -> Result<String> {
    let selector = crate::daemon::wait::remote_selector(raw).context("Invalid project remote.")?;
    let rest = selector
        .split_once("://")
        .map_or(selector.as_str(), |(_, r)| r);
    let (host, slug) = if selector.contains("://") {
        rest.split_once('/')
    } else {
        rest.split_once(['/', ':'])
    }
    .context("Invalid project remote.")?;
    let slug = slug.trim_matches('/');
    let slug = slug.strip_suffix(".git").unwrap_or(slug);
    ensure!(
        slug.contains('/')
            && !slug
                .split('/')
                .any(|s| s.is_empty() || s == ".." || s == "."),
        "Invalid project remote."
    );
    Ok(format!(
        "{}/{}",
        host.split(':')
            .next()
            .unwrap()
            .trim_end_matches('.')
            .to_ascii_lowercase(),
        slug
    ))
}

impl Stream {
    fn start(
        db: &Connection,
        cfg: &TeamClientConfig,
        state: &EnabledProjectState,
        index: &str,
    ) -> Result<Self> {
        db.execute_batch(
            "CREATE TABLE IF NOT EXISTS change_streams(
    account TEXT,project TEXT,remote TEXT,index_id TEXT,cursor TEXT,reconciling INTEGER,
    PRIMARY KEY(account,project,remote));
    CREATE TABLE IF NOT EXISTS change_recovery(
    account TEXT,project TEXT,remote TEXT,cursor TEXT,
    PRIMARY KEY(account,project,remote));
    CREATE TABLE IF NOT EXISTS change_copies(
    account TEXT,project TEXT,index_id TEXT,session_key TEXT,stable TEXT,state TEXT,
    PRIMARY KEY(account,project,index_id,session_key,stable));
    CREATE INDEX IF NOT EXISTS upload_history ON uploads(session_key);
    CREATE INDEX IF NOT EXISTS change_history ON change_copies(stable);",
        )?;
        let remote = match (&state.remote_selector, checkout(state)) {
            (Some(selector), _) => scope(selector)?,
            (None, Some(dir)) => {
                let origin = raw_repo_remote(dir)?;
                ensure!(
                    normalize_remote(&origin) == state.canonical_remote,
                    "The checkout remote changed. Verify the Team project before syncing."
                );
                scope(&origin)?
            }
            (None, None) => scope(&state.canonical_remote)?,
        };
        let owner = account(cfg);
        let saved: Option<(String, String, bool)> = db
            .query_row(
                "SELECT index_id,cursor,reconciling FROM change_streams
             WHERE account=? AND project=? AND remote=?",
                params![owner, state.project_id, remote],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;
        let (generation, cursor, reconciling) =
            saved.unwrap_or_else(|| (index.into(), "0".into(), true));
        ensure!(
            generation == index,
            "The Recall index changed. Reconcile this project before syncing."
        );
        let recovery: Option<String> = db
            .query_row(
                "SELECT cursor FROM change_recovery WHERE account=? AND project=? AND remote=?",
                params![owner, state.project_id, remote],
                |r| r.get(0),
            )
            .optional()?;
        Ok(Self {
            account: owner,
            project: state.project_id.clone(),
            index: index.into(),
            remote,
            recovering: recovery.is_some(),
            cursor: recovery.unwrap_or(cursor),
            reconciling,
        })
    }

    fn read(&self, db: &Connection, core: Command) -> Result<Vec<u8>> {
        let output = page::command(core, &self.remote, &self.cursor)
            .output()
            .map_err(|err| map_recall_spawn_error(err, "Run recall export --changes"))?;
        if !output.status.success() {
            if String::from_utf8_lossy(&output.stderr)
                .contains("The index is behind the change cursor.")
            {
                db.execute(
                    "INSERT OR REPLACE INTO change_recovery VALUES (?,?,?,'0')",
                    params![self.account, self.project, self.remote],
                )?;
                bail!(
                    "Recall rolled back. The next sync will reconcile {} locally before resuming uploads.",
                    self.remote
                );
            }
            bail!(
                "Recall export failed for {} ({}). Check the Core version and reconcile the project index before resetting progress.",
                self.remote,
                output.status
            );
        }
        Ok(output.stdout)
    }

    fn load(&self, db: &Connection, id: &str, stable: &str) -> Result<Option<CopyState>> {
        let raw: Option<String> = db
            .query_row(
                "SELECT state FROM change_copies
             WHERE account=? AND project=? AND index_id=? AND session_key=? AND stable=?",
                params![self.account, self.project, self.index, key(id), stable],
                |r| r.get(0),
            )
            .optional()?;
        raw.map(|s| serde_json::from_str(&s).map_err(Into::into))
            .transpose()
    }
    fn commit(
        &mut self,
        db: &mut Connection,
        page: Page,
        states: BTreeMap<(String, String), CopyState>,
    ) -> Result<()> {
        if page.changes.is_empty()
            && page.cursor == self.cursor
            && !self.reconciling
            && !self.recovering
        {
            return Ok(());
        }
        let tx = db.transaction()?;
        for ((id, stable), state) in states {
            tx.execute(
                "INSERT OR REPLACE INTO change_copies VALUES (?,?,?,?,?,?)",
                params![
                    self.account,
                    self.project,
                    self.index,
                    key(&id),
                    stable,
                    serde_json::to_string(&state)?
                ],
            )?;
        }
        let more = page.changes.len() == page::LIMIT;
        if self.recovering && more {
            tx.execute(
                "UPDATE change_recovery SET cursor=? WHERE account=? AND project=? AND remote=?",
                params![page.cursor, self.account, self.project, self.remote],
            )?;
        } else {
            if self.recovering {
                tx.execute(
                    "DELETE FROM change_recovery WHERE account=? AND project=? AND remote=?",
                    params![self.account, self.project, self.remote],
                )?;
            }
            self.reconciling &= more;
            tx.execute(
                "INSERT OR REPLACE INTO change_streams VALUES (?,?,?,?,?,?)",
                params![
                    self.account,
                    self.project,
                    self.remote,
                    self.index,
                    page.cursor,
                    self.reconciling
                ],
            )?;
        }
        tx.commit()?;
        self.cursor = page.cursor;
        Ok(())
    }
}

fn metadata(s: &IngestSessionPayload) -> Result<String> {
    Ok(hash(serde_json::to_vec(&(
        &s.source,
        &s.source_id,
        &s.title,
        &s.summary,
        &s.repo_remote,
        s.started_at,
        s.updated_at,
        &s.git_branch,
        &s.head_commit,
    ))?))
}

fn matches_target(cp: &SessionCheckpoint, id: &str) -> bool {
    cp.target_session_id.as_deref().is_none_or(|t| {
        t.strip_prefix(id)
            .and_then(|s| s.strip_prefix("~fork-"))
            .is_some_and(|suffix| {
                suffix.len() == 12
                    && suffix
                        .bytes()
                        .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
            })
    })
}

struct Reconcile<'a> {
    db: &'a Connection,
    stream: &'a Stream,
    legacy: &'a SyncCheckpointStore,
    upgrading: bool,
    invalid_legacy: bool,
}

impl Reconcile<'_> {
    fn classify(
        &self,
        copy: &mut CopyState,
        session: &IngestSessionPayload,
        stable: &str,
        prior_removal: bool,
    ) -> Result<bool> {
        let id = &session.session_id;
        if copy.held {
            return Ok(false);
        }
        let observed = metadata(session)?;
        if self.stream.recovering {
            let unchanged = copy.checkpoint.as_ref().is_some_and(|cp| {
                cp.message_count == session.messages.len()
                    && cp.event_count == session.events.len()
                    && checkpoint_is_prefix_of(cp, session)
                    && copy.metadata.as_ref() == Some(&observed)
            });
            copy.held = !unchanged;
            copy.removed = false;
            return Ok(false);
        }
        if copy.checkpoint.is_none() {
            let (elsewhere, original): (bool, bool) = self.db.query_row(
                "SELECT EXISTS(SELECT 1 FROM change_copies WHERE stable=?1)
                     OR EXISTS(SELECT 1 FROM uploads WHERE session_key=?2 AND (account!=?3 OR project_id!=?4 OR index_id!=?5)),
                 EXISTS(SELECT 1 FROM uploads WHERE session_key=?2 AND account=?3 AND project_id=?4 AND index_id=?5 AND session_id=?6)",
                params![stable,key(id),self.stream.account,self.stream.project,self.stream.index,id],
                |r|Ok((r.get(0)?,r.get(1)?)),
            )?;
            let legacy = self.legacy.sessions.get(id);
            let matched = legacy.is_some_and(|cp| {
                original
                    && cp.revision.is_some()
                    && matches_target(cp, id)
                    && checkpoint_is_prefix_of(cp, session)
            });
            if (prior_removal && !matched)
                || copy.removed
                || elsewhere
                || (self.stream.reconciling && self.invalid_legacy)
                || (self.stream.reconciling && self.upgrading && !matched)
            {
                copy.held = true;
                return Ok(false);
            }
            if matched {
                copy.checkpoint = legacy.cloned();
                if let Some(cp) = &mut copy.checkpoint {
                    cp.multi_branch |= self.legacy.is_multi_branch(id);
                }
                copy.metadata = Some(observed.clone());
                copy.removed = prior_removal;
            }
        }
        if let Some(cp) = &copy.checkpoint {
            ensure!(matches_target(cp, id), "Invalid Team conflict copy.");
            let prefix = checkpoint_is_prefix_of(cp, session);
            if (self.stream.reconciling || cp.multi_branch || copy.removed) && !prefix {
                copy.held = true;
                return Ok(false);
            }
            let returning = copy.removed
                && copy
                    .selector
                    .as_ref()
                    .is_none_or(|s| *s == hash(&self.stream.remote));
            copy.removed = false;
            if prefix
                && cp.message_count == session.messages.len()
                && cp.event_count == session.events.len()
                && copy.metadata.as_ref() == Some(&observed)
            {
                return Ok(false);
            }
            if returning {
                copy.held = true;
                return Ok(false);
            }
        }
        copy.selector = Some(hash(&self.stream.remote));
        copy.metadata = Some(observed);
        Ok(true)
    }
}

struct CheckedPage<'a> {
    token: &'a str,
    page: &'a Page,
    read: &'a dyn Fn() -> Result<Vec<u8>>,
    trigger: &'a SyncTrigger<'a>,
}

impl crate::http::UploadAuthorization for CheckedPage<'_> {
    fn token(&self) -> &str {
        self.token
    }
    fn confirm(&self) -> Result<()> {
        if let SyncTrigger::Daemon(stopped) = self.trigger
            && stopped()?
        {
            bail!("Team sync stopped.");
        }
        ensure!(
            hash((self.read)()?) == self.page.digest,
            "The Recall page changed before upload. Retry the sync."
        );
        Ok(())
    }
}

pub(super) fn sync(
    cfg: &mut TeamClientConfig,
    token: &str,
    state: &EnabledProjectState,
    core: impl Fn() -> Command,
    trigger: &SyncTrigger<'_>,
) -> Result<SyncReport> {
    let mut uploads = Uploads::start()?;
    let index = uploads
        .index
        .as_deref()
        .context("Upgrade Recall before syncing Team changes.")?;
    let mut stream = Stream::start(&uploads.db, cfg, state, index)?;
    let dest = &state.canonical_remote;
    let checkpoints = if stream.reconciling && !stream.recovering {
        load_sync_checkpoints(cfg, dest)
    } else {
        Ok(SyncCheckpointStore::default())
    };
    let invalid_legacy = checkpoints.is_err();
    let legacy = checkpoints.unwrap_or_default();
    let upgrading =
        state.last_cursor != 0 || state.last_synced_at_ms.is_some() || !legacy.sessions.is_empty();
    let pii = CompiledPiiRules::compile(&cfg.pii_patterns)?;
    let mut report = SyncReport {
        repo_remote: dest.clone(),
        exported: 0,
        accepted: 0,
        skipped_retracted: 0,
        new_cursor: String::new(),
    };
    loop {
        if let SyncTrigger::Daemon(stopped) = trigger
            && stopped()?
        {
            bail!("Team sync stopped.");
        }
        let mut page = Page::load(
            stream.read(&uploads.db, core())?,
            &stream.index,
            &stream.remote,
            dest,
            &stream.cursor,
            &pii,
        )?;
        let more = page.changes.len() == page::LIMIT;
        let mut states = BTreeMap::new();
        let mut batch = Vec::new();
        let mut store = SyncCheckpointStore::default();
        let reconcile = Reconcile {
            db: &uploads.db,
            stream: &stream,
            legacy: &legacy,
            upgrading,
            invalid_legacy,
        };
        for change in &mut page.changes {
            let k = (change.id.clone(), change.stable.clone());
            let mut copy = match states.remove(&k) {
                Some(c) => c,
                None => stream
                    .load(&uploads.db, &change.id, &change.stable)?
                    .unwrap_or_default(),
            };
            if let Some(session) = change.session.take() {
                report.exported += 1;
                if states.keys().any(|(_, stable)| stable == &change.stable) {
                    copy.held = true;
                }
                if reconcile.classify(&mut copy, &session, &change.stable, change.prior_removal)? {
                    if let Some(cp) = copy.checkpoint.clone() {
                        store.sessions.insert(change.id.clone(), cp);
                    }
                    batch.push(session);
                }
            } else {
                copy.removed = true;
            }
            states.insert(k, copy);
        }
        let held = states.values().filter(|c| c.held && !c.removed).count();
        if held > 0 {
            eprintln!(
                "Team held {held} session(s) for reconciliation. No history from these sessions was uploaded."
            );
        }
        if !batch.is_empty() {
            let ids: Vec<_> = batch.iter().map(|s| s.session_id.clone()).collect();
            report.skipped_retracted += uploads.prepare(
                cfg,
                token,
                state,
                &normalize_remote(&stream.remote),
                &mut batch,
            )?;
            store
                .sessions
                .retain(|id, _| batch.iter().any(|s| s.session_id == *id));
            if !batch.is_empty() {
                let checked = CheckedPage {
                    token,
                    page: &page,
                    read: &|| stream.read(&uploads.db, core()),
                    trigger,
                };
                let token = &checked;
                let mut run = IncrementalExportRun::default();
                let mut v2 = true;
                let count = batch.len();
                let first = ingest_batch_incremental_streaming(
                    cfg, token, dest, batch, &mut store, &mut v2, &mut run,
                )?;
                let tail =
                    flush_deferred_export_run(cfg, token, dest, &mut store, &mut v2, &mut run)?;
                ensure_all_sessions_persisted(&run)?;
                let accepted = first.accepted + tail.accepted;
                let skipped = first.skipped_retracted + tail.skipped_retracted;
                ensure!(
                    accepted + skipped == count,
                    "Team did not confirm the complete batch."
                );
                report.accepted += accepted;
                report.skipped_retracted += skipped;
            }
            for ((id, _), copy) in &mut states {
                if !ids.contains(id) || copy.removed {
                    continue;
                }
                if let Some(cp) = store.sessions.remove(id) {
                    ensure!(matches_target(&cp, id), "Invalid Team conflict target.");
                    copy.checkpoint = Some(cp);
                } else {
                    copy.held = true;
                    copy.metadata = None;
                }
            }
        }
        stream.commit(&mut uploads.db, page, states)?;
        if !more {
            break;
        }
    }
    report.new_cursor = stream.cursor;
    Ok(report)
}
