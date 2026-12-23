use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs;
use std::path::PathBuf;

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use team_proto::api::{
    IngestDeltaBase, IngestReplaceBase, IngestSessionPayload, IngestV2BatchRequest,
    IngestV2BatchResponse, IngestV2SessionEntry, advance_event_chain, advance_message_chain,
    chain_to_hex, coalesce_session_group,
};

use crate::config::{TeamClientConfig, now_ms, recall_config_dir};
use crate::http::post_ingest_raw;

const MAX_MULTI_ENTRY_BATCH_JSON_BYTES: usize = 16 * 1024 * 1024;

struct CountingWriter(usize);

impl std::io::Write for CountingWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0 = self.0.saturating_add(buf.len());
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

pub(crate) fn exceeds_session_blob_limit(
    s: &IngestSessionPayload,
    max_bytes: usize,
    est_threshold: usize,
) -> bool {
    if s.estimated_json_bytes() < est_threshold {
        return false;
    }
    let mut cw = CountingWriter(0);
    if serde_json::to_writer(&mut cw, &s.messages).is_err()
        || serde_json::to_writer(&mut cw, &s.events).is_err()
    {
        return false;
    }
    cw.0 > max_bytes
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionCheckpoint {
    pub message_count: usize,
    pub event_count: usize,
    pub msg_chain: String,
    pub ev_chain: String,
    pub updated_at_ms: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_session_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revision: Option<u64>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub multi_branch: bool,
}

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct SyncCheckpointStore {
    #[serde(default)]
    pub sessions: BTreeMap<String, SessionCheckpoint>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub multi_branch_ids: BTreeSet<String>,
}

impl SyncCheckpointStore {
    pub(crate) fn is_multi_branch(&self, sid: &str) -> bool {
        self.multi_branch_ids.contains(sid)
            || self.sessions.get(sid).is_some_and(|p| p.multi_branch)
    }

    pub(crate) fn mark_multi_branch(&mut self, sid: &str) {
        self.multi_branch_ids.insert(sid.to_string());
        if let Some(cp) = self.sessions.get_mut(sid) {
            cp.multi_branch = true;
        }
    }
}

#[derive(Default)]
pub struct IncrementalExportRun {
    pub(crate) sent_primary_ids: HashSet<String>,
    pub(crate) deferred_ids: HashSet<String>,
    pub(crate) deferred_sessions: Vec<IngestSessionPayload>,
    pub(crate) deferred_est_bytes: usize,
    pub(crate) overflow_no_cas_ids: HashSet<String>,
    pub(crate) unpersisted_413_ids: Vec<String>,
    pub(crate) unpersisted_oversize_ids: Vec<String>,
}

pub fn ensure_all_sessions_persisted(run: &IncrementalExportRun) -> Result<()> {
    let n_413 = run.unpersisted_413_ids.len();
    let n_over = run.unpersisted_oversize_ids.len();
    if n_413 > 0 || n_over > 0 {
        bail!(
            "{} session(s) not persisted ({} HTTP 413, {} oversize >128 MiB); sync cursor not advanced",
            n_413 + n_over,
            n_413,
            n_over
        );
    }
    Ok(())
}

fn checkpoint_path(cfg: &TeamClientConfig, canonical_remote: &str) -> Result<PathBuf> {
    let mut h = Sha256::new();
    h.update(cfg.server_url.trim_end_matches('/').as_bytes());
    h.update([0u8]);
    h.update(cfg.user_id.as_bytes());
    h.update([0u8]);
    h.update(canonical_remote.as_bytes());
    let key = hex::encode(h.finalize());
    Ok(recall_config_dir()?
        .join("team-sync-state")
        .join(format!("{key}.json")))
}

pub fn load_sync_checkpoints(
    cfg: &TeamClientConfig,
    canonical_remote: &str,
) -> Result<SyncCheckpointStore> {
    let path = checkpoint_path(cfg, canonical_remote)?;
    match fs::read(&path) {
        Ok(raw) => serde_json::from_slice(&raw).context("Invalid legacy Team checkpoints."),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(SyncCheckpointStore::default()),
        Err(e) => Err(e.into()),
    }
}

fn normalize_ts_ms(ts: i64) -> i64 {
    if ts > 0 && ts < 100_000_000_000 {
        ts.saturating_mul(1000)
    } else {
        ts
    }
}

pub(crate) fn coalesce_batch(sessions: Vec<IngestSessionPayload>) -> Vec<IngestSessionPayload> {
    let mut groups: HashMap<String, Vec<IngestSessionPayload>> =
        HashMap::with_capacity(sessions.len());
    for s in sessions {
        groups.entry(s.session_id.clone()).or_default().push(s);
    }
    let mut out: Vec<IngestSessionPayload> = groups
        .into_values()
        .flat_map(|group| {
            coalesce_session_group(group, |s| {
                normalize_ts_ms(s.updated_at.unwrap_or(s.started_at))
            })
        })
        .collect();
    out.sort_by(|a, b| a.session_id.cmp(&b.session_id));
    out
}

pub(crate) fn split_entries_by_wire_budget(
    entries: Vec<IngestV2SessionEntry>,
) -> Vec<Vec<IngestV2SessionEntry>> {
    let mut groups: Vec<Vec<IngestV2SessionEntry>> = Vec::new();
    let mut cur: Vec<IngestV2SessionEntry> = Vec::new();
    let mut cur_bytes = 0usize;
    for entry in entries {
        let est = entry.session.estimated_json_bytes();
        if !cur.is_empty() && cur_bytes.saturating_add(est) > MAX_MULTI_ENTRY_BATCH_JSON_BYTES {
            groups.push(std::mem::take(&mut cur));
            cur_bytes = 0;
        }
        cur_bytes = cur_bytes.saturating_add(est);
        cur.push(entry);
    }
    if !cur.is_empty() {
        groups.push(cur);
    }
    groups
}

pub(crate) fn checkpoint_is_prefix_of(prev: &SessionCheckpoint, s: &IngestSessionPayload) -> bool {
    if prev.message_count > s.messages.len()
        || prev.event_count > s.events.len()
        || (prev.message_count == 0 && prev.event_count == 0)
    {
        return false;
    }
    let prefix_m = chain_to_hex(advance_message_chain(
        [0u8; 32],
        &s.messages[..prev.message_count],
    ));
    let prefix_e = chain_to_hex(advance_event_chain(
        [0u8; 32],
        &s.events[..prev.event_count],
    ));
    prefix_m == prev.msg_chain && prefix_e == prev.ev_chain
}

pub(crate) struct BuiltV2Batch {
    pub(crate) entries: Vec<IngestV2SessionEntry>,
    pub(crate) next_checkpoints: Vec<(String, SessionCheckpoint)>,
    pub(crate) wire_to_local: HashMap<String, String>,
}

pub(crate) fn build_v2_entries(
    full_sessions: &[IngestSessionPayload],
    store: &SyncCheckpointStore,
    allow_cas: bool,
) -> BuiltV2Batch {
    let mut entries = Vec::with_capacity(full_sessions.len());
    let mut next_checkpoints = Vec::with_capacity(full_sessions.len());
    let mut wire_to_local = HashMap::with_capacity(full_sessions.len());
    let synced_at = now_ms();
    for s in full_sessions {
        let prev = store.sessions.get(&s.session_id);
        let wire_sid = prev
            .and_then(|p| p.target_session_id.clone())
            .unwrap_or_else(|| s.session_id.clone());
        let full_msg_chain = chain_to_hex(advance_message_chain([0u8; 32], &s.messages));
        let full_ev_chain = chain_to_hex(advance_event_chain([0u8; 32], &s.events));
        wire_to_local.insert(wire_sid.clone(), s.session_id.clone());
        let is_multi = store.is_multi_branch(&s.session_id);
        let cp = SessionCheckpoint {
            message_count: s.messages.len(),
            event_count: s.events.len(),
            msg_chain: full_msg_chain.clone(),
            ev_chain: full_ev_chain.clone(),
            updated_at_ms: synced_at,
            target_session_id: prev.and_then(|p| p.target_session_id.clone()),
            revision: prev.and_then(|p| p.revision),
            multi_branch: is_multi,
        };
        next_checkpoints.push((s.session_id.clone(), cp));

        if let Some(prev) = prev {
            if checkpoint_is_prefix_of(prev, s) {
                let mut delta_sess = s.clone();
                delta_sess.session_id = wire_sid;
                delta_sess.messages = s.messages[prev.message_count..].to_vec();
                delta_sess.events = s.events[prev.event_count..].to_vec();
                entries.push(IngestV2SessionEntry {
                    session: delta_sess,
                    delta: Some(IngestDeltaBase {
                        base_message_count: prev.message_count,
                        base_event_count: prev.event_count,
                        base_msg_chain: prev.msg_chain.clone(),
                        base_ev_chain: prev.ev_chain.clone(),
                        expected_msg_chain: full_msg_chain,
                        expected_ev_chain: full_ev_chain,
                    }),
                    replace_base: None,
                });
                continue;
            }
            let replace_base = (allow_cas
                && !is_multi
                && (prev.message_count > 0 || prev.event_count > 0))
                .then(|| IngestReplaceBase {
                    prev_message_count: prev.message_count,
                    prev_event_count: prev.event_count,
                    prev_msg_chain: prev.msg_chain.clone(),
                    prev_ev_chain: prev.ev_chain.clone(),
                    prev_revision: prev.revision,
                });
            let mut full_sess = s.clone();
            full_sess.session_id = wire_sid;
            entries.push(IngestV2SessionEntry {
                session: full_sess,
                delta: None,
                replace_base,
            });
            continue;
        }
        let mut full_sess = s.clone();
        full_sess.session_id = wire_sid;
        entries.push(IngestV2SessionEntry {
            session: full_sess,
            delta: None,
            replace_base: None,
        });
    }
    BuiltV2Batch {
        entries,
        next_checkpoints,
        wire_to_local,
    }
}

enum V2PostOutcome {
    Ok(Box<IngestV2BatchResponse>),
    UnsupportedV1Server,
    PayloadTooLarge,
}

fn post_v2_batch(
    cfg: &mut TeamClientConfig,
    token: &(impl crate::http::UploadAuthorization + ?Sized),
    req: &IngestV2BatchRequest,
) -> Result<V2PostOutcome> {
    let raw_body = serde_json::to_vec(req).context("serialize ingest-v2 batch")?;
    let (status, text) = post_ingest_raw(
        cfg,
        token,
        "/v1/sessions/ingest-v2",
        &req.repo_remote,
        &raw_body,
    )?;
    if status == 404 || status == 405 {
        return Ok(V2PostOutcome::UnsupportedV1Server);
    }
    if status == 413 {
        return Ok(V2PostOutcome::PayloadTooLarge);
    }
    if status != 200 {
        bail!("ingest-v2 failed with HTTP {status}: {text}");
    }
    let parsed: IngestV2BatchResponse =
        serde_json::from_str(&text).context("parse ingest-v2 response")?;
    let requested: HashSet<_> = req.entries.iter().map(|e| &e.session.session_id).collect();
    let outcomes: Vec<_> = parsed
        .accepted_ids
        .iter()
        .chain(&parsed.skipped_retracted_ids)
        .chain(&parsed.skipped_stale_ids)
        .chain(&parsed.rejected_oversize_ids)
        .chain(&parsed.needs_full_resync)
        .collect();
    anyhow::ensure!(
        parsed.accepted == parsed.accepted_ids.len()
            && outcomes.len() == requested.len()
            && outcomes.into_iter().collect::<HashSet<_>>() == requested
            && parsed
                .conflict_forks
                .keys()
                .all(|id| parsed.accepted_ids.contains(id)),
        "Team did not confirm the requested session IDs."
    );
    Ok(V2PostOutcome::Ok(Box::new(parsed)))
}

#[derive(Default)]
pub(crate) struct BatchAccum {
    pub(crate) accepted: usize,
    pub(crate) skipped: usize,
    pub(crate) accepted_ids: HashSet<String>,
    pub(crate) evict_ids: HashSet<String>,
    pub(crate) resync_ids: Vec<String>,
    pub(crate) rejected_413_ids: Vec<String>,
    pub(crate) rejected_oversize_ids: Vec<String>,
    pub(crate) multi_branch_ids: HashSet<String>,
    pub(crate) conflict_forks: BTreeMap<String, String>,
    pub(crate) session_revisions: BTreeMap<String, u64>,
}

impl BatchAccum {
    fn absorb(&mut self, resp: IngestV2BatchResponse, reject_resync: bool) -> Result<()> {
        if reject_resync && !resp.needs_full_resync.is_empty() {
            bail!(
                "server still requested full resync after full snapshot: {:?}",
                resp.needs_full_resync
            );
        }
        self.accepted += resp.accepted;
        self.skipped += resp.skipped_retracted;
        self.accepted_ids.extend(resp.accepted_ids);
        self.evict_ids.extend(resp.skipped_retracted_ids);
        self.multi_branch_ids.extend(resp.multi_branch_ids);
        self.session_revisions.extend(resp.session_revisions);
        for (orig_sid, fork_sid) in resp.conflict_forks {
            eprintln!(
                "notice: session {orig_sid} diverged from server head and was preserved as {fork_sid}"
            );
            self.conflict_forks.insert(orig_sid, fork_sid);
        }
        for sid in resp.skipped_stale_ids {
            eprintln!("warning: session {sid} was skipped as stale by server");
            self.evict_ids.insert(sid);
        }
        for sid in resp.rejected_oversize_ids {
            self.rejected_oversize_ids.push(sid.clone());
            self.evict_ids.insert(sid);
            self.skipped += 1;
        }
        self.resync_ids.extend(resp.needs_full_resync);
        Ok(())
    }
}

pub(crate) fn post_v2_group_isolating_413(
    cfg: &mut TeamClientConfig,
    token: &(impl crate::http::UploadAuthorization + ?Sized),
    repo_remote: &str,
    group: &[IngestV2SessionEntry],
    accum: &mut BatchAccum,
    reject_resync: bool,
) -> Result<bool> {
    let mut stack: Vec<&[IngestV2SessionEntry]> = vec![group];
    while let Some(slice) = stack.pop() {
        match post_v2_batch(
            cfg,
            token,
            &IngestV2BatchRequest {
                repo_remote: repo_remote.to_string(),
                entries: slice.to_vec(),
            },
        )? {
            V2PostOutcome::UnsupportedV1Server => return Ok(false),
            V2PostOutcome::Ok(resp) => accum.absorb(*resp, reject_resync)?,
            V2PostOutcome::PayloadTooLarge => {
                if slice.len() == 1 {
                    let sid = slice[0].session.session_id.clone();
                    eprintln!("warning: session {sid} rejected with HTTP 413 and was skipped");
                    accum.rejected_413_ids.push(sid.clone());
                    accum.evict_ids.insert(sid);
                    accum.skipped += 1;
                } else {
                    let mid = slice.len() / 2;
                    stack.push(&slice[mid..]);
                    stack.push(&slice[..mid]);
                }
            }
        }
    }
    Ok(true)
}
