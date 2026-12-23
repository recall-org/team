use std::collections::HashMap;

use anyhow::{Context, Result, bail};
use serde::de::DeserializeOwned;
use team_proto::api::{
    IngestEventPayload, advance_event_chain, advance_message_chain, chain_to_hex,
};
use team_proto::federation::TeamMessage;
use tokio_postgres::types::{ToSql, Type};
use tokio_postgres::{GenericClient, IsolationLevel, Row, Transaction};

use crate::crypto::{MAX_DECOMPRESSED_BLOB_BYTES, decrypt_blob, session_aad};
use crate::ingest_conflict::split_conflict_fork_id;
use crate::ingest_lock::{EncryptedHeader, compute_tokens_digest};
use crate::lineage_score::to_epoch_ms;
use crate::search_query::CandidateSession;
use crate::state::{ApiError, AppState};

pub const MAX_DELTA_CHUNKS: u32 = 32;
pub const MAX_FUTURE_CLOCK_SKEW_MS: i64 = 5 * 60 * 1_000;

pub fn clamp_ingest_ts_ms(raw: i64, server_now_ms: i64) -> i64 {
    if raw <= 0 {
        return 0;
    }
    let ms = if raw >= 100_000_000_000_000_000 {
        raw / 1_000_000
    } else if raw >= 100_000_000_000_000 {
        raw / 1_000
    } else {
        to_epoch_ms(raw)
    };
    if ms <= 0 {
        return 0;
    }
    if ms > server_now_ms.saturating_add(MAX_FUTURE_CLOCK_SKEW_MS) {
        server_now_ms
    } else {
        ms
    }
}

pub fn normalize_ingest_timestamps(
    started_at: i64,
    updated_at: Option<i64>,
    server_now_ms: i64,
) -> (i64, Option<i64>, i64) {
    let norm_started = clamp_ingest_ts_ms(started_at, server_now_ms);
    let norm_updated = updated_at.map(|u| clamp_ingest_ts_ms(u, server_now_ms).max(norm_started));
    let sort_ts_ms = norm_updated.unwrap_or(norm_started);
    (norm_started, norm_updated, sort_ts_ms)
}

pub fn session_chunk_aad(
    tenant_id: &str,
    project_id: &str,
    session_id: &str,
    kind: &str,
    chunk_seq: i32,
) -> Vec<u8> {
    format!("recall-team/v1/{tenant_id}/{project_id}/{session_id}/{kind}/chunk/{chunk_seq}")
        .into_bytes()
}

pub async fn load_chunks_for_single<C: GenericClient>(
    client: &C,
    project_id: &str,
    session_id: &str,
    kind: &str,
) -> Result<Vec<(i32, Vec<u8>)>, tokio_postgres::Error> {
    let rows = client
        .query(
            "SELECT chunk_seq, encrypted_payload
             FROM session_blob_chunks
             WHERE project_id = $1 AND session_id = $2 AND kind = $3
             ORDER BY chunk_seq ASC",
            &[&project_id, &session_id, &kind],
        )
        .await?;
    Ok(rows
        .into_iter()
        .map(|r| (r.get::<_, i32>(0), r.get::<_, Vec<u8>>(1)))
        .collect())
}

pub type ChunkMap = HashMap<(String, String, String), Vec<(i32, Vec<u8>)>>;

pub async fn load_chunks_for_pairs<C: GenericClient>(
    client: &C,
    pairs: &[(String, String)],
    kinds: &[&str],
) -> Result<ChunkMap, tokio_postgres::Error> {
    if pairs.is_empty() || kinds.is_empty() {
        return Ok(HashMap::new());
    }
    let pids: Vec<&str> = pairs.iter().map(|(p, _)| p.as_str()).collect();
    let sids: Vec<&str> = pairs.iter().map(|(_, s)| s.as_str()).collect();
    let rows = client
        .query_typed(
            "SELECT c.project_id, c.session_id, c.kind, c.chunk_seq, c.encrypted_payload
             FROM (
                 SELECT DISTINCT project_id, session_id
                 FROM UNNEST($1::TEXT[], $2::TEXT[]) AS u(project_id, session_id)
             ) AS req
             JOIN session_blob_chunks c
               ON c.project_id = req.project_id AND c.session_id = req.session_id
             WHERE c.kind = ANY($3::TEXT[])
             ORDER BY c.chunk_seq ASC",
            &[
                (&pids, Type::TEXT_ARRAY),
                (&sids, Type::TEXT_ARRAY),
                (&kinds, Type::TEXT_ARRAY),
            ],
        )
        .await?;
    let mut map: ChunkMap = HashMap::new();
    for r in rows {
        let key = (
            r.get::<_, String>(0),
            r.get::<_, String>(1),
            r.get::<_, String>(2),
        );
        map.entry(key)
            .or_default()
            .push((r.get::<_, i32>(3), r.get::<_, Vec<u8>>(4)));
    }
    Ok(map)
}

pub async fn fetch_session_rows_and_chunks(
    state: &AppState,
    chunk: &[CandidateSession],
    sql: &str,
    kinds: &[&str],
) -> Result<(HashMap<(String, String), Row>, ChunkMap), ApiError> {
    if chunk.is_empty() {
        return Ok((HashMap::new(), HashMap::new()));
    }
    let pids: Vec<&str> = chunk.iter().map(|c| c.project_id.as_str()).collect();
    let sids: Vec<&str> = chunk.iter().map(|c| c.session_id.as_str()).collect();
    let pairs: Vec<(String, String)> = chunk
        .iter()
        .map(|c| (c.project_id.clone(), c.session_id.clone()))
        .collect();
    let mut db = state.db.get().await.map_err(ApiError::internal)?;
    let tx = db
        .build_transaction()
        .isolation_level(IsolationLevel::RepeatableRead)
        .read_only(true)
        .start()
        .await
        .map_err(ApiError::internal)?;
    let params: [(&(dyn ToSql + Sync), Type); 2] =
        [(&pids, Type::TEXT_ARRAY), (&sids, Type::TEXT_ARRAY)];
    let (rows, chunks) = tokio::try_join!(
        tx.query_typed(sql, &params),
        load_chunks_for_pairs(&tx, &pairs, kinds),
    )
    .map_err(ApiError::internal)?;
    tx.commit().await.map_err(ApiError::internal)?;
    let row_map = rows
        .into_iter()
        .map(|r| ((r.get::<_, String>(0), r.get::<_, String>(1)), r))
        .collect();
    Ok((row_map, chunks))
}

pub(crate) async fn upsert_search_meta(
    tx: &Transaction<'_>,
    project_id: &str,
    session_id: &str,
    started_at: i64,
    updated_at: Option<i64>,
    source: &str,
) -> Result<(), tokio_postgres::Error> {
    let sort_ts_ms = to_epoch_ms(updated_at.unwrap_or(started_at));
    let source_lower = source.to_ascii_lowercase();
    tx.execute(
        "INSERT INTO session_search_meta (
            project_id, session_id, sort_ts_ms, source_lower
         ) VALUES ($1, $2, $3, $4)
         ON CONFLICT (project_id, session_id) DO UPDATE SET
            sort_ts_ms = EXCLUDED.sort_ts_ms,
            source_lower = EXCLUDED.source_lower
         WHERE session_search_meta.sort_ts_ms IS DISTINCT FROM EXCLUDED.sort_ts_ms
            OR session_search_meta.source_lower IS DISTINCT FROM EXCLUDED.source_lower",
        &[&project_id, &session_id, &sort_ts_ms, &source_lower],
    )
    .await?;
    Ok(())
}

pub(crate) async fn upsert_search_index(
    tx: &Transaction<'_>,
    project_id: &str,
    session_id: &str,
    tokens_digest: &[u8],
    blind_hashes: &[i64],
    file_hashes: &[i64],
) -> Result<(), tokio_postgres::Error> {
    tx.execute(
        "INSERT INTO session_search_index (
            project_id, session_id, tokens_digest, blind_hashes, file_hashes
         ) VALUES ($1, $2, $3, $4, $5)
         ON CONFLICT (project_id, session_id) DO UPDATE SET
            tokens_digest = EXCLUDED.tokens_digest,
            blind_hashes = EXCLUDED.blind_hashes,
            file_hashes = EXCLUDED.file_hashes
         WHERE session_search_index.tokens_digest IS DISTINCT FROM EXCLUDED.tokens_digest",
        &[
            &project_id,
            &session_id,
            &tokens_digest,
            &blind_hashes,
            &file_hashes,
        ],
    )
    .await?;
    Ok(())
}

pub(crate) async fn merge_search_index_union(
    tx: &Transaction<'_>,
    project_id: &str,
    session_id: &str,
    blind_hashes: &[i64],
    file_hashes: &[i64],
) -> Result<(), tokio_postgres::Error> {
    let existing_idx = tx
        .query_opt(
            "SELECT blind_hashes, file_hashes FROM session_search_index
             WHERE project_id = $1 AND session_id = $2 FOR UPDATE",
            &[&project_id, &session_id],
        )
        .await?;
    let (mut merged_blind, mut merged_files) = match existing_idx {
        Some(row) => (row.get::<_, Vec<i64>>(0), row.get::<_, Vec<i64>>(1)),
        None => (Vec::new(), Vec::new()),
    };
    merged_blind.extend_from_slice(blind_hashes);
    merged_blind.sort_unstable();
    merged_blind.dedup();
    merged_files.extend_from_slice(file_hashes);
    merged_files.sort_unstable();
    merged_files.dedup();
    let digest = compute_tokens_digest(&merged_blind, &merged_files);
    upsert_search_index(
        tx,
        project_id,
        session_id,
        &digest,
        &merged_blind,
        &merged_files,
    )
    .await
}

pub(crate) async fn session_has_conflict_forks(
    tx: &Transaction<'_>,
    project_id: &str,
    session_id: &str,
) -> Result<bool, tokio_postgres::Error> {
    if split_conflict_fork_id(session_id).1.is_some() {
        return Ok(true);
    }
    let lo = format!("{session_id}~fork-");
    let hi = format!("{session_id}~fork.");
    let rows = tx
        .query(
            "SELECT session_id FROM sessions
             WHERE project_id = $1
               AND session_id COLLATE \"C\" >= $2 COLLATE \"C\"
               AND session_id COLLATE \"C\" < $3 COLLATE \"C\"
             UNION ALL
             SELECT session_id FROM retracted_sessions
             WHERE project_id = $1
               AND session_id COLLATE \"C\" >= $2 COLLATE \"C\"
               AND session_id COLLATE \"C\" < $3 COLLATE \"C\"",
            &[&project_id, &lo, &hi],
        )
        .await?;
    Ok(rows.into_iter().any(|r| {
        let sid: String = r.get(0);
        let (base, suffix) = split_conflict_fork_id(&sid);
        suffix.is_some() && base == session_id
    }))
}

pub(crate) async fn has_stored_chunks_by_kind(
    tx: &Transaction<'_>,
    project_id: &str,
    session_id: &str,
) -> Result<(bool, bool), tokio_postgres::Error> {
    let row = tx
        .query_one(
            "SELECT
                EXISTS(SELECT 1 FROM session_blob_chunks WHERE project_id = $1 AND session_id = $2 AND kind = 'messages'),
                EXISTS(SELECT 1 FROM session_blob_chunks WHERE project_id = $1 AND session_id = $2 AND kind = 'events')",
            &[&project_id, &session_id],
        )
        .await?;
    Ok((row.get(0), row.get(1)))
}

pub(crate) enum CompactOutcome {
    Accepted,
    Skipped,
    NeedsResync,
    PayloadTooLarge,
    Api(ApiError),
}

#[allow(clippy::too_many_arguments)]
pub fn decrypt_verified_messages(
    dek: &[u8; 32],
    tenant_id: &str,
    project_id: &str,
    session_id: &str,
    header: &EncryptedHeader,
    base_blob: &[u8],
    chunks: &[(i32, Vec<u8>)],
) -> Result<(Vec<TeamMessage>, usize)> {
    let (items, total_bytes) = decrypt_assembled_items::<TeamMessage>(
        dek,
        tenant_id,
        project_id,
        session_id,
        "messages",
        base_blob,
        chunks,
        Some(header.msg_chunk_count),
    )?;
    if let Some(expected_count) = header.message_count
        && items.len() != expected_count
    {
        bail!(
            "assembled message count mismatch for {session_id}: expected {expected_count}, got {}",
            items.len()
        );
    }
    if let Some(expected_chain) = header.msg_chain.as_deref() {
        let actual_chain = chain_to_hex(advance_message_chain([0u8; 32], &items));
        if actual_chain != expected_chain {
            bail!("assembled message chain mismatch for {session_id}");
        }
    }
    Ok((items, total_bytes))
}

#[allow(clippy::too_many_arguments)]
pub fn decrypt_verified_events(
    dek: &[u8; 32],
    tenant_id: &str,
    project_id: &str,
    session_id: &str,
    header: &EncryptedHeader,
    base_blob: &[u8],
    chunks: &[(i32, Vec<u8>)],
) -> Result<(Vec<IngestEventPayload>, usize)> {
    let (items, total_bytes) = decrypt_assembled_items::<IngestEventPayload>(
        dek,
        tenant_id,
        project_id,
        session_id,
        "events",
        base_blob,
        chunks,
        Some(header.ev_chunk_count),
    )?;
    if let Some(expected_count) = header.event_count
        && items.len() != expected_count
    {
        bail!(
            "assembled event count mismatch for {session_id}: expected {expected_count}, got {}",
            items.len()
        );
    }
    if let Some(expected_chain) = header.ev_chain.as_deref() {
        let actual_chain = chain_to_hex(advance_event_chain([0u8; 32], &items));
        if actual_chain != expected_chain {
            bail!("assembled event chain mismatch for {session_id}");
        }
    }
    Ok((items, total_bytes))
}

#[allow(clippy::too_many_arguments)]
pub fn decrypt_assembled_items<T: DeserializeOwned>(
    dek: &[u8; 32],
    tenant_id: &str,
    project_id: &str,
    session_id: &str,
    kind: &str,
    base_blob: &[u8],
    chunks: &[(i32, Vec<u8>)],
    expected_chunk_count: Option<u32>,
) -> Result<(Vec<T>, usize)> {
    let base_plain = decrypt_blob(
        dek,
        &session_aad(tenant_id, project_id, session_id, kind),
        base_blob,
    )
    .with_context(|| format!("decrypt base {kind} blob"))?;
    let mut total_bytes = base_plain.len();
    if total_bytes > MAX_DECOMPRESSED_BLOB_BYTES as usize {
        bail!("assembled {kind} payload exceeds maximum size");
    }
    let mut items: Vec<T> =
        serde_json::from_slice(&base_plain).with_context(|| format!("parse base {kind} json"))?;
    drop(base_plain);

    if let Some(expected) = expected_chunk_count
        && chunks.len() != expected as usize
    {
        bail!(
            "missing or extra {kind} chunks for {session_id}: expected {expected}, found {}",
            chunks.len()
        );
    }

    for (idx, (seq, payload)) in chunks.iter().enumerate() {
        let expected_seq = i32::try_from(idx + 1).context("chunk seq overflow")?;
        if *seq != expected_seq {
            bail!(
                "non-contiguous {kind} chunk sequence for {session_id}: expected {expected_seq}, got {seq}"
            );
        }
        let chunk_plain = decrypt_blob(
            dek,
            &session_chunk_aad(tenant_id, project_id, session_id, kind, *seq),
            payload,
        )
        .with_context(|| format!("decrypt {kind} chunk {seq}"))?;
        if total_bytes
            .saturating_add(chunk_plain.len())
            .saturating_sub(2)
            > MAX_DECOMPRESSED_BLOB_BYTES as usize
        {
            bail!("assembled {kind} payload exceeds maximum size");
        }
        let mut delta_items: Vec<T> = serde_json::from_slice(&chunk_plain)
            .with_context(|| format!("parse {kind} chunk {seq} json"))?;
        let deduct = if delta_items.is_empty() {
            chunk_plain.len()
        } else if items.is_empty() {
            2
        } else {
            1
        };
        total_bytes = total_bytes
            .saturating_add(chunk_plain.len())
            .saturating_sub(deduct);
        drop(chunk_plain);
        if total_bytes > MAX_DECOMPRESSED_BLOB_BYTES as usize {
            bail!("assembled {kind} payload exceeds maximum size");
        }
        items.append(&mut delta_items);
    }

    Ok((items, total_bytes))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{encrypt_blob, generate_random_32};
    use team_proto::federation::TeamMessage;

    #[test]
    fn clock_skew_guard_clamps_future_and_preserves_normal_timestamps() {
        let now = 1_765_000_000_000i64;
        let (s1, u1, sort1) =
            normalize_ingest_timestamps(now / 1000 - 120, Some(now / 1000 - 60), now);
        assert_eq!(s1, (now / 1000 - 120) * 1000);
        assert_eq!(u1, Some((now / 1000 - 60) * 1000));
        assert_eq!(sort1, (now / 1000 - 60) * 1000);

        let minor_skew = now + 60_000;
        let (_, _, sort_minor) = normalize_ingest_timestamps(now - 5_000, Some(minor_skew), now);
        assert_eq!(sort_minor, minor_skew);

        let far_future = now + 365 * 86_400_000;
        let (s_fut, u_fut, sort_fut) =
            normalize_ingest_timestamps(far_future, Some(far_future + 10_000), now);
        assert_eq!(s_fut, now);
        assert_eq!(u_fut, Some(now));
        assert_eq!(sort_fut, now);

        let past_micros = (now - 10_000) * 1_000;
        let (_, _, sort_micros) = normalize_ingest_timestamps(now - 20_000, Some(past_micros), now);
        assert_eq!(sort_micros, now - 10_000);

        let future_micros = (now + 3_600_000) * 1_000;
        let (_, _, sort_fmicros) =
            normalize_ingest_timestamps(now - 20_000, Some(future_micros), now);
        assert_eq!(sort_fmicros, now);
    }

    #[test]
    fn assembled_chunks_reject_reorder_and_missing_chunks() {
        let dek = generate_random_32();
        let m1 = vec![TeamMessage {
            seq: 1,
            role: "user".into(),
            content: "turn 1".into(),
            timestamp: Some(100),
        }];
        let m2 = vec![TeamMessage {
            seq: 2,
            role: "assistant".into(),
            content: "turn 2".into(),
            timestamp: Some(101),
        }];
        let m3 = vec![TeamMessage {
            seq: 3,
            role: "user".into(),
            content: "turn 3".into(),
            timestamp: Some(102),
        }];
        let base = encrypt_blob(
            &dek,
            &session_aad("t1", "p1", "s1", "messages"),
            &serde_json::to_vec(&m1).unwrap(),
        )
        .unwrap();
        let c1 = encrypt_blob(
            &dek,
            &session_chunk_aad("t1", "p1", "s1", "messages", 1),
            &serde_json::to_vec(&m2).unwrap(),
        )
        .unwrap();
        let c2 = encrypt_blob(
            &dek,
            &session_chunk_aad("t1", "p1", "s1", "messages", 2),
            &serde_json::to_vec(&m3).unwrap(),
        )
        .unwrap();

        let (ok, _) = decrypt_assembled_items::<TeamMessage>(
            &dek,
            "t1",
            "p1",
            "s1",
            "messages",
            &base,
            &[(1, c1.clone()), (2, c2.clone())],
            Some(2),
        )
        .unwrap();
        assert_eq!(ok.len(), 3);
        assert_eq!(ok[2].content, "turn 3");

        assert!(
            decrypt_assembled_items::<TeamMessage>(
                &dek,
                "t1",
                "p1",
                "s1",
                "messages",
                &base,
                &[(1, c2.clone()), (2, c1.clone())],
                Some(2),
            )
            .is_err()
        );
        assert!(
            decrypt_assembled_items::<TeamMessage>(
                &dek,
                "t1",
                "p1",
                "s1",
                "messages",
                &base,
                &[(2, c2)],
                Some(2),
            )
            .is_err()
        );
    }

    #[test]
    fn clean_preview_text_strips_wrapper_tags_and_preserves_utf8() {
        use crate::ingest_lock::{clean_preview_text, compute_tokens_digest};
        let raw = "<ADDITIONAL_METADATA>cwd=/tmp/repo\nbranch=main</ADDITIONAL_METADATA>\n<USER_REQUEST>修复 webhook 签名校验与重试逻辑</USER_REQUEST>";
        assert_eq!(
            clean_preview_text(raw, 240).as_deref(),
            Some("修复 webhook 签名校验与重试逻辑")
        );
        let legacy: EncryptedHeader =
            serde_json::from_str(r#"{"title":"Legacy","excerpt":"Old"}"#).unwrap();
        assert_eq!(legacy.title, "Legacy");
        assert_eq!(legacy.excerpt.as_deref(), Some("Old"));
        assert_eq!(legacy.last_reply_excerpt, None);
        assert_eq!(legacy.message_count, None);
        let d1 = compute_tokens_digest(&[1, 2], &[3]);
        let d2 = compute_tokens_digest(&[1], &[2, 3]);
        let d3 = compute_tokens_digest(&[1, 2], &[3]);
        assert_eq!(d1.len(), 32);
        assert_eq!(d1, d3);
        assert_ne!(d1, d2);
    }
}
