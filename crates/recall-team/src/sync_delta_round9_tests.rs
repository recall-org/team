use std::io::{Read, Write};
use std::net::TcpListener;

use team_proto::api::{IngestEventPayload, IngestV2BatchRequest};

use super::tests::{read_http_req, sample_cfg, sample_sess};
use super::*;

#[test]
fn cross_run_multi_branch_b_only_never_cas_overwrites_a_and_3chunk_and_bounded_deferral() {
    let a = sample_sess("s-xrun", vec!["m1", "branch_a"]);
    let b = sample_sess("s-xrun", vec!["m1", "branch_b"]);
    let a_ext = sample_sess("s-xrun", vec!["m1", "branch_a", "turn_3"]);
    let b_ext = sample_sess("s-xrun", vec!["m1", "branch_b", "b_turn_3"]);

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = std::thread::spawn(move || {
        let mut reqs: Vec<IngestV2BatchRequest> = Vec::new();
        let responses = [
            "{\"accepted\":1,\"skipped_retracted\":0,\"accepted_ids\":[\"s-xrun\"],\"session_revisions\":{\"s-xrun\":0}}",
            "{\"accepted\":1,\"skipped_retracted\":0,\"accepted_ids\":[\"s-xrun\"],\"conflict_forks\":{\"s-xrun\":\"s-xrun~fork-111111111111\"}}",
            "{\"accepted\":1,\"skipped_retracted\":0,\"accepted_ids\":[\"s-xrun\"],\"session_revisions\":{\"s-xrun\":1}}",
            "{\"accepted\":1,\"skipped_retracted\":0,\"accepted_ids\":[\"s-xrun\"],\"conflict_forks\":{\"s-xrun\":\"s-xrun~fork-111111111111\"}}",
            "{\"accepted\":1,\"skipped_retracted\":0,\"accepted_ids\":[\"s-ovf\"],\"conflict_forks\":{\"s-ovf\":\"s-ovf~fork-222222222222\"}}",
        ];
        for body_str in responses {
            let (mut stream, _) = listener.accept().unwrap();
            let (_, body) = read_http_req(&mut stream);
            reqs.push(serde_json::from_str(&body).unwrap());
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body_str.len(),
                body_str
            );
            stream.write_all(resp.as_bytes()).unwrap();
            let _ = stream.shutdown(std::net::Shutdown::Write);
            let mut drain = [0u8; 64];
            let _ = stream.read(&mut drain);
        }
        reqs
    });

    let mut cfg = sample_cfg(format!("http://{addr}"));
    let mut store = SyncCheckpointStore::default();
    let mut v2_supported = true;

    let mut run1 = IncrementalExportRun::default();
    ingest_batch_incremental_streaming(
        &mut cfg,
        "tok",
        "github.com/acme/repo",
        vec![a],
        &mut store,
        &mut v2_supported,
        &mut run1,
    )
    .unwrap();
    ingest_batch_incremental_streaming(
        &mut cfg,
        "tok",
        "github.com/acme/repo",
        vec![b],
        &mut store,
        &mut v2_supported,
        &mut run1,
    )
    .unwrap();
    ingest_batch_incremental_streaming(
        &mut cfg,
        "tok",
        "github.com/acme/repo",
        vec![a_ext],
        &mut store,
        &mut v2_supported,
        &mut run1,
    )
    .unwrap();
    flush_deferred_export_run(
        &mut cfg,
        "tok",
        "github.com/acme/repo",
        &mut store,
        &mut v2_supported,
        &mut run1,
    )
    .unwrap();
    assert!(store.is_multi_branch("s-xrun"));
    assert_eq!(store.sessions["s-xrun"].message_count, 3);
    assert_eq!(store.sessions["s-xrun"].revision, Some(1));

    let serialized = serde_json::to_vec(&store).unwrap();
    let mut reloaded: SyncCheckpointStore = serde_json::from_slice(&serialized).unwrap();
    assert!(reloaded.is_multi_branch("s-xrun"));

    let mut run2 = IncrementalExportRun::default();
    ingest_batch_incremental_streaming(
        &mut cfg,
        "tok",
        "github.com/acme/repo",
        vec![b_ext],
        &mut reloaded,
        &mut v2_supported,
        &mut run2,
    )
    .unwrap();
    flush_deferred_export_run(
        &mut cfg,
        "tok",
        "github.com/acme/repo",
        &mut reloaded,
        &mut v2_supported,
        &mut run2,
    )
    .unwrap();
    assert_eq!(reloaded.sessions["s-xrun"].message_count, 3);
    assert!(reloaded.sessions["s-xrun"].target_session_id.is_none());

    let ovf_orig = sample_sess("s-ovf", vec!["m1", "orig"]);
    reloaded.sessions.insert(
        "s-ovf".into(),
        SessionCheckpoint {
            message_count: 2,
            event_count: 0,
            msg_chain: team_proto::api::chain_to_hex(team_proto::api::advance_message_chain(
                [0u8; 32],
                &ovf_orig.messages,
            )),
            ev_chain: team_proto::api::chain_to_hex([0u8; 32]),
            updated_at_ms: 1,
            target_session_id: None,
            revision: Some(0),
            multi_branch: false,
        },
    );
    let mut ovf_run = IncrementalExportRun::default();
    ingest_batch_incremental_streaming_with_cap(
        &mut cfg,
        "tok",
        "github.com/acme/repo",
        vec![sample_sess("s-ovf", vec!["m1", "rewound"])],
        &mut reloaded,
        &mut v2_supported,
        &mut ovf_run,
        1,
    )
    .unwrap();
    assert!(ovf_run.deferred_sessions.is_empty());
    assert_eq!(ovf_run.deferred_est_bytes, 0);

    let reqs = handle.join().unwrap();
    assert!(reqs[1].entries[0].replace_base.is_none());
    assert!(reqs[1].entries[0].delta.is_none());
    assert!(reqs[2].entries[0].delta.is_some());
    assert!(reqs[3].entries[0].replace_base.is_none());
    assert!(reqs[3].entries[0].delta.is_none());
    assert!(reqs[4].entries[0].replace_base.is_none());
    assert!(reqs[4].entries[0].delta.is_none());
}

#[test]
fn round10_overflow_persists_multi_branch_and_http_413_blocks_cursor_advance() {
    let a = sample_sess("s-ovf2", vec!["m1", "branch_a"]);
    let b = sample_sess("s-ovf2", vec!["m1", "branch_b"]);
    let a_ext = sample_sess("s-ovf2", vec!["m1", "branch_a", "a3"]);
    let b_ext = sample_sess("s-ovf2", vec!["m1", "branch_b", "b3"]);
    let ok_sess = sample_sess("s-good", vec!["hello"]);
    let big_413 = sample_sess("s-413-hold", vec!["too_big_for_proxy"]);

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = std::thread::spawn(move || {
        let mut reqs: Vec<(String, Option<IngestV2BatchRequest>)> = Vec::new();
        let responses = [
            (
                200,
                "{\"accepted\":1,\"skipped_retracted\":0,\"accepted_ids\":[\"s-ovf2\"],\"conflict_forks\":{\"s-ovf2\":\"s-ovf2~fork-111111111111\"}}",
            ),
            (
                200,
                "{\"accepted\":1,\"skipped_retracted\":0,\"accepted_ids\":[\"s-ovf2\"],\"session_revisions\":{\"s-ovf2\":1}}",
            ),
            (
                200,
                "{\"accepted\":1,\"skipped_retracted\":0,\"accepted_ids\":[\"s-ovf2\"],\"conflict_forks\":{\"s-ovf2\":\"s-ovf2~fork-111111111111\"}}",
            ),
            (
                200,
                "{\"accepted\":1,\"skipped_retracted\":0,\"accepted_ids\":[\"s-fork-mark\"],\"conflict_forks\":{\"s-fork-mark\":\"s-fork-mark~fork-333333333333\"}}",
            ),
            (413, "too large"),
            (413, "too large"),
            (
                200,
                "{\"accepted\":1,\"skipped_retracted\":0,\"accepted_ids\":[\"s-good\"]}",
            ),
        ];
        for (status, body_str) in responses {
            let (mut stream, _) = listener.accept().unwrap();
            let (_, body) = read_http_req(&mut stream);
            let parsed = serde_json::from_str::<IngestV2BatchRequest>(&body).ok();
            reqs.push((body, parsed));
            let status_line = if status == 200 {
                "HTTP/1.1 200 OK"
            } else {
                "HTTP/1.1 413 Payload Too Large"
            };
            let resp = format!(
                "{status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body_str.len(),
                body_str
            );
            stream.write_all(resp.as_bytes()).unwrap();
            let _ = stream.shutdown(std::net::Shutdown::Write);
            let mut drain = [0u8; 64];
            let _ = stream.read(&mut drain);
        }
        reqs
    });

    let mut cfg = sample_cfg(format!("http://{addr}"));
    let mut store = SyncCheckpointStore::default();
    store.sessions.insert(
        "s-ovf2".into(),
        SessionCheckpoint {
            message_count: 2,
            event_count: 0,
            msg_chain: team_proto::api::chain_to_hex(team_proto::api::advance_message_chain(
                [0u8; 32],
                &a.messages,
            )),
            ev_chain: team_proto::api::chain_to_hex([0u8; 32]),
            updated_at_ms: 1,
            target_session_id: None,
            revision: Some(0),
            multi_branch: false,
        },
    );
    let mut v2_supported = true;

    let mut run1 = IncrementalExportRun::default();
    ingest_batch_incremental_streaming_with_cap(
        &mut cfg,
        "tok",
        "github.com/acme/repo",
        vec![b],
        &mut store,
        &mut v2_supported,
        &mut run1,
        1,
    )
    .unwrap();
    ingest_batch_incremental_streaming(
        &mut cfg,
        "tok",
        "github.com/acme/repo",
        vec![a_ext],
        &mut store,
        &mut v2_supported,
        &mut run1,
    )
    .unwrap();
    flush_deferred_export_run(
        &mut cfg,
        "tok",
        "github.com/acme/repo",
        &mut store,
        &mut v2_supported,
        &mut run1,
    )
    .unwrap();
    assert!(store.is_multi_branch("s-ovf2"));
    assert_eq!(store.sessions["s-ovf2"].message_count, 3);

    let saved = serde_json::to_vec(&store).unwrap();
    let mut reloaded: SyncCheckpointStore = serde_json::from_slice(&saved).unwrap();
    assert!(reloaded.is_multi_branch("s-ovf2"));

    let mut run2 = IncrementalExportRun::default();
    ingest_batch_incremental_streaming(
        &mut cfg,
        "tok",
        "github.com/acme/repo",
        vec![b_ext],
        &mut reloaded,
        &mut v2_supported,
        &mut run2,
    )
    .unwrap();
    flush_deferred_export_run(
        &mut cfg,
        "tok",
        "github.com/acme/repo",
        &mut reloaded,
        &mut v2_supported,
        &mut run2,
    )
    .unwrap();
    assert!(ensure_all_sessions_persisted(&run2).is_ok());

    ingest_batch_incremental(
        &mut cfg,
        "tok",
        "github.com/acme/repo",
        vec![sample_sess("s-fork-mark", vec!["m1", "x"])],
        &mut reloaded,
        &mut v2_supported,
    )
    .unwrap();
    assert!(reloaded.is_multi_branch("s-fork-mark"));
    assert!(reloaded.sessions["s-fork-mark"].multi_branch);

    let mut run_413 = IncrementalExportRun::default();
    let r_413 = ingest_batch_incremental_streaming(
        &mut cfg,
        "tok",
        "github.com/acme/repo",
        vec![big_413, ok_sess],
        &mut reloaded,
        &mut v2_supported,
        &mut run_413,
    )
    .unwrap();
    assert_eq!(r_413.accepted, 1);
    assert!(reloaded.sessions.contains_key("s-good"));
    assert!(ensure_all_sessions_persisted(&run_413).is_err());

    let reqs = handle.join().unwrap();
    let r2 = reqs[2].1.as_ref().unwrap();
    assert!(r2.entries[0].replace_base.is_none());
    assert!(r2.entries[0].delta.is_none());
}

#[test]
fn round11_oversize_delta_heal_cursor_guard_and_server_multi_branch_hydration() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = std::thread::spawn(move || {
        let mut reqs: Vec<IngestV2BatchRequest> = Vec::new();
        let responses = [
            "{\"accepted\":0,\"skipped_retracted\":0,\"rejected_oversize_ids\":[\"s-inflated\"]}",
            "{\"accepted\":1,\"skipped_retracted\":0,\"accepted_ids\":[\"s-inflated\"],\"session_revisions\":{\"s-inflated\":2}}",
            "{\"accepted\":1,\"skipped_retracted\":0,\"accepted_ids\":[\"s-ok\"],\"rejected_oversize_ids\":[\"s-hard-over\"]}",
            "{\"accepted\":1,\"skipped_retracted\":0,\"accepted_ids\":[\"s-srv-mb\"],\"multi_branch_ids\":[\"s-srv-mb\"],\"session_revisions\":{\"s-srv-mb\":5}}",
            "{\"accepted\":1,\"skipped_retracted\":0,\"accepted_ids\":[\"s-srv-mb\"],\"conflict_forks\":{\"s-srv-mb\":\"s-srv-mb~fork-111111111111\"}}",
        ];
        for body_str in responses {
            let (mut stream, _) = listener.accept().unwrap();
            let (_, body) = read_http_req(&mut stream);
            reqs.push(serde_json::from_str(&body).unwrap());
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body_str.len(),
                body_str
            );
            stream.write_all(resp.as_bytes()).unwrap();
            let _ = stream.shutdown(std::net::Shutdown::Write);
            let mut drain = [0u8; 64];
            let _ = stream.read(&mut drain);
        }
        reqs
    });

    let mut cfg = sample_cfg(format!("http://{addr}"));
    let mut store = SyncCheckpointStore::default();
    let prev_inf = sample_sess("s-inflated", vec!["turn1"]);
    store.sessions.insert(
        "s-inflated".into(),
        SessionCheckpoint {
            message_count: 1,
            event_count: 0,
            msg_chain: team_proto::api::chain_to_hex(team_proto::api::advance_message_chain(
                [0u8; 32],
                &prev_inf.messages,
            )),
            ev_chain: team_proto::api::chain_to_hex([0u8; 32]),
            updated_at_ms: 1,
            target_session_id: None,
            revision: Some(0),
            multi_branch: false,
        },
    );
    let mut v2_supported = true;

    let mut run_heal = IncrementalExportRun::default();
    let heal_resp = ingest_batch_incremental_streaming(
        &mut cfg,
        "tok",
        "github.com/acme/repo",
        vec![sample_sess("s-inflated", vec!["turn1", "turn2"])],
        &mut store,
        &mut v2_supported,
        &mut run_heal,
    )
    .unwrap();
    assert_eq!(heal_resp.accepted, 1);
    assert!(ensure_all_sessions_persisted(&run_heal).is_ok());
    assert_eq!(store.sessions["s-inflated"].message_count, 2);
    assert_eq!(store.sessions["s-inflated"].revision, Some(2));

    let mut run_over = IncrementalExportRun::default();
    let over_resp = ingest_batch_incremental_streaming(
        &mut cfg,
        "tok",
        "github.com/acme/repo",
        vec![
            sample_sess("s-hard-over", vec!["oversize_full"]),
            sample_sess("s-ok", vec!["healthy"]),
        ],
        &mut store,
        &mut v2_supported,
        &mut run_over,
    )
    .unwrap();
    assert_eq!(over_resp.accepted, 1);
    assert!(store.sessions.contains_key("s-ok"));
    assert!(ensure_all_sessions_persisted(&run_over).is_err());

    let mut run_preflight = IncrementalExportRun::default();
    run_preflight
        .unpersisted_oversize_ids
        .push("s-preflight-129m".into());
    assert!(ensure_all_sessions_persisted(&run_preflight).is_err());

    let mut fresh_store = SyncCheckpointStore::default();
    let mut run_mb1 = IncrementalExportRun::default();
    ingest_batch_incremental_streaming(
        &mut cfg,
        "tok",
        "github.com/acme/repo",
        vec![sample_sess("s-srv-mb", vec!["root", "a"])],
        &mut fresh_store,
        &mut v2_supported,
        &mut run_mb1,
    )
    .unwrap();
    assert!(fresh_store.is_multi_branch("s-srv-mb"));
    assert!(fresh_store.sessions["s-srv-mb"].multi_branch);

    let mut run_mb2 = IncrementalExportRun::default();
    ingest_batch_incremental_streaming(
        &mut cfg,
        "tok",
        "github.com/acme/repo",
        vec![sample_sess("s-srv-mb", vec!["root", "b", "c"])],
        &mut fresh_store,
        &mut v2_supported,
        &mut run_mb2,
    )
    .unwrap();
    flush_deferred_export_run(
        &mut cfg,
        "tok",
        "github.com/acme/repo",
        &mut fresh_store,
        &mut v2_supported,
        &mut run_mb2,
    )
    .unwrap();

    let reqs = handle.join().unwrap();
    assert!(reqs[0].entries[0].delta.is_some());
    assert!(reqs[1].entries[0].delta.is_none());
    assert!(reqs[4].entries[0].replace_base.is_none());
}

#[test]
fn round18_cross_chunk_pql_keeps_cas_without_premature_multi_branch() {
    let ev = IngestEventPayload {
        seq: 1,
        kind: "file_edit".into(),
        target: Some("src/app.rs".into()),
        files: vec!["src/app.rs".into()],
    };
    let orig = sample_sess("s-r18-pql", vec!["a", "b"]);
    let p = sample_sess("s-r18-pql", vec!["a", "x"]);
    let mut q = sample_sess("s-r18-pql", vec!["a"]);
    q.events = vec![ev.clone()];
    let mut l = sample_sess("s-r18-pql", vec!["a", "x"]);
    l.events = vec![ev];

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let (_, body) = read_http_req(&mut stream);
        let req: IngestV2BatchRequest = serde_json::from_str(&body).unwrap();
        let body_str = "{\"accepted\":1,\"skipped_retracted\":0,\"accepted_ids\":[\"s-r18-pql\"],\"session_revisions\":{\"s-r18-pql\":8}}";
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body_str.len(),
            body_str
        );
        stream.write_all(resp.as_bytes()).unwrap();
        let _ = stream.shutdown(std::net::Shutdown::Write);
        let mut drain = [0u8; 64];
        let _ = stream.read(&mut drain);
        req
    });

    let mut cfg = sample_cfg(format!("http://{addr}"));
    let mut store = SyncCheckpointStore::default();
    store.sessions.insert(
        "s-r18-pql".into(),
        SessionCheckpoint {
            message_count: 2,
            event_count: 0,
            msg_chain: team_proto::api::chain_to_hex(team_proto::api::advance_message_chain(
                [0u8; 32],
                &orig.messages,
            )),
            ev_chain: team_proto::api::chain_to_hex([0u8; 32]),
            updated_at_ms: 2_000,
            target_session_id: None,
            revision: Some(7),
            multi_branch: false,
        },
    );
    let mut v2_supported = true;
    let mut run = IncrementalExportRun::default();
    ingest_batch_incremental_streaming(
        &mut cfg,
        "tok",
        "github.com/acme/repo",
        vec![p, q],
        &mut store,
        &mut v2_supported,
        &mut run,
    )
    .unwrap();
    assert!(!store.is_multi_branch("s-r18-pql"));
    ingest_batch_incremental_streaming(
        &mut cfg,
        "tok",
        "github.com/acme/repo",
        vec![l],
        &mut store,
        &mut v2_supported,
        &mut run,
    )
    .unwrap();
    flush_deferred_export_run(
        &mut cfg,
        "tok",
        "github.com/acme/repo",
        &mut store,
        &mut v2_supported,
        &mut run,
    )
    .unwrap();
    assert!(!store.is_multi_branch("s-r18-pql"));
    let req = handle.join().unwrap();
    assert_eq!(req.entries.len(), 1);
    assert_eq!(req.entries[0].session.messages.len(), 2);
    assert_eq!(req.entries[0].session.events.len(), 1);
    assert_eq!(
        req.entries[0]
            .replace_base
            .as_ref()
            .and_then(|r| r.prev_revision),
        Some(7)
    );
}
