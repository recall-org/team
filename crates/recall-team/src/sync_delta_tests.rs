use super::*;
use std::io::{Read, Write};
use std::net::TcpListener;
use team_proto::api::IngestV2BatchRequest;
use team_proto::federation::TeamMessage;

pub(super) fn sample_cfg(server_url: String) -> TeamClientConfig {
    TeamClientConfig {
        server_url,
        user_id: "u1".into(),
        email: "dev@acme.io".into(),
        tenant_name: "Acme".into(),
        excluded_remotes: Vec::new(),
        pii_patterns: Vec::new(),
        enabled_projects: BTreeMap::new(),
    }
}

pub(super) fn sample_sess(id: &str, msgs: Vec<&str>) -> IngestSessionPayload {
    IngestSessionPayload {
        session_id: id.into(),
        source: "codex".into(),
        source_id: id.into(),
        title: "Delta Test".into(),
        summary: None,
        repo_remote: Some("github.com/acme/repo".into()),
        started_at: 1_765_000_000_000,
        updated_at: Some(1_765_000_001_000),
        git_branch: None,
        head_commit: None,
        local_only: false,
        is_merged_pr: false,
        outcome_badge: None,
        web_url: None,
        messages: msgs
            .into_iter()
            .enumerate()
            .map(|(i, c)| TeamMessage {
                seq: (i + 1) as u32,
                role: "user".into(),
                content: c.into(),
                timestamp: Some(1_765_000_000_000 + i as i64),
            })
            .collect(),
        events: Vec::new(),
    }
}

pub(super) fn read_http_req(stream: &mut std::net::TcpStream) -> (String, String) {
    let (mut buf, mut tmp, mut hdr_end, mut clen) = (Vec::new(), [0u8; 4096], None, 0);
    while let Ok(n) = stream.read(&mut tmp) {
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..n]);
        if hdr_end.is_none()
            && let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n")
        {
            hdr_end = Some(pos + 4);
            let hdr = String::from_utf8_lossy(&buf[..pos]);
            clen = hdr
                .lines()
                .filter_map(|l| l.split_once(':'))
                .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
                .and_then(|(_, v)| v.trim().parse().ok())
                .unwrap_or(0);
        }
        if hdr_end.is_some_and(|he| buf.len() >= he + clen) {
            break;
        }
    }
    let he = hdr_end.unwrap_or(buf.len());
    let hdr_str = String::from_utf8_lossy(&buf[..he]);
    let first_line = hdr_str.lines().next().unwrap_or("").to_string();
    let is_gzip = hdr_str
        .lines()
        .filter_map(|l| l.split_once(':'))
        .any(|(k, v)| {
            k.eq_ignore_ascii_case("content-encoding") && v.trim().eq_ignore_ascii_case("gzip")
        });
    let raw_body = &buf[he..buf.len().min(he + clen)];
    let body = if is_gzip {
        let mut dec = flate2::read::GzDecoder::new(raw_body);
        let mut s = String::new();
        let _ = dec.read_to_string(&mut s);
        s
    } else {
        String::from_utf8_lossy(raw_body).into_owned()
    };
    (first_line, body)
}

#[test]
fn delta_builder_detects_prefix_edit_and_sends_full_snapshot() {
    let s1 = sample_sess("s1", vec!["turn 1", "turn 2"]);
    let mut store = SyncCheckpointStore::default();
    let b1 = build_v2_entries(std::slice::from_ref(&s1), &store, true);
    assert!(b1.entries[0].delta.is_none());
    for (k, v) in b1.next_checkpoints {
        store.sessions.insert(k, v);
    }

    let s2 = sample_sess("s1", vec!["turn 1", "turn 2", "turn 3"]);
    let b2 = build_v2_entries(&[s2], &store, true);
    assert!(b2.entries[0].delta.is_some());
    assert_eq!(b2.entries[0].session.messages.len(), 1);
    assert_eq!(b2.entries[0].session.messages[0].content, "turn 3");

    let s2_edited = sample_sess("s1", vec!["turn 1 edited", "turn 2", "turn 3"]);
    let b_edit = build_v2_entries(std::slice::from_ref(&s2_edited), &store, true);
    assert!(b_edit.entries[0].delta.is_none());
    assert!(b_edit.entries[0].replace_base.is_some());
    assert_eq!(b_edit.entries[0].session.messages.len(), 3);
    let b_no_cas = build_v2_entries(&[s2_edited], &store, false);
    assert!(b_no_cas.entries[0].replace_base.is_none());
}

#[test]
fn v2_404_falls_back_to_v1_full_ingest() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = std::thread::spawn(move || {
        let mut seen_paths = Vec::new();
        for response in [
            "HTTP/1.1 404 Not Found\r\nContent-Length: 9\r\nConnection: close\r\n\r\nnot found",
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 36\r\nConnection: close\r\n\r\n{\"accepted\":1,\"skipped_retracted\":0}",
        ] {
            let (mut stream, _) = listener.accept().unwrap();
            let (first, _) = read_http_req(&mut stream);
            seen_paths.push(first);
            stream.write_all(response.as_bytes()).unwrap();
            let _ = stream.shutdown(std::net::Shutdown::Write);
            let mut drain = [0u8; 64];
            let _ = stream.read(&mut drain);
        }
        seen_paths
    });

    let mut cfg = sample_cfg(format!("http://{addr}"));
    let (mut store, mut v2_supported) = (SyncCheckpointStore::default(), true);
    let resp = ingest_batch_incremental(
        &mut cfg,
        "tok",
        "github.com/acme/repo",
        vec![sample_sess("s1", vec!["hello"])],
        &mut store,
        &mut v2_supported,
    )
    .unwrap();
    assert_eq!(resp.accepted, 1);
    assert!(!v2_supported);
    let paths = handle.join().unwrap();
    assert!(paths[0].starts_with("POST /v1/sessions/ingest-v2 "));
    assert!(paths[1].starts_with("POST /v1/sessions/ingest "));
}

#[test]
fn preflight_oversize_and_http_413_isolate_huge_session_without_wedging_batch() {
    let big = sample_sess("s-big", vec!["x".repeat(4096).as_str()]);
    let small = sample_sess("s-ok", vec!["hello"]);
    assert!(exceeds_session_blob_limit(&big, 1024, 0));
    assert!(!exceeds_session_blob_limit(&small, 1024, 0));

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = std::thread::spawn(move || {
        let mut seen = Vec::new();
        for _ in 0..3 {
            let (mut stream, _) = listener.accept().unwrap();
            let (_, body) = read_http_req(&mut stream);
            let has_big = body.contains("s-413");
            let has_ok = body.contains("s-ok");
            seen.push((has_big, has_ok));
            let resp = if has_big {
                "HTTP/1.1 413 Payload Too Large\r\nContent-Length: 9\r\nConnection: close\r\n\r\ntoo large"
            } else {
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 60\r\nConnection: close\r\n\r\n{\"accepted\":1,\"skipped_retracted\":0,\"accepted_ids\":[\"s-ok\"]}"
            };
            stream.write_all(resp.as_bytes()).unwrap();
            let _ = stream.shutdown(std::net::Shutdown::Write);
            let mut drain = [0u8; 64];
            let _ = stream.read(&mut drain);
        }
        seen
    });

    let mut cfg = sample_cfg(format!("http://{addr}"));
    let mut store = SyncCheckpointStore::default();
    let s413_prev = sample_sess("s-413", vec!["huge"]);
    let s413_next = sample_sess("s-413", vec!["huge", "turn2"]);
    store.sessions.insert(
        "s-413".into(),
        SessionCheckpoint {
            message_count: 1,
            event_count: 0,
            msg_chain: team_proto::api::chain_to_hex(team_proto::api::advance_message_chain(
                [0u8; 32],
                &s413_prev.messages,
            )),
            ev_chain: team_proto::api::chain_to_hex([0u8; 32]),
            updated_at_ms: 1,
            target_session_id: None,
            revision: None,
            multi_branch: false,
        },
    );
    let mut v2_supported = true;
    let resp = ingest_batch_incremental(
        &mut cfg,
        "tok",
        "github.com/acme/repo",
        vec![s413_next, small],
        &mut store,
        &mut v2_supported,
    )
    .unwrap();
    assert_eq!(resp.accepted, 1);
    assert_eq!(resp.skipped_retracted, 1);
    assert!(!store.sessions.contains_key("s-413"));
    assert!(store.sessions.contains_key("s-ok"));
    let seen = handle.join().unwrap();
    assert_eq!(seen.len(), 3);
    assert!(seen[0].0 && seen[0].1);
}

#[test]
fn conflict_fork_sets_target_session_id_and_routes_next_delta_directly() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let fork_id = "s-div~fork-0123456789ab";
    let handle = std::thread::spawn(move || {
        let mut reqs: Vec<IngestV2BatchRequest> = Vec::new();
        let r1_body = format!(
            "{{\"accepted\":1,\"skipped_retracted\":0,\"accepted_ids\":[\"s-div\"],\"conflict_forks\":{{\"s-div\":\"{fork_id}\"}}}}"
        );
        let r2_body =
            format!("{{\"accepted\":1,\"skipped_retracted\":0,\"accepted_ids\":[\"{fork_id}\"]}}");
        for body_str in [r1_body, r2_body] {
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
    let first = ingest_batch_incremental(
        &mut cfg,
        "tok",
        "github.com/acme/repo",
        vec![sample_sess("s-div", vec!["t1", "t2", "b3"])],
        &mut store,
        &mut v2_supported,
    )
    .unwrap();
    assert_eq!(first.accepted, 1);
    assert_eq!(
        store.sessions["s-div"].target_session_id.as_deref(),
        Some(fork_id)
    );

    let second = ingest_batch_incremental(
        &mut cfg,
        "tok",
        "github.com/acme/repo",
        vec![sample_sess("s-div", vec!["t1", "t2", "b3", "b4"])],
        &mut store,
        &mut v2_supported,
    )
    .unwrap();
    assert_eq!(second.accepted, 1);
    assert_eq!(store.sessions["s-div"].message_count, 4);
    assert_eq!(
        store.sessions["s-div"].target_session_id.as_deref(),
        Some(fork_id)
    );

    let reqs = handle.join().unwrap();
    assert_eq!(reqs[0].entries[0].session.session_id, "s-div");
    assert!(reqs[0].entries[0].delta.is_none());
    assert_eq!(reqs[1].entries[0].session.session_id, fork_id);
    assert!(reqs[1].entries[0].delta.is_some());
    assert_eq!(reqs[1].entries[0].session.messages.len(), 1);
    assert_eq!(reqs[1].entries[0].session.messages[0].content, "b4");
}

#[test]
fn same_and_cross_batch_divergent_snapshots_never_cas_overwrite_and_revisions_flow() {
    let a = sample_sess("s-dup", vec!["m1", "branch_a"]);
    let b = sample_sess("s-dup", vec!["m1", "branch_b"]);
    let coalesced = coalesce_batch(vec![a.clone(), b.clone()]);
    assert_eq!(coalesced.len(), 2);

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = std::thread::spawn(move || {
        let mut reqs: Vec<IngestV2BatchRequest> = Vec::new();
        let responses = [
            "{\"accepted\":1,\"skipped_retracted\":0,\"accepted_ids\":[\"s-dup\"],\"session_revisions\":{\"s-dup\":0}}",
            "{\"accepted\":1,\"skipped_retracted\":0,\"accepted_ids\":[\"s-dup\"],\"conflict_forks\":{\"s-dup\":\"s-dup~fork-111111111111\"}}",
            "{\"accepted\":1,\"skipped_retracted\":0,\"accepted_ids\":[\"s-dup\"],\"conflict_forks\":{\"s-dup\":\"s-dup~fork-111111111111\"}}",
            "{\"accepted\":1,\"skipped_retracted\":0,\"accepted_ids\":[\"s-dup\"],\"session_revisions\":{\"s-dup\":0}}",
            "{\"accepted\":1,\"skipped_retracted\":0,\"accepted_ids\":[\"s-rev\"],\"session_revisions\":{\"s-rev\":3}}",
            "{\"accepted\":1,\"skipped_retracted\":0,\"accepted_ids\":[\"s-rev\"],\"session_revisions\":{\"s-rev\":4}}",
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
        vec![a.clone()],
        &mut store,
        &mut v2_supported,
        &mut run1,
    )
    .unwrap();
    ingest_batch_incremental_streaming(
        &mut cfg,
        "tok",
        "github.com/acme/repo",
        vec![b.clone()],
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
    assert!(store.sessions["s-dup"].target_session_id.is_none());
    assert_eq!(store.sessions["s-dup"].revision, Some(0));

    let mut run2 = IncrementalExportRun::default();
    ingest_batch_incremental_streaming(
        &mut cfg,
        "tok",
        "github.com/acme/repo",
        vec![b],
        &mut store,
        &mut v2_supported,
        &mut run2,
    )
    .unwrap();
    ingest_batch_incremental_streaming(
        &mut cfg,
        "tok",
        "github.com/acme/repo",
        vec![a],
        &mut store,
        &mut v2_supported,
        &mut run2,
    )
    .unwrap();
    flush_deferred_export_run(
        &mut cfg,
        "tok",
        "github.com/acme/repo",
        &mut store,
        &mut v2_supported,
        &mut run2,
    )
    .unwrap();
    assert!(store.sessions["s-dup"].target_session_id.is_none());
    assert_eq!(store.sessions["s-dup"].revision, Some(0));

    ingest_batch_incremental(
        &mut cfg,
        "tok",
        "github.com/acme/repo",
        vec![sample_sess("s-rev", vec!["m1", "m2"])],
        &mut store,
        &mut v2_supported,
    )
    .unwrap();
    assert_eq!(store.sessions["s-rev"].revision, Some(3));

    ingest_batch_incremental(
        &mut cfg,
        "tok",
        "github.com/acme/repo",
        vec![sample_sess("s-rev", vec!["m1"])],
        &mut store,
        &mut v2_supported,
    )
    .unwrap();
    assert_eq!(store.sessions["s-rev"].revision, Some(4));

    let reqs = handle.join().unwrap();
    assert!(reqs[1].entries[0].replace_base.is_none());
    assert!(reqs[1].entries[0].delta.is_none());
    assert!(reqs[2].entries[0].replace_base.is_none());
    assert!(reqs[2].entries[0].delta.is_none());
    assert!(reqs[3].entries[0].replace_base.is_none());
    assert!(reqs[3].entries[0].delta.is_some());
    assert_eq!(
        reqs[5].entries[0]
            .replace_base
            .as_ref()
            .and_then(|rb| rb.prev_revision),
        Some(3)
    );
}
