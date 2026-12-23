import gzip
import hashlib
import json
import random
import struct
import subprocess
import threading
import time


def advance_msg_chain(chain: bytes, msgs: list[dict]) -> bytes:
    for msg in msgs:
        h = hashlib.sha256(b"recall-msg-chain/v1")
        h.update(chain)
        h.update(struct.pack("<I", int(msg["seq"])))
        rb = msg["role"].encode("utf-8")
        h.update(struct.pack("<Q", len(rb)))
        h.update(rb)
        cb = msg["content"].encode("utf-8")
        h.update(struct.pack("<Q", len(cb)))
        h.update(cb)
        ts = msg.get("timestamp")
        if ts is not None:
            h.update(b"\x01")
            h.update(struct.pack("<q", int(ts)))
        else:
            h.update(b"\x00")
            h.update(struct.pack("<q", 0))
        chain = h.digest()
    return chain


def advance_ev_chain(chain: bytes, evs: list[dict]) -> bytes:
    for ev in evs:
        h = hashlib.sha256(b"recall-ev-chain/v1")
        h.update(chain)
        h.update(struct.pack("<I", int(ev["seq"])))
        kb = ev["kind"].encode("utf-8")
        h.update(struct.pack("<Q", len(kb)))
        h.update(kb)
        tgt = ev.get("target")
        if tgt is not None:
            tb = tgt.encode("utf-8")
            h.update(b"\x01")
            h.update(struct.pack("<Q", len(tb)))
            h.update(tb)
        else:
            h.update(b"\x00")
        files = ev.get("files", [])
        h.update(struct.pack("<Q", len(files)))
        for fp in files:
            fb = fp.encode("utf-8")
            h.update(struct.pack("<Q", len(fb)))
            h.update(fb)
        chain = h.digest()
    return chain


def run_delta_ingest_v2(
    pool, token: str, repo: str, now_ms: int, terms: list[str], dirs: list[str],
    auth_fn, post_json_fn, stats_fn,
    session_id: str = "poc-delta-v2-session", turns: int = 35,
) -> dict:
    started = now_ms - 120_000
    base_msg = {
        "seq": 1, "role": "user", "timestamp": started,
        "content": "Start incremental delta sync benchmark on " + repo + " " + ("payload-" * 60),
    }
    base_ev = {
        "seq": 1, "kind": "edit", "target": "crates/sync/src/delta_base.rs",
        "files": ["crates/sync/src/delta_base.rs"],
    }
    all_msgs = [base_msg]
    all_evs = [base_ev]
    msg_chain = advance_msg_chain(b"\x00" * 32, all_msgs)
    ev_chain = advance_ev_chain(b"\x00" * 32, all_evs)

    def build_session(msgs: list[dict], evs: list[dict], updated: int) -> dict:
        return {
            "session_id": session_id, "source": "claude", "source_id": "src-delta-v2",
            "title": "Delta Sync Compaction Benchmark",
            "summary": "Append-only delta sync across compaction threshold.",
            "repo_remote": repo, "started_at": started, "updated_at": updated,
            "git_branch": "feat/delta-v2-bench",
            "head_commit": hashlib.sha1(b"poc-delta-v2").hexdigest(),
            "local_only": False, "is_merged_pr": False, "messages": msgs, "events": evs,
        }

    base_gz = gzip.compress(
        json.dumps({"repo_remote": repo, "entries": [{"session": build_session(all_msgs, all_evs, started + 1000)}]}).encode(),
        compresslevel=1,
    )
    st, data, _, base_ms = pool.req("POST", "/v1/sessions/ingest-v2", base_gz, auth_fn(token, {"Content-Encoding": "gzip"}))
    if st != 200 or json.loads(data).get("accepted") != 1:
        raise RuntimeError(f"delta base ingest-v2 failed: {st} {data[:200]!r}")

    delta_lats: list[float] = []
    compaction_turn_ms = 0.0
    delta_wire_b = 0
    full_rewrite_wire_b = 0

    for turn in range(1, turns + 1):
        ts = started + (turn + 1) * 1000
        rng = random.Random(turn * 9973 + 41)
        u_tokens = " ".join(f"{rng.choice(terms)}_{turn:02d}_{k:02d}_{rng.randrange(65536):04x}" for k in range(36))
        a_tokens = " ".join(f"{rng.choice(terms)}_{turn:02d}_{k:02d}_{rng.randrange(65536):04x}" for k in range(36))
        m1 = {"seq": len(all_msgs) + 1, "role": "user", "timestamp": ts, "content": f"delta-turn-{turn:02d}-user {u_tokens}"}
        m2 = {"seq": len(all_msgs) + 2, "role": "assistant", "timestamp": ts + 250, "content": f"delta-turn-{turn:02d}-assistant {a_tokens}"}
        fp = f"{dirs[turn % len(dirs)]}/delta_{turn:02d}.rs"
        ev = {"seq": len(all_evs) + 1, "kind": "edit", "target": fp, "files": [fp]}
        new_msgs = [m1, m2]
        new_evs = [ev]
        next_msg_chain = advance_msg_chain(msg_chain, new_msgs)
        next_ev_chain = advance_ev_chain(ev_chain, new_evs)
        delta_meta = {
            "base_message_count": len(all_msgs),
            "base_event_count": len(all_evs),
            "base_msg_chain": msg_chain.hex(),
            "base_ev_chain": ev_chain.hex(),
            "expected_msg_chain": next_msg_chain.hex(),
            "expected_ev_chain": next_ev_chain.hex(),
        }
        delta_gz = gzip.compress(
            json.dumps({
                "repo_remote": repo,
                "entries": [{"session": build_session(new_msgs, new_evs, ts + 250), "delta": delta_meta}],
            }).encode(),
            compresslevel=1,
        )
        all_msgs.extend(new_msgs)
        all_evs.extend(new_evs)
        full_gz = gzip.compress(
            json.dumps({
                "repo_remote": repo,
                "entries": [{"session": build_session(all_msgs, all_evs, ts + 250)}],
            }).encode(),
            compresslevel=1,
        )
        st, data, _, ms = pool.req("POST", "/v1/sessions/ingest-v2", delta_gz, auth_fn(token, {"Content-Encoding": "gzip"}))
        if st != 200:
            raise RuntimeError(f"delta turn {turn} failed: {st} {data[:200]!r}")
        resp = json.loads(data)
        if resp.get("accepted") != 1 or resp.get("needs_full_resync") or resp.get("conflict_fork_ids"):
            raise RuntimeError(f"delta turn {turn} rejected: {resp}")
        msg_chain = next_msg_chain
        ev_chain = next_ev_chain
        delta_lats.append(ms)
        if turn == 33:
            compaction_turn_ms = round(ms, 2)
        delta_wire_b += len(delta_gz)
        full_rewrite_wire_b += len(full_gz)

    st, data, rd_ms = post_json_fn(pool, "/v1/query", {"operation": "get_session", "session_id": session_id}, token)
    if st != 200:
        raise RuntimeError(f"delta get_session failed: {st} {data[:200]!r}")
    hits = json.loads(data).get("hits", [])
    if len(hits) != 1 or len(hits[0].get("messages", [])) != len(all_msgs):
        raise RuntimeError("delta session message count mismatch")
    exp = hashlib.sha256("".join(m["content"] for m in all_msgs).encode()).hexdigest()
    got = hashlib.sha256("".join(m["content"] for m in hits[0]["messages"]).encode()).hexdigest()
    if exp != got:
        raise RuntimeError("delta session SHA-256 mismatch")
    return {
        "turns": turns,
        "messages_verified": len(all_msgs),
        "events_verified": len(all_evs),
        "base_ingest_ms": round(base_ms, 2),
        "compaction_turn_33_ms": compaction_turn_ms,
        "get_session_ms": round(rd_ms, 2),
        "delta_wire_kib": round(delta_wire_b / 1024, 2),
        "full_rewrite_wire_kib": round(full_rewrite_wire_b / 1024, 2),
        "write_amplification_reduction_x": round(full_rewrite_wire_b / max(1, delta_wire_b), 2),
        "sha256_match": True,
        "turn_latency": stats_fn(delta_lats),
    }


def vacuum_analyze_pg(container: str, user: str, db: str) -> float:
    sql = "VACUUM (ANALYZE) sessions, session_blob_chunks, session_search_index, session_search_meta, webhook_lineage_jobs;"
    t0 = time.perf_counter()
    subprocess.check_call(["docker", "exec", container, "psql", "-U", user, "-d", db, "-qc", sql], stdout=subprocess.DEVNULL)
    return round(time.perf_counter() - t0, 2)


def pg_footprint(container: str, user: str, db: str) -> dict:
    sql = (
        "ANALYZE sessions; ANALYZE session_blob_chunks; ANALYZE session_search_index; "
        "ANALYZE session_search_meta; ANALYZE webhook_lineage_jobs; "
        "SELECT json_build_object("
        "'db_bytes', pg_database_size(current_database()),"
        "'sessions_total_bytes', pg_total_relation_size('sessions'),"
        "'chunks_total_bytes', pg_total_relation_size('session_blob_chunks'),"
        "'search_index_total_bytes', pg_total_relation_size('session_search_index'),"
        "'search_meta_total_bytes', pg_total_relation_size('session_search_meta'),"
        "'stats_shards_total_bytes', pg_total_relation_size('project_session_stats_shards'),"
        "'webhook_jobs_total_bytes', pg_total_relation_size('webhook_lineage_jobs'),"
        "'active_sessions', (SELECT COUNT(*) FROM sessions WHERE retract_state='active'),"
        "'active_chunk_rows', (SELECT COUNT(*) FROM session_blob_chunks),"
        "'shard_active_sum', (SELECT COALESCE(SUM(active_count),0) FROM project_session_stats_shards),"
        "'gin_posting_elements', (SELECT COALESCE(SUM(cardinality(blind_hashes)+cardinality(file_hashes)),0) FROM session_search_index)"
        ");"
    )
    out = subprocess.check_output(["docker", "exec", container, "psql", "-U", user, "-d", db, "-Atc", sql], text=True)
    s = json.loads([ln.strip() for ln in out.splitlines() if ln.strip().startswith("{")][-1])
    n = max(1, int(s["active_sessions"]))
    for k, c in (
        ("bytes_per_session_total", "db_bytes"),
        ("bytes_per_session_sessions_tbl", "sessions_total_bytes"),
        ("bytes_per_session_gin_tbl", "search_index_total_bytes"),
        ("bytes_per_session_meta_tbl", "search_meta_total_bytes"),
        ("avg_gin_postings_per_session", "gin_posting_elements"),
    ):
        s[k] = round(s[c] / n, 1)
    s["shard_parity_ok"] = s["active_sessions"] == s["shard_active_sum"]
    return s


def capture_container_footprint(project: str) -> dict:
    out = subprocess.check_output(["docker", "stats", "--no-stream", "--format", "{{json .}}"], text=True)
    prefix = f"{project}-"
    rows: dict[str, dict] = {}
    for ln in out.splitlines():
        ln = ln.strip()
        if not ln:
            continue
        item = json.loads(ln)
        name = item.get("Name", "")
        if not name.startswith(prefix):
            continue
        short = name[len(prefix):]
        if short.endswith("-1"):
            short = short[:-2]
        rows[short] = {
            "container": name,
            "mem_usage": item.get("MemUsage", ""),
            "net_io": item.get("NetIO", ""),
            "cpu_perc": item.get("CPUPerc", ""),
        }
    return rows


def run_rolling_drain(pool, token: str, container: str, post_json_fn, stats_fn) -> dict:
    stop = threading.Event()
    lk = threading.Lock()
    lats: list[float] = []
    failed = 0
    retries_before = pool.get_transient_retries()

    def worker() -> None:
        nonlocal failed
        while not stop.is_set():
            try:
                st, _, ms = post_json_fn(pool, "/v1/query", {"operation": "search_sessions", "query": "scheduler replica", "limit": 10}, token)
                with lk:
                    if st == 200:
                        lats.append(ms)
                    else:
                        failed += 1
            except Exception:
                with lk:
                    failed += 1

    threads = [threading.Thread(target=worker, daemon=True) for _ in range(4)]
    for t in threads:
        t.start()
    healthy = False
    restart_sec = 0.0
    try:
        time.sleep(0.25)
        t0 = time.perf_counter()
        subprocess.check_call(["docker", "restart", "-t", "25", container], stdout=subprocess.DEVNULL)
        deadline = time.perf_counter() + 30.0
        while time.perf_counter() < deadline:
            status = subprocess.check_output(
                ["docker", "inspect", "-f", "{{.State.Health.Status}}", container], text=True
            ).strip()
            if status == "healthy":
                healthy = True
                break
            time.sleep(0.25)
        restart_sec = time.perf_counter() - t0
        time.sleep(0.25)
    finally:
        stop.set()
        for t in threads:
            t.join(timeout=5.0)
    retries_during = pool.get_transient_retries() - retries_before
    if not healthy or failed > 0 or not lats:
        raise RuntimeError(f"rolling drain failed: healthy={healthy} failed={failed} completed={len(lats)}")
    return {
        "container": container,
        "restart_elapsed_sec": round(restart_sec, 2),
        "queries_completed": len(lats),
        "failed_queries": failed,
        "transient_retries": retries_during,
        "latency": stats_fn(lats),
    }
