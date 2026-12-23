#!/usr/bin/env python3
import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor, as_completed
import gzip
import hashlib
import http.client
import json
import math
import os
from pathlib import Path
import random
import threading
import time
from urllib.parse import urlparse

from poc_load_phase2 import (
    capture_container_footprint,
    pg_footprint,
    run_delta_ingest_v2,
    run_rolling_drain,
    vacuum_analyze_pg,
)

TERMS = (
    "scheduler partition migration checkpoint deadlock backpressure replica snapshot "
    "compaction telemetry serializer validator idempotent watchdog ratelimit circuitbreaker "
    "handshake keyset pagination sharding encryption envelope lineage correlate webhook "
    "dispatcher janitor retract auditlog federation tokenizer blindindex pipeline throughput "
    "latency failover quorum lockorder mempool streamreader gzipcodec decompress allocator "
    "ringbuffer checksum heartbeat leasecache notified epochbump readmodel writeahead "
    "autovacuum ginposting btreeleaf batchsize workqueue tenantrole grouprule rbacguard zeroloss"
).split()

DIRS = (
    "crates/core/src crates/api/src crates/storage/src crates/sync/src crates/query/src "
    "crates/auth/src crates/lineage/src crates/web/src services/gateway/src services/worker/src"
).split()

SOURCES = ("claude", "codex", "cursor", "gemini")
DAY_MS = 86_400_000


def pct(vals: list[float], p: float) -> float:
    if not vals:
        return 0.0
    s = sorted(vals)
    return round(s[min(len(s) - 1, max(0, math.ceil((p / 100.0) * len(s)) - 1))], 2)


def stats_ms(vals: list[float]) -> dict:
    if not vals:
        return {"count": 0, "p50_ms": 0.0, "p95_ms": 0.0, "p99_ms": 0.0, "max_ms": 0.0}
    return {"count": len(vals), "p50_ms": pct(vals, 50.0), "p95_ms": pct(vals, 95.0), "p99_ms": pct(vals, 99.0), "max_ms": round(max(vals), 2)}


class HttpPool:
    def __init__(self, base_url: str, timeout: float = 65.0):
        p = urlparse(base_url)
        self.scheme, self.host = p.scheme, p.hostname or "127.0.0.1"
        self.port = p.port or (443 if p.scheme == "https" else 80)
        self.timeout, self.tls = timeout, threading.local()
        self._retry_lock = threading.Lock()
        self.transient_retries = 0

    def _conn(self) -> http.client.HTTPConnection:
        c = getattr(self.tls, "c", None)
        if c is None:
            cls = http.client.HTTPSConnection if self.scheme == "https" else http.client.HTTPConnection
            c = cls(self.host, self.port, timeout=self.timeout)
            self.tls.c = c
        return c

    def _bump_retry(self) -> None:
        with self._retry_lock:
            self.transient_retries += 1

    def get_transient_retries(self) -> int:
        with self._retry_lock:
            return self.transient_retries

    def req(
        self, method: str, path: str, body: bytes | None = None,
        headers: dict[str, str] | None = None, retries: int = 3,
    ) -> tuple[int, bytes, dict[str, str], float]:
        hdrs = dict(headers or {})
        err: Exception | None = None
        for i in range(retries + 1):
            t0 = time.perf_counter()
            try:
                c = self._conn()
                c.request(method, path, body=body, headers=hdrs)
                r = c.getresponse()
                data = r.read()
                ms = (time.perf_counter() - t0) * 1000.0
                if r.status in (502, 503, 504) and i < retries:
                    self._bump_retry()
                    time.sleep(0.05 * (2**i))
                    continue
                return r.status, data, {k.lower(): v for k, v in r.getheaders()}, ms
            except Exception as exc:
                err = exc
                c = getattr(self.tls, "c", None)
                if c is not None:
                    c.close()
                self.tls.c = None
                if i < retries:
                    self._bump_retry()
                    time.sleep(0.05 * (2**i))
        safe = path.split("?", 1)[0]
        raise RuntimeError(f"HTTP {method} {safe} failed: {err}")


def auth(token: str, extra: dict[str, str] | None = None) -> dict[str, str]:
    h = {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}
    if extra:
        h.update(extra)
    return h


def post_json(pool: HttpPool, path: str, obj: dict, token: str) -> tuple[int, bytes, float]:
    st, data, _, ms = pool.req("POST", path, json.dumps(obj).encode(), auth(token))
    return st, data, ms


def make_session(
    idx: int, repo: str, now_ms: int, needle: str | None = None, nfile: str | None = None
) -> dict:
    rng = random.Random(idx * 1_000_003 + 17)
    heavy = (idx % 10) < 3
    age = (
        95 * DAY_MS + (idx % 10_000) if needle == "cold"
        else 3_600_000 + (idx % 10_000) if needle == "hot"
        else (92 + (idx % 85)) * DAY_MS if (idx % 10) == 9
        else (idx % (88 * DAY_MS // 1000)) * 1000
    )
    started, updated = now_ms - age - 60_000, now_ms - age
    mc, ec, pnum = (28 if heavy else 7), (10 if heavy else 3), idx % 20
    branch = f"feat/module-{pnum:02d}-task-{idx % 400:03d}"
    chosen = rng.sample(TERMS, 12 if heavy else 6)
    msgs = []
    for m in range(mc):
        t1, t2 = chosen[m % len(chosen)], chosen[(m + 3) % len(chosen)]
        text = (
            f"Investigating {t1} and {t2} on {branch} for sym_{pnum:02d}_{(idx + m) % 5000:04d} "
            f"(ticket_{(idx * 7 + m) % 20000:05d}) in {repo} step {m} zero-loss replay."
        )
        if needle == "hot" and m == mc // 2:
            text += " needle_hot_alpha needle_hot_beta"
        elif needle == "cold" and m == mc // 2:
            text += " needle_cold_alpha needle_cold_beta"
        msgs.append({"seq": m + 1, "role": "user" if m % 2 == 0 else "assistant", "timestamp": started + m * 1000, "content": text})
    evs = []
    for e in range(ec):
        fp = nfile if (nfile and e == 0) else f"{DIRS[(idx + e) % len(DIRS)]}/mod_{(idx + e) % 250:03d}.rs"
        evs.append({"seq": e + 1, "kind": "edit" if e % 2 == 0 else "read", "target": fp, "files": [fp]})
    return {
        "session_id": f"poc-sess-{idx:06d}", "source": SOURCES[idx % len(SOURCES)],
        "source_id": f"src-{idx:06d}", "title": f"Refactor {chosen[0]} {chosen[1]} #{idx % 999}",
        "summary": f"Handled {chosen[0]} and {chosen[1]} across {ec} files on {branch}.",
        "repo_remote": repo, "started_at": started, "updated_at": updated,
        "git_branch": branch, "head_commit": hashlib.sha1(f"poc-commit-{idx}".encode()).hexdigest(),
        "local_only": False, "is_merged_pr": False, "messages": msgs, "events": evs,
    }


def setup_repos(pool: HttpPool, token: str, n_projects: int) -> list[str]:
    prefix = "github.com/poc-enterprise"
    st, data, _, _ = pool.req("GET", "/v1/me", headers=auth(token))
    if st != 200:
        raise RuntimeError(f"/v1/me failed: {st}")
    if prefix not in json.loads(data).get("excluded_remotes", []):
        st, data, _ = post_json(pool, "/v1/admin/groups", {"host_prefix": prefix, "visibility": "internal", "maintainer_only_create": False}, token)
        if st not in (200, 201, 409):
            raise RuntimeError(f"create group failed: {st} {data[:200]!r}")
    repos = [f"{prefix}/repo-{p:02d}" for p in range(n_projects)]
    for repo in repos:
        st, data, _ = post_json(pool, "/v1/projects/enable", {"repo_remote": repo}, token)
        if st not in (200, 201):
            raise RuntimeError(f"enable {repo} failed: {st} {data[:200]!r}")
    return repos


def run_ingest(
    pool: HttpPool, token: str, repos: list[str], total: int, batch_size: int, workers: int, now_ms: int
) -> dict:
    hot_i = min(total - 1, max(0, total // 3))
    cold_i = min(total - 1, max(1, (2 * total) // 3))
    file_i = min(total - 1, max(2, total // 2))
    by_repo: dict[str, list[int]] = {r: [] for r in repos}
    for i in range(total):
        by_repo[repos[i % len(repos)]].append(i)
    batches = [(r, idxs[s : s + batch_size]) for r, idxs in by_repo.items() for s in range(0, len(idxs), batch_size)]

    lats: list[float] = []
    codes: Counter[int] = Counter()
    raw_b = wire_b = acc_n = 0
    lk = threading.Lock()

    def send(item: tuple[str, list[int]]) -> None:
        nonlocal raw_b, wire_b, acc_n
        repo, idxs = item
        sessions = [
            make_session(
                idx, repo, now_ms,
                needle="hot" if idx == hot_i else ("cold" if idx == cold_i else None),
                nfile="src/poc/needle_target_file.rs" if idx == file_i else None,
            )
            for idx in idxs
        ]
        raw = json.dumps({"repo_remote": repo, "sessions": sessions}).encode()
        gz = gzip.compress(raw, compresslevel=1)
        st, data, _, ms = pool.req("POST", "/v1/sessions/ingest", gz, auth(token, {"Content-Encoding": "gzip"}), retries=4)
        acc = int(json.loads(data).get("accepted", 0)) if st == 200 else 0
        with lk:
            lats.append(ms)
            codes[st] += 1
            raw_b += len(raw)
            wire_b += len(gz)
            acc_n += acc

    t0 = time.perf_counter()
    with ThreadPoolExecutor(max_workers=workers) as ex:
        for f in as_completed([ex.submit(send, b) for b in batches]):
            f.result()
    sec = time.perf_counter() - t0
    if codes.get(200, 0) != len(batches) or acc_n != total:
        raise RuntimeError(f"ingest mismatch: codes={dict(codes)} accepted={acc_n}/{total}")
    return {
        "sessions": total, "batches": len(batches), "elapsed_sec": round(sec, 2),
        "sessions_per_sec": round(total / sec, 1), "batches_per_sec": round(len(batches) / sec, 1),
        "raw_mib": round(raw_b / 1048576, 2), "wire_gzip_mib": round(wire_b / 1048576, 2),
        "gzip_ratio": round(raw_b / max(1, wire_b), 2),
        "status_counts": {str(k): v for k, v in codes.items()},
        "batch_latency": stats_ms(lats),
        "hot_needle_session": f"poc-sess-{hot_i:06d}",
        "cold_needle_session": f"poc-sess-{cold_i:06d}",
        "file_needle_session": f"poc-sess-{file_i:06d}",
    }


def run_zero_loss_large(pool: HttpPool, token: str, repo: str, now_ms: int) -> dict:
    chunk = ("Zero-loss enterprise audit payload segment UTF8-cafe-tokyo-" + ("x" * 160)) * 200
    msgs = [
        {"seq": i + 1, "role": "user" if i % 2 == 0 else "assistant", "timestamp": now_ms - 5000 + i, "content": f"turn-{i:03d}: {chunk}"}
        for i in range(180)
    ]
    raw = json.dumps({
        "repo_remote": repo,
        "sessions": [{
            "session_id": "poc-zero-loss-large-session", "source": "claude", "source_id": "src-large-01",
            "title": "Large Zero-Loss Roundtrip Proof", "summary": "Multi-megabyte session storage without truncation.",
            "repo_remote": repo, "started_at": now_ms - 10_000, "updated_at": now_ms, "git_branch": "feat/zero-loss-proof",
            "messages": msgs,
            "events": [{"seq": 1, "kind": "edit", "target": "crates/core/src/zero_loss_large.rs", "files": [f"crates/core/src/f_{k:03d}.rs" for k in range(80)]}],
        }],
    }).encode()
    gz = gzip.compress(raw, compresslevel=1)
    st, data, _, in_ms = pool.req("POST", "/v1/sessions/ingest", gz, auth(token, {"Content-Encoding": "gzip"}))
    if st != 200:
        raise RuntimeError(f"large ingest failed: {st} {data[:200]!r}")
    st, data, rd_ms = post_json(pool, "/v1/query", {"operation": "get_session", "session_id": "poc-zero-loss-large-session"}, token)
    if st != 200:
        raise RuntimeError(f"large get_session failed: {st} {data[:200]!r}")
    hits = json.loads(data).get("hits", [])
    if len(hits) != 1 or len(hits[0].get("messages", [])) != len(msgs):
        raise RuntimeError("large session message count mismatch")
    exp = hashlib.sha256("".join(m["content"] for m in msgs).encode()).hexdigest()
    got = hashlib.sha256("".join(m["content"] for m in hits[0]["messages"]).encode()).hexdigest()
    if exp != got:
        raise RuntimeError("large session SHA-256 mismatch")
    return {"raw_mib": round(len(raw) / 1048576, 2), "wire_gzip_mib": round(len(gz) / 1048576, 2), "messages_verified": len(msgs), "sha256_match": True, "ingest_ms": round(in_ms, 2), "get_session_ms": round(rd_ms, 2)}


def get_web_cookie(pool: HttpPool, token: str) -> str:
    st, data, _ = post_json(pool, "/v1/auth/web-ticket", {}, token)
    if st != 200:
        raise RuntimeError(f"web-ticket failed: {st}")
    u = urlparse(json.loads(data)["login_url"])
    st, _, hdrs, _ = pool.req("GET", u.path + (f"?{u.query}" if u.query else ""), retries=0)
    if st not in (302, 303):
        raise RuntimeError(f"web ticket exchange failed: {st}")
    cookie = hdrs.get("set-cookie", "").split(";", 1)[0].strip()
    if not cookie:
        raise RuntimeError("missing session cookie")
    return cookie


def run_mixed_queries(
    pool: HttpPool, token: str, repos: list[str], ing: dict, q_workers: int, now_ms: int
) -> dict:
    cookie = get_web_cookie(pool, token)

    def check_needle(op: dict, expected: str) -> float:
        st, body, ms = post_json(pool, "/v1/query", op, token)
        if st != 200:
            raise RuntimeError(f"needle query failed: {st} {body[:200]!r}")
        sids = [h["session_id"] for h in json.loads(body).get("hits", [])]
        if expected not in sids:
            raise RuntimeError(f"missing {expected} in {sids}")
        return ms

    hot_ms = check_needle({"operation": "search_messages", "query": "needle_hot_alpha needle_hot_beta", "limit": 10}, ing["hot_needle_session"])
    cold_ms = check_needle({"operation": "search_messages", "query": "needle_cold_alpha needle_cold_beta", "limit": 10}, ing["cold_needle_session"])
    file_ms = check_needle({"operation": "file_history", "path": "src/poc/needle_target_file.rs", "limit": 10}, ing["file_needle_session"])

    stop = threading.Event()
    bg_ok = bg_err = flush_ok = q_err = 0
    lk = threading.Lock()
    buckets: dict[str, list[float]] = {k: [] for k in ("search_messages_20repo", "search_sessions_20repo", "file_history_20repo", "web_dashboard")}

    def bg_write() -> None:
        nonlocal bg_ok, bg_err
        seq = 0
        while not stop.is_set():
            repo = repos[seq % len(repos)]
            gz = gzip.compress(json.dumps({"repo_remote": repo, "sessions": [make_session(900_000 + (seq % 200), repo, now_ms + seq * 1000)]}).encode(), 1)
            try:
                st, _, _, _ = pool.req("POST", "/v1/sessions/ingest", gz, auth(token, {"Content-Encoding": "gzip"}))
            except Exception:
                st = 0
            with lk:
                if st == 200:
                    bg_ok += 1
                else:
                    bg_err += 1
            seq += 1

    tasks = [(k, i) for i in range(160) for k in ("search_messages_20repo", "search_sessions_20repo", "file_history_20repo")] + [("web_dashboard", i) for i in range(80)]

    def exec_task(item: tuple[str, int]) -> None:
        nonlocal q_err
        kind, i = item
        t1, t2 = TERMS[i % len(TERMS)], TERMS[(i * 5 + 3) % len(TERMS)]
        if kind == "web_dashboard":
            st, _, _, ms = pool.req("GET", "/web", headers={"Cookie": cookie})
        else:
            op = (
                {"operation": "search_messages", "query": f"{t1} {t2}", "limit": 20} if kind == "search_messages_20repo"
                else {"operation": "search_sessions", "query": f"{t1} {t2}", "limit": 20} if kind == "search_sessions_20repo"
                else {"operation": "file_history", "path": f"{DIRS[i % len(DIRS)]}/mod_{i % 250:03d}.rs", "limit": 20}
            )
            st, _, ms = post_json(pool, "/v1/query", op, token)
        with lk:
            if st == 200:
                buckets[kind].append(ms)
            else:
                q_err += 1

    bgs = [threading.Thread(target=bg_write, daemon=True) for _ in range(2)]
    for t in bgs:
        t.start()
    t0 = time.perf_counter()
    with ThreadPoolExecutor(max_workers=q_workers) as ex:
        for idx, f in enumerate(as_completed([ex.submit(exec_task, t) for t in tasks])):
            f.result()
            if idx in (150, 350):
                st, _, _ = post_json(pool, "/v1/admin/flush-keys", {"revoke_kms": False, "restore_kms": False}, token)
                if st == 200:
                    flush_ok += 1
    sec = time.perf_counter() - t0
    stop.set()
    for t in bgs:
        t.join(timeout=5.0)
    if q_err or bg_err or flush_ok != 2:
        raise RuntimeError(f"mixed errors: q_err={q_err} bg_err={bg_err} flush_ok={flush_ok}")
    return {
        "elapsed_sec": round(sec, 2), "total_requests": len(tasks), "qps": round(len(tasks) / sec, 1),
        "query_errors": q_err, "concurrent_bg_writes": bg_ok, "bg_write_errors": bg_err,
        "mid_flight_flush_keys_ok": flush_ok,
        "needle_recall_ms": {"hot_needle_ms": round(hot_ms, 2), "cold_95d_needle_ms": round(cold_ms, 2), "file_needle_ms": round(file_ms, 2)},
        "latencies": {k: stats_ms(v) for k, v in buckets.items()},
    }


def main() -> int:
    ap = argparse.ArgumentParser()
    for flag, kw in (
        ("--server", {"default": "http://127.0.0.1:8080"}), ("--admin-token", {"default": os.environ.get("RECALL_TEAM_ADMIN_TOKEN", "")}),
        ("--sessions", {"type": int, "default": 50_000}), ("--projects", {"type": int, "default": 20}),
        ("--batch-size", {"type": int, "default": 25}), ("--ingest-workers", {"type": int, "default": 16}),
        ("--query-workers", {"type": int, "default": 16}), ("--pg-container", {"default": ""}),
        ("--pg-user", {"default": "recall"}), ("--pg-db", {"default": "recall_team"}),
        ("--docker-project", {"default": ""}), ("--rolling-drain-container", {"default": ""}),
        ("--json-out", {"type": Path, "default": None}),
    ):
        ap.add_argument(flag, **kw)
    args = ap.parse_args()
    if not args.admin_token:
        raise SystemExit("set --admin-token or RECALL_TEAM_ADMIN_TOKEN")
    pool = HttpPool(args.server)
    now_ms = int(time.time() * 1000)
    repos = setup_repos(pool, args.admin_token, args.projects)
    ing = run_ingest(pool, args.admin_token, repos, args.sessions, args.batch_size, args.ingest_workers, now_ms)
    delta = run_delta_ingest_v2(pool, args.admin_token, repos[0], now_ms, TERMS, DIRS, auth, post_json, stats_ms)
    large = run_zero_loss_large(pool, args.admin_token, repos[0], now_ms)
    pre_query_vacuum_sec = vacuum_analyze_pg(args.pg_container, args.pg_user, args.pg_db) if args.pg_container else None
    mixed = run_mixed_queries(pool, args.admin_token, repos, ing, args.query_workers, now_ms)
    report = {
        "server": args.server,
        "projects": args.projects,
        "ingest": ing,
        "delta_ingest_v2": delta,
        "large_zero_loss_roundtrip": large,
        "mixed_query_and_ha": mixed,
    }
    if args.pg_container:
        fp = pg_footprint(args.pg_container, args.pg_user, args.pg_db)
        fp["pre_query_vacuum_analyze_sec"] = pre_query_vacuum_sec
        report["postgres_footprint"] = fp
    if args.docker_project:
        report["container_footprint"] = capture_container_footprint(args.docker_project)
    if args.rolling_drain_container:
        report["rolling_sigterm_drain"] = run_rolling_drain(pool, args.admin_token, args.rolling_drain_container, post_json, stats_ms)
    txt = json.dumps(report, indent=2)
    if args.json_out:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(txt + "\n", encoding="utf-8")
    print(txt)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
