# Recall Team performance and capacity

Recall Team lets developers search their teammates’ AI coding sessions across shared repositories. The results support a **500-member pilot across 500 repositories**. Groups of 100 members took turns every 30 seconds at a combined 10 reads per second.

Over 10 hours and 10 minutes, 95% of reads finished within **188 ms**. All 366,000 reads met their result checks. In a separate burst with 90 members due for automatic sync, **26 of 3,000 reads missed a team result**. A search can return only local results even when the team has a match.

## How long do common tasks take?

The continuous test used a local build of Recall and synthetic sessions. The p95 and p99 columns give the times within which 95% and 99% of operations finished.

| User action | Samples | p95 | p99 |
| --- | ---: | ---: | ---: |
| Exact search | 256,200 | 150 ms | 387 ms |
| Common term | 54,900 | 268 ms | 432 ms |
| Open session | 54,900 | 99 ms | 231 ms |
| **All reads** | **366,000** | **188 ms** | **384 ms** |
| Write to search | 24,400 | 1.25 s | 3.45 s |

Read times include queueing from the scheduled start, client startup and parsing the complete response. Exact searches and session reads had to return the expected session. Common terms had to yield at least one team result. Separate checks covered ranking and content.

**When can a teammate find my message?** After every tenth explicit sync, a teammate immediately searched for the update. All 24,400 searches succeeded on the first try. The last row measures from the scheduled write to the search result. The p95 target was 30 seconds. Peers read back each of the 244,078 new messages exactly once.

**Can I open a large session?** With the session ID already known and no local copy, the official Recall v1.1.0 CLI fetched and parsed a teammate’s 7.54 MiB session response in 79 ms. All 180 messages and the summary matched. The terminal interface displayed the first and last messages. The Model Context Protocol (MCP) response reported the full count and flagged truncation.

### How do wait times vary by repository access?

The largest gap appeared in common-term searches. At p95, members with access to all 500 repositories waited 52 ms longer than those with access to 44.

![Read p95 with access to 44 vs. 500 repositories. Exact search took 149 vs. 157 ms, common terms 260 vs. 312 ms and opening a session 99 vs. 104 ms.](./assets/poc-read-times.svg)

**Agent traffic.** MCP session searches took 347 ms at p95 across 36,600 requests. Each request started a fresh MCP process.

## What happens under load?

Overall read times met both targets (p95 under 300 ms and p99 under 600 ms). In 15 of 122 five-minute intervals, p99 exceeded the 600 ms target (dashed line). It peaked at 932 ms after 7 hours and 40 minutes.

![Read p99 exceeded 600 ms in 15 of 122 intervals and peaked at 932 ms after 7 hours and 40 minutes.](./assets/poc-client-latency.svg)

### Short tests with the official client

The official macOS arm64 build of Recall v1.1.0 ran three short tests against the same Team build. Both bursts used the same 100 readers. The bursts also changed the mix of operations, so the lower times do not show that higher load improves performance.

| Load | Reads | p95 | p99 |
| --- | ---: | ---: | ---: |
| 10 reads/s for 150 s | 1,500 | 181 ms | 331 ms |
| 100 reads/s for 30 s | 3,000 | 129 ms | 213 ms |
| 100 reads/s for 30 s, repeat | 3,000 | 123 ms | 207 ms |

All 7,500 reads passed their result checks. Peers found all 140 updates in immediate searches and read back all 1,400 messages. These bursts do not establish a sustained rate of 100 reads/s.

### When many members need automatic sync

Without the background service, a search can trigger an automatic sync. A separate test with the local build compared immediate starts with a random delay of up to five seconds. Each burst ran at 100 reads/s for 30 seconds. The delay reduced peak starts but made teammates wait longer for updates. Manual sync and the background service skip this delay.

| Sync timing | Peak syncs/s | Misses per 12,000 reads | Peer wait (p50) |
| --- | ---: | ---: | ---: |
| Immediate | 53–75 | 57 | 0.29–0.45 s |
| Staggered | 16–29 | 26 | 2.43–3.83 s |

All 480 pending updates arrived. All 26 misses with staggered starts came from one burst that began with 90 members due for sync. Seventeen exact searches missed the expected session. Nine common-term searches returned only local results. The cause remains unresolved.

## How does your deployment compare?

The 500-member test ran on one Mac. Two Team replicas shared one PostgreSQL database in a Linux VM. All clients ran on the host.

![Recall CLI and MCP clients reached Nginx in a 4 vCPU, 5.77 GiB Linux VM. Nginx routed requests to two Team replicas that shared PostgreSQL 17.](./assets/poc-test-topology.svg)

| Factor | 500-member test |
| --- | --- |
| Activity | Five groups of 100 members rotated every 30 seconds. Each active member made three reads and two explicit syncs per turn. |
| History | 600,000 synthetic sessions to start, 1,200 per member. The busiest 20 repositories held half the sessions. |
| Access | 460 members could search 44 repositories each. Another 40 could search all 500. Each member enabled sync for two or three repositories. |
| Storage | PostgreSQL used 3.64 GiB for 609,655 active sessions at the end of the continuous test. This excludes WAL, backups and local indexes. |

Compare your peak activity and repository access with this workload. The test ended early, after 10 hours and 10 minutes of the planned 24 hours. We did not test a production network or 500 simultaneous readers.

### Disk budget and larger installations

For a 500-member pilot, the storage model gives **about 26 GiB for one year**. The model assumes 1,200 new sessions per member per year and 5.64 KiB per session from the smaller HTTP test. It allows 4× for larger code changes and another 2× for write-ahead logs (WAL) and table growth. Budget for backups separately.

The chart assumes you keep all sessions. Each estimate rounds to the nearest GiB after the full period.

![Estimated disk after one and three years. For 500 members, 26 and 77 GiB. For 1,000, 52 and 155 GiB. For 3,000, 155 and 465 GiB. For 10,000, 516 and 1,549 GiB.](./assets/poc-disk-budget.svg)

The [deployment guide](./poc-deployment.md#multi-replica-topology-and-connection-rules) gives these starting configurations for larger tests. **All three rows are estimates.** The largest client test used 500 members.

| Members | Team replicas | PostgreSQL |
| ---: | --- | --- |
| 1,000 | 2 × 4 vCPU, 8 GiB each | 8 vCPU, 32 GiB |
| 3,000 | 4 × 4 vCPU, 8 GiB each | 16 vCPU, 64 GiB |
| 10,000 | 6–8 × 8 vCPU, 16 GiB each | 32 vCPU, 128 GiB |

## Server measurements with 20 repositories

Both historical tests used 16 readers and two writers. They measured HTTP response times without client startup or local search.

### Which requests got faster?

The earlier test and the later test each sent 480 searches and 80 dashboard requests. All three search operations had lower p95 times in the later test. The team dashboard (`GET /web`) took **52% longer** at p95.

![Earlier vs. later HTTP p95 in ms. Messages 179.68 vs. 95.25, sessions 155.81 vs. 82.70, file history 90.14 vs. 67.16 and the dashboard 116.38 vs. 177.43.](./assets/poc-http-latency.svg)

Throughput rose from 172.4 to 265.5 HTTP reads/s. The runs ended with 50,084 and 50,037 sessions, respectively. Background writes fell from 165 to 69. The later test also ran `VACUUM (ANALYZE)` before the queries. These differences prevent us from attributing the results to one change.

### How much smaller were the requests?

The import test compared raw JSON with gzip. A separate 35-turn test compared full session rewrites with incremental updates.

![For 50,000 sessions, JSON used 197.63 MiB and gzip used 21.24 MiB. For 35 turns, compressed full rewrites totaled 397.77 KiB and compressed deltas totaled 47.66 KiB.](./assets/poc-request-sizes.svg)

Each pair uses its own scale. The sync test measured both compressed request bodies locally and sent only the incremental updates. Both sync totals exclude the initial session snapshot and HTTP headers.

### Where did the disk space go?

The later test used **275.54 MiB for 50,037 sessions**. The search index and session data each took about 45% of that space.

![The search index used 124.43 MiB, sessions 123.76 MiB, search metadata 15.78 MiB and other data and overhead 11.57 MiB.](./assets/poc-disk-usage.svg)

Other space includes counters, session chunks, queued jobs and database overhead.

## Test methods and supporting data

<details>
<summary>Client builds, workload mix and delivery checks</summary>

The December 2026 test used isolated home directories and local indexes. Twenty departments each had 24 repositories and shared another 20. Each command started the Recall CLI or a fresh MCP process. Both used the Team extension. The same database grew between tests. Recall kept its 800 ms team search deadline.

| Team commit | Recall commit | Regular load | Misses | p95 | p99 |
| --- | --- | --- | ---: | ---: | ---: |
| `cbd112c` | `b6035c4` | 1,500 reads | 12 | 536 ms | 855 ms |
| `d9f69a4` | `43d9c31` | 1,500 reads | 0 | 165 ms | 250 ms |
| `d9f69a4` | `43d9c31` | 366,000 reads | 0 | 188 ms | 384 ms |

Both products changed from the baseline. The official Recall tests used pre-publication Team build `d9f69a4`. The client driver is separate from the HTTP script and is unavailable in this repository.

| Workload | Exact searches | Common-term lists | Session reads | Share via MCP |
| --- | ---: | ---: | ---: | ---: |
| Regular | 70% | 15% | 15% | 25% |
| Burst | 80% | 10% | 10% | 60% |

Both workloads added about 6.67 explicit syncs/s and 0.67 peer searches/s. The database contained 609,155 active sessions when the continuous run began. The 122 complete windows included 244,000 writes. A partial window added 117 reads, 78 writes and eight peer checks. Only complete windows contributed to latency statistics.

Before each explicit sync, the driver added one message to one session. It expected the client to report one accepted session update. The client reported zero in 90 explicit syncs during the continuous run and once in each official burst. A teammate independently confirmed delivery of every message in those syncs. Session totals and the sum of the database counters matched.

The automatic sync comparison used Recall `43d9c31` at 100 reads/s. The driver tested each setting twice with 60 members due and twice with 90 due. Each run started with 60 pending updates. Each range spans four runs. To measure the peak, the driver counted how many members first acquired a sync lock within the same rolling second.

After each run, eight members created new messages. From the time each triggering search returned, a teammate searched every 200 ms until the message appeared. The table shows the range of per-run p50 values (fourth of eight waits).

</details>

<details>
<summary>HTTP results and memory use in the later 20-repository test</summary>

The HTTP benchmark used two Team servers, Nginx 1.27 and PostgreSQL 17 on one 4 vCPU host with 5.77 GiB of RAM. The mixed run checked HTTP status. Three separate searches checked specific matches.

Just before the restart, the Team containers used 31.71 and 30.15 MiB of memory. Nginx used 6.31 MiB and PostgreSQL used 475.8 MiB. This Docker snapshot does not measure peak memory or the 500-member workload.

| Scenario | Observed result |
| --- | --- |
| Initial import | 50,000 sessions in 42.56 s with 16 writers. All 2,000 batches succeeded. |
| Incremental sync | The message content hash matched after 35 incremental updates. |
| Large session | A 7.54 MiB session took 110.81 ms to write and 46.58 ms to read. The hash matched. |
| Mixed traffic | 480 queries and 80 dashboard requests in 2.11 s, or 265.5 HTTP reads/s, alongside 69 writes and two cache flushes. |
| Restart one replica | The replica returned to health in 5.34 s. All 1,271 queries around the restart succeeded without retries. |
| Storage | PostgreSQL averaged 5.64 KiB per session. The 64 counter shards matched the session count. |

| HTTP operation | Samples | p50 | p95 | p99 |
| --- | ---: | ---: | ---: | ---: |
| Search messages | 160 | 57.13 ms | 95.25 ms | 203.72 ms |
| Search titles and summaries | 160 | 54.57 ms | 82.70 ms | 106.51 ms |
| Find file history | 160 | 39.46 ms | 67.16 ms | 79.02 ms |
| Open the dashboard | 80 | 95.02 ms | 177.43 ms | 191.89 ms |

Before database maintenance, message search took 1,260 ms at p95. After `VACUUM (ANALYZE)`, it took 95 ms. Check database statistics after a large import before measuring steady traffic.

</details>

<details>
<summary>Run the HTTP benchmark on an isolated stack</summary>

Follow the [deployment guide](./poc-deployment.md) to start a disposable stack. The test imports synthetic data and restarts the second replica. Export `RECALL_TEAM_ADMIN_TOKEN` and run the command from the repository root.

```bash
python3 scripts/poc_load_benchmark.py \
  --server "http://${RECALL_TEAM_HA_BIND}:${RECALL_TEAM_HA_PORT}" \
  --sessions 50000 \
  --projects 20 \
  --ingest-workers 16 \
  --query-workers 16 \
  --pg-container "$(docker compose -f deploy/ha/docker-compose.ha.yml ps -q postgres)" \
  --docker-project ha \
  --rolling-drain-container "$(docker compose -f deploy/ha/docker-compose.ha.yml ps -q team-server-2)"
```

</details>
