![ci](https://github.com/arjun63phoenix/raftkv/actions/workflows/ci.yml/badge.svg)
# raftkv — a Raft key-value store with a Jepsen-style chaos tester

**[Live project site & interactive Raft lab →](https://arjun63phoenix.github.io/raftkv/)**

A small replicated key-value database written from scratch in Go, **plus a harness that tries to break it**: it
SIGKILLs nodes, partitions and delays the network, and then *proves* from the recorded history that no acknowledged
write was lost or reordered (linearizability).

* **Zero dependencies.** Raft, the write-ahead log, snapshots, the fault-injecting network proxy, the linearizability checker, and the embedded web dashboards are all standard-library Go.
* **Runs on a laptop.** 3–5 nodes are plain local processes; ReadIndex avoids log writes/fsyncs on `GET`, and automatic snapshots + WAL compaction bound RAM and SSD usage.

```
$ make chaos
[   2.5s] FAULT kill n2 (SIGKILL)
[   3.7s] HEAL  restart n2
[   5.3s] FAULT partition [1] | rest
[  10.0s] FAULT delay 113ms per hop on all links
...
faults injected: map[delay:2 kill:3 partition:2]
operations: 30943 (0 indeterminate); checked in 72ms
RESULT: LINEARIZABLE
```

## Architecture

```mermaid
flowchart LR
  subgraph H[chaos harness - one process]
    W[8 concurrent clients<br/>record every op + timestamps]
    N[nemesis<br/>kill / partition / delay]
    C[WGL linearizability checker]
  end
  W -- HTTP GET/PUT/DELETE --> A & B & D
  subgraph Cluster[kvnode processes]
    A[n0] 
    B[n1]
    D[n2]
  end
  A <-. Raft RPC via per-link TCP proxy .-> B
  B <-. proxy .-> D
  A <-. proxy .-> D
  N -- SIGKILL --> Cluster
  N -- block / delay --> P[(proxy links)]
  W --> C
```

Each node (`cmd/kvnode`) layers three pieces:

| Layer | Package | What it does |
|---|---|---|
| HTTP API & Node UI | `internal/kv` | `GET/PUT/DELETE /kv/{key}`, `/status`, `/keys`, `POST /snapshot`, and an embedded node dashboard at `/`. Non-leaders answer `503` + `X-Leader` so clients redirect. |
| State machine | `internal/kv` | In-memory map with snapshot/restore support. Commands carry `(clientID, seq)` so retried requests are applied **exactly once** (sessions are preserved across snapshots). |
| Consensus | `internal/raft` | Leader election, log replication, **ReadIndex** linearizable reads, **snapshots + WAL compaction** (`InstallSnapshot`), crash-safe WAL (JSON lines, `fsync` before every ack). |

**Linearizable reads via ReadIndex.** By default (`-read-index=true`), `GET` confirms leadership via a heartbeat quorum and waits until `applied >= readIndex` before reading from local state—delivering linearizable reads with zero log entries or WAL fsyncs. Pass `-log-reads` (to `chaos`) or `-read-index=false` (to `kvnode`) to route reads through the log instead.

**Snapshots & WAL compaction.** Every `-snapshot-every` applied entries (default `500`), nodes atomically persist `raft.snap` (KV state + client deduplication sessions), truncate the in-memory log, and compact `raft.wal`. Lagging followers catch up via `/raft/snapshot` (`InstallSnapshot`).

### How the chaos tester works

1. **Cluster:** starts N real `kvnode` processes. Node→node Raft traffic flows through a TCP proxy *per directed link*
   (`internal/chaos/proxy.go`), so a partition is just "block these links" and a slow network is "sleep in the proxy".
2. **Nemesis:** one fault at a time, chosen at random from a seeded RNG (half of the kills/partitions target the current leader):
   `kill` (SIGKILL, restart later), `partition` (isolate leader or a random minority), `delay` (50–250 ms per hop).
3. **Workload:** concurrent clients do `get`/`put`/`delete` on a small hot key set (so operations genuinely overlap). Every `put` writes a
   globally unique value. Clients retry across nodes with the *same* sequence number; if they give up the op is recorded as *indeterminate*.
4. **Checker:** (`internal/checker`) partitions the history per key and runs the Wing & Gong / Lowe search with memoization:
   is there a total order of operations that respects real-time order and the register semantics? Indeterminate writes may or may not have taken effect.
5. **Verdict:** exit code 0 = linearizable, 1 = violation (history written to `history.json`, replay with `chaos -check history.json`).

Runs print the seed, so a failure can be replayed with the same fault schedule.

## Quick start

```bash
make test          # unit + integration tests with the race detector
make demo          # 3 nodes, write, kill the leader, read from the new leader
make chaos         # 30 s of faults on 3 nodes, then verify
make dashboard     # interactive 3-node cluster + live chaos dashboard at http://127.0.0.1:9090
./bin/chaos -nodes 5 -clients 12 -duration 60s -faults kill,partition -seed 7
./bin/chaos -ui 127.0.0.1:9090 -ui-hold -duration 20s   # watch a scheduled chaos run in the browser
make chaos-bug     # start nodes with a deliberate stale-read bug: the checker MUST report a violation
```

Manual use:

```bash
./bin/kvnode -id n0 -http :8000 -raft :7000 -peers n1=127.0.0.1:7001,n2=127.0.0.1:7002 -data /tmp/n0
curl -X PUT -d hello localhost:8000/kv/greeting     # 204, or 503 + X-Leader if n0 is not the leader
curl localhost:8000/kv/greeting                     # hello
curl localhost:8000/status                          # role, term, commit index, per-follower replication lag
```

## Results

| Run | Faults injected | Ops | Verdict |
|---|---|---|---|
| 3 nodes, seed 31, snapshot every 20 | 2 kills, 7 partitions | 33,235 | linearizable |
| 5 nodes, seed 32, snapshot every 40 | 2 delays, 2 kills, 4 partitions | 34,569 | linearizable |
| 3 nodes, seed 33, snapshot every 15 | 10 kills | 53,123 | linearizable |
| 3 nodes, seed 34, built with `-race` | 3 delays, 5 kills | 19,639 | linearizable |
| 3 nodes, `-race`, halt on data race | 4 partitions, 2 delays | 11,131 | linearizable |
| 3 nodes, seed 5 | 3 delays, 1 kill, 2 partitions | 25,817 | linearizable |
| 3 nodes, 2 min, Windows laptop | 7 delays, 8 kills, 14 partitions | 8,344 (64 indeterminate) | linearizable |
| 3 nodes, **`-stale-reads` bug on** | none needed | 31,607 | **violation caught** |

(`fsync` on. Throughput depends on your machine. Reproduce any row with `-seed`.)

## Dashboards and metrics

![chaos dashboard](docs/assets/chaos-dashboard.png)

* `./bin/chaos -interactive -ui 127.0.0.1:9090` — kill / restart / partition / delay / heal / snapshot / run workload / check, from the browser.
* Every `kvnode` serves a console at `/` and Prometheus metrics at `/metrics` (leader, term, commit/applied/snapshot index, WAL bytes, per-peer lag).
* State-changing endpoints reject cross-site requests (`internal/guard`), so a web page you visit cannot drive your cluster.

## Bugs found

A chaos tester is only credible if it can fail. Real findings from building this:

* **Intentional bug (`-stale-reads`)**: serving `GET` from local state skips consensus, so a follower returns old data after a write was
  acknowledged. The checker flags it within seconds, and `make chaos-bug` / CI assert that it does.
* **Snapshot commit bug (found in code review, reproduced by a failing unit test)**: a stale heartbeat older than the follower's snapshot could advance its commit index over a divergent, uncommitted log tail. Fixed in `onAppend`; see `TestStaleHeartbeatBelowSnapshotDoesNotCommitDivergentTail`.
* **Windows file semantics**: truncating an `O_APPEND` WAL and renaming over open files fail on Windows; fixed and covered by the test suite.
* **Harness bug that looked like a database bug**: an early version exited via `os.Exit`, skipping cleanup and leaking `kvnode`
  processes. The next run's nodes could not bind their ports, so clients silently talked to the *previous* cluster, whose dedupe table
  still held the old run's `(client, seq)` pairs, and the checker (correctly!) reported reads returning "not found" after acknowledged writes.
  Fixes: clean shutdown, a port-in-use pre-check, and per-run client IDs. Lesson: a violation is only as trustworthy as the test rig.

## Design decisions and known limits

* **Safety first:** the WAL is fsynced before any vote or append is acknowledged; snapshots are written atomically via temp-file rename; a failed write panics the node (crash-stop) rather than ack unpersisted state.
* **Not implemented:** membership changes, PreVote/CheckQuorum (an isolated leader keeps believing it leads, clients time out and fail over), leader leases, TLS.
* **Clock skew** is not injected: this Raft only uses local monotonic timers, so wall-clock skew cannot affect it.
* **What a pass means:** the checker gives a sound verdict for the *recorded* history; it is evidence, not a proof of correctness for all executions. More
  runs, more seeds and longer durations increase confidence.

## Layout

```
cmd/kvnode      node binary            cmd/chaos       harness CLI
internal/guard  same-origin middleware docs/            GitHub Pages project site
internal/raft   consensus + WAL        internal/kv     state machine + HTTP API
internal/checker  linearizability      internal/chaos  cluster, proxy, nemesis, workload
```

## Resume bullet

> Built a Raft-replicated key-value store in Go from scratch (leader election, log replication, fsynced WAL, exactly-once client semantics) and a Jepsen-style chaos harness
> (SIGKILLs, network partitions, latency injection via per-link TCP proxies) that verified linearizability of 180k+ operations across 7 fault-injected runs with a custom Wing–Gong checker;
> the checker also detects a seeded stale-read bug.
