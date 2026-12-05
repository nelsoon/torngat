# Testing

## Unit and integration tests

`cargo test --workspace --all-features --locked`, or `scripts/ci-local.sh` for everything CI runs
(fmt, clippy, tests, cargo-deny).

CI runs the tests with [cargo-nextest](https://nexte.st) (`cargo nextest run --workspace
--all-features --locked`, then `cargo test --workspace --all-features --locked --doc`, which
nextest does not run), so the test programs run in parallel; `scripts/ci-local.sh` does the same
when `cargo-nextest` is installed (`cargo install cargo-nextest --locked`) and otherwise falls back
to `cargo test` with a notice. The same tests run either way. `.config/nextest.toml` holds what must
not run in parallel: the TPM tests, which share the one software TPM (one at a time), and the store
simulation (alone on the machine). A new test that uses a shared resource (the software TPM, a
fixed port, a fixed path) joins that file; nextest runs every test in its own process, so a
process-wide lock in a test program does not hold.

The store's write-budget measurement (writes/s of a single fsyncing replica) is an example, not a
test: `cargo run -p torngat-store --example write_budget --release` (optional `STORM_WRITES=n`).

## Load tool (fake nodes)

`crates/loadtest` (`torngat-loadtest`, test tooling: in no image and no release) plays many nodes
against a real `torngatd` controller, over the real control protocol and mTLS, and checks what
they are sent. Build it with `cargo build --release -p torngat-loadtest`; it needs only the
controller's addresses, its CA certificate (`identity/ca.pem`) and a copy of its admin token
(`admin-token`, read from the file, never printed). The controller must allow file keys
(`torngatd init --tpm optional`). Run it on machines other than the controller's, and raise the
open-file limit (`ulimit -n 65536`) on both sides: each fake node holds one connection.

1. `torngat-loadtest provision --api HOST:8443 --ca-file ca.pem --token-file admin-token
   --join HOST:7444 --prefix ld --count 2500 --dir nodes` joins the nodes `ld-00000` to
   `ld-02499` for real: a join token for each through the API, a new P-256 file key, the join
   protocol (16 at once, the join endpoint's limit). Keys and certificates stay in `nodes/`
   (0600); nodes already there are skipped, so it can be run again.
2. `torngat-loadtest run --prefix ld --count 2500 --dir nodes --control HOST:7443 --api HOST:8443
   --ca-file ca.pem --token-file admin-token --project load/p1 --out run.jsonl
   --phase-file phase` plays them (`--api`, `--ca-file` and `--token-file` also give each node the role
   `compute` through the API once it registers; without them the nodes have no role, a warning says so,
   and nothing is placed on them), as `torngat_agent::session` does: connect (TLS sessions resumed
   across reconnects), `Register` with an inventory of `--memory-mib` (640 GiB by default: ten
   instances of 64 GiB fit, and none fit a real controller node), a heartbeat every 2 s (with its
   stream's number and digest), the `Sync` stream (with the inventory of what it holds, kept
   across its sessions as the agent keeps it) and the `Requests` stream, `ReportInstance` once per instance, generation and
   session, and the agent's backoff between sessions (200 ms doubling to 10 s, no jitter, reset
   after a session of 30 s). Nodes start evenly over `--ramp-secs`.
3. `torngat-loadtest api --api HOST:8443 --ca-file ca.pem --token-file admin-token --project
   load/p1 create --prefix i- --count 25000` creates instances (64 GiB, one vCPU) through the
   API, 32 at once; `api ... touch --count 1000` gives 1,000 of them a new generation (vCPUs 1 and
   2 in turn).

Signals to `run` mark what happens: `SIGUSR2` ends a phase (the next one is named by the content
of `--phase-file`), `SIGUSR1` makes every node end its session and reconnect at once,
`SIGINT`/`SIGTERM` end the run. Once a phase has ended, every node's latest set is compared with
the API's list of instances (in a task of its own, so that signals are still handled; for up to
`--settle-secs`, 60 by default, and until the scheduler has placed every instance), then the phase
is printed and appended to `--out` as a JSON line; `torngat-loadtest merge a.jsonl b.jsonl` adds up the reports of
several generators by phase.

What it reports, per phase: latency (count, median, 99th and 99.9th percentiles, maximum) of
connecting, each RPC, the first set (from the stream's opening and from the session's start), the
gap without a set after a session ended, the delivery of a change made through the API (from the
instance's `update_time`, so the generators' clocks must be synchronized with the controller's),
and the API's own calls; errors per RPC and status code; why sessions ended; connection attempts
and first sets per second (waves); the most calls in flight at once.

What it checks (failures are printed and counted, `failures` in the report): a set never holds an
instance whose status names another node, the same uid twice or an older generation than one the
node had; a node never gets an instance the API places on another node; a set never leaves out
an instance the API still places on its node; and once the system has settled, each node's
latest set is the API's. The first three hold in any history; the last two rely on what the
tool's scenarios do (instances placed once and never moved, uids never reused). The API is read
page by page, not as one view: an instance it still shows unplaced is not held against a node
that already has it.

`run` exits non-zero when any check failed in any phase (the report is written as before; the last
line says how many failures there were). A failure is any line of the report's failures list:
the checks above, a node whose latest set still differs from the API's after the settle time,
instances the API still shows unplaced after the settle time (`unplaced after ...`), the API
unreadable at the end of the settle time, a phase after the first at the end of which the API
lists no instance at all (unless `--allow-empty` is given), anything recorded after the last
phase ended, and a report file that cannot be written. `provision` exits non-zero if a node fails to join.

The fake nodes are not the agent. They do not renew their certificate, refresh their inventory
periodically, or send storage, volume-key, image, network or disk reports; what they hold is
checked but never acted on; every request the controller sends is answered as failed; the
inventory is synthetic. Their traffic therefore understates the controller's write load from
those reports, and results should be read as a lower bound on it.

`run --tcp-nodelay` is an experiment: the nodes dial with the same TLS but set `TCP_NODELAY` on
their side, which the agent's connector does not.

The controller's side is read from its debug log
(`RUST_LOG=...,torngat_controller::node_index=debug,torngat_store::sm=debug`): `node index
built` (rows, read and total time), `leadership confirmed on tick` (once a second: how long the
confirmation took and the store's last log, applied and snapshot indexes, from which the write
rate follows), `leadership confirmed for syncs` (each batch) and `snapshot built` (size and
time); CPU, memory and file descriptors from `/proc`.

## Store simulation

`crates/store/tests/sim.rs` is a seeded simulation of the replicated store. Upstream openraft is
fuzzed separately; this test covers our integration: preconditions, revisions, the fjall state
machine, snapshots, watches and restarts.

Per seed it starts 3 voters (even seeds) or 5 voters (odd seeds) with the log and state machine
on disk, snapshotting every 20 entries, and runs 2-4 concurrent clients against whichever node
they believe leads. Clients do compare-and-swap counter increments (read, then put value+1 on
the revision read) and blind puts, creates and deletes. A third of their reads are made on any
replica behind the leader's read index, as a member that is not the leader will serve them: the
index is asked of the believed leader over the simulated network (with its cuts, losses and
delays), then the replica waits until it has applied it and reads. After about a quarter of their
operations they also take a view of a random replica's local state (`Store::local_view`). The
store's own bounds are 1 s for a read and 1.5 s for a write, within the clients' 2 s, so that
clients meet the store's `Unavailable`. A nemesis meanwhile isolates nodes (often
the leader), partitions the cluster, heals, stops and restarts nodes from their directories,
stalls a replica's state machine for 0.2-2.5 s (as a frozen disk: entries commit, nothing is
applied, writes answer `Unavailable` and commit later), and
changes message loss (0-5% of requests and responses) and delay (0-50 ms). At the end it heals, waits for all replicas to
apply the same index and checks:

1. Convergence: every replica holds identical keys, values and revisions.
2. Durability: the last acknowledged write of every key is present at its revision, or was
   superseded by a later write or delete that the history can explain.
3. Counters: acked increments <= final value <= acked + unknown; on each replica's watch stream
   counter values rise by exactly one between resets.
4. Revisions: acknowledged revisions are unique and respect real-time order; a linearizable read,
   on the leader or on any replica behind a read index, never goes behind an acknowledged write
   that completed before it began; watchers saw each acknowledged write at its revision, and
   replicas agree on the event at every revision.
5. Watches: revisions strictly increase between resets (lag, snapshot install or restart), and
   no acknowledged put inside a segment's revision range is missing from it.
6. Local views: no row's revision is above the view's applied index, every row was written, each
   view is the state as of its applied index (no change any watcher saw at or below it is missing,
   none above it is there), and a replica's applied index never goes back.

Every write is classified as acknowledged, definitely failed (precondition failed, or refused by
a non-leader before anything was appended) or unknown (timeout, the store's `Unavailable`, Raft
error, shutdown); unknown writes may or may not have been applied and the checks allow for both.

A second test, `simulation_with_production_settings`, runs the same seeds and checks the same
invariants with the production Raft settings that matter between replicas (pre-vote on, at most 16
entries per append) on top of the simulation's own timing. The seed variables apply to both.

### Running

```sh
cargo test -p torngat-store --test sim -- --nocapture   # seeds 0..8, about 12 s on 8+ cores
TORNGAT_SIM_SEEDS=64 cargo test -p torngat-store --test sim -- --nocapture
TORNGAT_SIM_SEED=17 cargo test -p torngat-store --test sim -- --nocapture
TORNGAT_SIM_SEED=17 TORNGAT_SIM_DETERMINISM=1 cargo test -p torngat-store --test sim -- --nocapture
```

Seeds run in parallel, one per CPU; `TORNGAT_SIM_THREADS=1` runs them one after another
(about 40 s for the default seeds in a debug build).

Each seed prints a summary: operations acknowledged, failed and unknown, restarts, watch resets
(snapshot installs, lag or restarts), the last term (elections) and snapshot index per node. A failure panics with `sim seed N: invariant violated: ...`; rerun with
`TORNGAT_SIM_SEED=N`.

### Reproducing a failure

A seed fixes the cluster size, every client's plan, the nemesis schedule and the message
fault decisions. It does not make a run bit-exact: fjall and the log run background threads,
fsync takes real time, the simulated clock is tied to wall time (see below), and which message
meets which fault decision depends on task interleaving. Interleavings and histories are not
reproducible, only schedules.
A failing seed usually fails again but not always; run it several times, and a loop over a
neighbouring range of seeds finds more. `TORNGAT_SIM_DETERMINISM=1` runs the first selected seed
twice and prints how much of the schedule and history repeated. In practice the nemesis schedule
and every client's planned operations repeat exactly (an isolate aimed at "the leader" depends on
who leads at that moment), while the outcomes, and therefore the history, differ between runs.

### Time

The test runs on a current-thread tokio runtime with a paused clock, which the test advances by
hand a few times faster than real time. Plain auto-advancing paused time does not work: tokio
cannot see the log's fsync thread, so whenever the runtime waits for an fsync the clock would jump
to the next timer, and election timeouts would fire before any write completes. The clock driver
instead keeps a blocking task in flight (which inhibits auto-advance) and advances the clock one
tick per real half millisecond. That ties virtual time to wall time, which is what makes
histories irreproducible. Heavily loaded machines (for example `taskset -c 0`) still pass,
with more elections and unknown outcomes.

### Not covered

- Power loss and torn writes on disk: nodes are stopped gracefully (`Store::shutdown`) and
  restarted from the same directory; fsync is never cut short.
- Corruption of files at rest.
- Membership changes under faults (the voter set is fixed), and reads on learners.
- The peer service: a read index travels between replicas as a plain call on the simulated
  network, not through the real transport.
- Raft itself (openraft is fuzzed upstream).
