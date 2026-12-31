# Testing

## Unit and integration tests

`cargo test --workspace --all-features --locked`, or `scripts/ci-local.sh` for everything CI runs
(fmt, clippy, tests, cargo-deny).

CI runs the tests with [cargo-nextest](https://nexte.st) (`cargo nextest run --workspace
--all-features --locked`, then `cargo test --workspace --all-features --locked --doc`, which
nextest does not run), so the test programs run in parallel; `scripts/ci-local.sh` does the same
when `cargo-nextest` is installed (`cargo install cargo-nextest --locked`) and otherwise falls back
to `cargo test` with a notice. The same tests run either way. CI splits the nextest run into three
partitions that run as separate jobs (`--partition hash:N/3`, N = 1, 2, 3) from one build: the job
`build-tests` compiles the test programs once (`cargo nextest archive`) and the three partitions run that archive, so a
re-run of a failed partition compiles nothing; together they are every
test, and one partition is reproduced locally with the same flag, for example
`cargo nextest run --workspace --all-features --locked --partition hash:2/3`. `.config/nextest.toml` holds what must
not run in parallel: the TPM tests, which share the one software TPM (one at a time), and the store
simulation (alone on the machine). A new test that uses a shared resource (the software TPM, a
fixed port, a fixed path) joins that file; nextest runs every test in its own process, so a
process-wide lock in a test program does not hold. The same file ends a test still running after
10 minutes (`slow-timeout`; the slowest takes about 90 s on CI): it fails as `TIMEOUT`, so a hang
fails the run instead of holding it for hours.

The TPM tests need the software TPM (`out=$(scripts/swtpm.sh start) && eval "$out"` sets
`TORNGAT_TEST_TCTI`). Without it, a TPM test prints "skipping TPM test" and passes on a developer
machine, but it fails when `TORNGAT_REQUIRE_TPM=1` or `CI` is set, so a run that lost the TPM cannot
go green. CI and `scripts/ci-local.sh` set `TORNGAT_REQUIRE_TPM=1`; `scripts/test-ci-workflow.sh`
checks that they do. The rule is one file, `crates/agent/tests/support/tpm_env.rs`, included by
each TPM test program.

`scripts/swtpm.sh` runs one software TPM per port (`SWTPM_PORT`, default 2321). `start` refuses, with a
message naming the port and the pid, when that port's swtpm still runs, and prints
`TORNGAT_SWTPM_OWNER` with the other exports. `stop` ends only a swtpm whose owner it is given, so
`out=$(scripts/swtpm.sh start) && eval "$out"` and the `stop` in the same shell work, and a second
agent on the same port cannot stop the first one's TPM (it is refused, naming the pid). A swtpm
left by a killed run is stopped by its exact PID, which the refusal names. `swtpm` is started with
every descriptor above 2 closed, so it never holds a build slot's lock. Take a slot with
`flock -o <lock> <command>` (`-o` closes the lock's descriptor before the command runs, so only
`flock` holds it); a slot's agents still share its port, so wrap start, tests and stop in one
command under the lock.

A test that needs an address before something listens there (a member's recorded peer address, a
port given to the real program) does not pick a port and let it go: another test can take it in
between. It keeps a socket bound there with `SO_REUSEADDR` that does not listen (`free()` in
`crates/torngatd/tests/common/mod.rs`): a dial there is refused, no other process is given the
port, and listeners that bind with `SO_REUSEADDR` (tokio's `TcpListener::bind`, the controller's
`tls::listen`) still bind it. A port taken does not end `torngatd run --controller-child`: its
controller program fails and is started again every 2 s on the same ports, so a test waiting for
its API waits in vain.

Other causes of tests that failed only on a loaded machine (#139), and what the tests do instead:

- A replica that just became leader may lose the election's aftermath to another one, and refuses
  a membership change until an entry of its term is committed: a test acts on a leader once it has
  committed a write (`settle` in the store's tests, `settled_leader` in the controller's and the
  members'). A confirmation of that leader with a short bound waits for the same first entry
  (`a_cut_off_leader_is_not_confirmed`).
- A bound shorter than the store's, given to a store handle to make a step time out, applies to
  that handle only: the test's own writes and reads go through a handle with the store's bounds
  (`a_barrier_that_waits_too_long_answers_unavailable_and_the_next_is_taken`).
- A test that something is not held back by a lock holds that lock until the work is done, not for a
  time that the work must be quicker than. What it times meanwhile is something that needs no disk
  (`the_lock_of_the_members_seen_never_holds_raft_back`).
- An agent sends a report again that failed: a test that counts writes gives the store more time
  (`env_with_time` in `crates/controller/tests/common/mod.rs`), so that a call is slow and does not fail.
- The memory of a virtual machine can drift while a test runs on it, and an agent reports it: a report
  of a small drift alone is not one of the writes a test counts (`but_for_the_memory` in
  `crates/controller/tests/host_status.rs`).
- A case that is only there when two things happen within a time measures that time, and is made again
  when the machine took longer (`a_session_its_node_closed_just_before_the_change_is_closed_with_1012`).
- Two things that a program must find together, with none of its passes between them, are made while a
  pass is held, not one quickly after the other (`a_suspended_instance_is_not_started_again` in
  `crates/controller/tests/suspension.rs`).
- A write that answered `Unavailable` may not be committed yet, and a read made then may answer the
  old value: a test that needs it committed and not applied waits until a read index is past it,
  with a deadline (`callers_of_a_cached_value_share_a_failed_read`).
- A member's entry reaches a follower after the leader answered: a test that asks a follower about
  it waits until that follower has applied it.
- A test that waits for a point another future is to reach also ends when that future ends first,
  and says with what (`make_with` in `crates/apiserver/src/storage/type_tests.rs`).
- A test that something stops at a point waits until that point is reached, with a deadline, and
  only then watches for a fixed time that it goes no further
  (`the_boot_image_s_install_halts_at_the_stop_asked` in `crates/agent/src/stage/system.rs`,
  `an_instance_with_disks_and_one_without_never_overfill_a_node` in the controller): one
  that watched from the start read a file whose sync before the rename had not ended.
- A window asserted "not before" a bound is measured from the instant the code measures it from
  (an index's last identity read, not the cut that came after it), and a floor of work done is
  reached by running until it is, with a deadline, not by counting what a fixed time allowed.
- A test that reads on paused tokio time until a connection ends has no process started in its
  test program: a process started holds a copy of every descriptor until it executes its own, so
  the end comes late in real time, and the idle runtime moves its clock to the test's next timer
  meanwhile (`crates/local/tests/stdin_socket.rs` runs the one test that starts processes).
- A test that captures log lines sets one subscriber for its whole program and captures per
  thread (`logged` in `crates/controller/tests/operations.rs`): tracing caches each callsite's
  interest, and a callsite first reached on another thread while a subscriber of this thread
  alone was set can be cached as of no interest, its line lost. `LogCapture` in
  `crates/apiserver/tests/api.rs` does the same.
- A race between two sides asserted to be won by each side at least once gives the slower side a
  lead that grows while it loses, and runs rounds until each side won one, with a limit.
- A test that writes beside background tasks of its own (a reconciler it paused, whose last
  proposal can still land) retries a compare-and-swap it lost, when the code it stands in for
  writes alone.
- A seam socket takes two connections at once (`crates/seam/src/bounds.rs`, `CONNECTIONS`), and a
  connection the client closed holds its place until the server sees it closed: a test makes
  its calls on one connection it keeps (`call_by_path` in `crates/seam/src/server/tests.rs`), not
  a new one per call, which can be closed before its call is read (a transport error, `Unknown`).
  The liveness stream's socket is the same (`raw_on` in `crates/seam/src/heard/tests.rs`). A client
  whose connection was cut connects again by itself: it is dropped before two others are made.
- A test that needs two answers of one connection to reach the node in an order waits until the
  first is on the connection before it sends the second (`sync_cut_sent` in
  `crates/controller/tests/refused_reports.rs`): the server sends each stream's answer from a
  task of its own, in no set order. A node's `Sync` request ends with its inventory, so its end
  says nothing of when the node read the answer.
- A test that stalls a store's apply gives the short bound to a clone made for the stalled calls
  only (`with_timeouts` on a clone): the store's setup writes and the read after the stall go
  through the handle with the store's bounds. On a disk busy with other writers a setup write
  took more than 400 ms (`crates/store/tests/store.rs`).
- A test that stalls an apply to hold a write back, and asserts what comes after that write, makes
  the write on a handle whose write bound is out of its reach
  (`a_key_pull_cut_by_a_leader_change_gives_nothing` in `crates/controller/tests/follow_leader.rs`):
  with the store's 10 s, an apply that ended late on a busy disk came after the write had given up.
- A hand-over of leadership asked just after a write can fail by design: the member it goes to
  ignores it while its log misses the leader's last entry, and an election then picks any member. A
  test that needs a given member to lead asks again until it does, within a deadline (`Joins::hand`
  in `crates/controller/tests/common/joins.rs`), and one that needs the move to meet that write
  counts only a move that ended while the write was still held.
- A replica restarted from a committed vote names that vote's leader (`known_leader`) until the
  leader's lease and an election timeout have passed, then campaigns: a test that asserts it
  names none waits until it has campaigned, not a fixed time (`crates/store/tests/recover.rs`).
- A test that needs a write committed and not applied (its apply stalled) waits until the write
  is committed before it goes on: on a slow disk the write's short bound can run out before its
  entry is even in the log (`an_unanswered_write_rebuilds_the_view`).
- A test of what the node index answers gives the index bounds out of its reach
  (`unreachable_bounds` in `crates/controller/src/node_index/tests.rs`), and a stream's first sync
  a wait to match: with the production ones, a confirmation late on a slow disk ends a new
  stream `UNAVAILABLE` before its first set, as it should, and an apply later than its bound
  refuses a sync (`a_sync_holds_every_write_answered_before_it`). So does a test that holds a batch while
  it writes (`a_node_revoked_during_a_batch_is_refused_or_ended`): the batch gave up at its bound
  before the write was answered.
- A write racing a clean-up that removes its directory can fail with `NotFound`: a test whose
  point is that nothing is left takes that failure as one outcome
  (`a_part_that_lands_after_the_delete_leaves_nothing`).
- A node is live for `LIVENESS_TIMEOUT` (10 s of real time) after it was heard, and the scheduler
  places only on a live node: a scheduler test hears its nodes again just before the passes that
  must place, not only when it puts them (`put_node` in
  `crates/controller/src/scheduler/view/tests/mod.rs`). On a loaded machine a setup of 80 writes
  took longer, and the pass placed nothing.
- A scheduler test that gives the controller's handle 300 ms bounds to make a stalled pass fail
  makes its other passes through the same scheduler on a handle with the store's bounds
  (`unhurried`): a barrier or a placement on a busy disk took longer than 300 ms.
- A test of what a cache answers while its copy is young gives that cache an age of its own, far
  out of reach (`KeyCache::with_max_age` in `crates/apiserver/src/admin_keys.rs`), and checks
  the production age with a second cache that it lets expire: two store writes between its reads
  took more than the production second.
- A test that counts a store's reads while its copy is fresh gives the copy bounds that last the
  whole test (`Three::form_lasting` in `crates/apiserver/tests/forward.rs`): past the production 3 s
  the copy catches up again, which counts as a read.
- A test of how a voter that does not lead refuses a node opens the stream once that voter answers
  the node's heartbeat (`sync_at` in `crates/controller/tests/follow_leader.rs`): a voter held up
  for more than 3 s refuses every node as not current, before it looks at the node.
- A writer that stands in for the controller beside a client's read-modify-write updates pauses
  after each write it lands, longer while no update ends (`Statuses` in
  `crates/apiserver/tests/api.rs`): an update's read-to-write grew past a fixed pause, each of its
  `CAS_RETRIES` attempts lost to a status write, and it was refused `409`, as it should be against
  a writer that fast.
- A test in which a voter must tell a removed member that it was removed serves the voter's peer
  listener, as `run_controller` does (`Wired::controller_listener`), not a non-voting member's
  (`Wired::listener`), which closes a connection from a removed member's address before TLS
  (`Leader::start` in `crates/torngatd/src/reset/tests.rs`). A standby whose removal the restarted leader committed
  before the standby had connected again was never refused as removed there, so its leave guard
  held its leave for good and no new member was made.
- A `flock` belongs to every copy of the descriptor it was taken on, and a process started by
  another test's thread has such a copy until it executes its program: a state directory let go
  only by closing it could be busy for its next holder. `torngatd`'s lock is unlocked when it is
  dropped (`Held` in `crates/torngatd/src/main.rs`), not only closed, and so is a stopped store's
  (`DirLock` in `crates/store/src/lib.rs`): a test that read the store of a controller that had
  ended was refused by a copy of the read's own check, just let go.
- A test that asks whether one write of two keys is there reads both keys from one view
  (`token_and_identity` in `crates/controller/tests/join.rs`): with a read of each, the write that
  landed between them looked half made.
- A look at a state a test has a time to reach (`until` in `crates/controller/tests/storage.rs`)
  reads with that time as its bound (`read`), not the store's 5 s: a disk stalled for longer than
  that failed seven tests at once, `Unavailable`, each with most of its time left.
- A test that keeps a former leader from learning who leads cuts every other member's messages to
  it, not only those of the member it hands leadership to
  (`a_stream_ended_by_a_leader_that_knew_no_successor_names_it_once_known`): on a loaded machine
  that member lost the lead to the third within the hand-over's wait, and the third told it.
- A wait for a state to settle (unchanged for a time) does not count its absence: a node with no
  stream for 2 s may only be between two, waiting before it connects again, so the time starts
  again while there is none, within a deadline
  (`a_controller_back_as_a_follower_sends_nodes_on` in `crates/controller/tests/follow_leader.rs`).

The peer transport's tests (`crates/peer/src/tests/`) run real TLS between stores of one test
process on loopback sockets, each member on an address of its own (`127.a.b.k` for member `k`, on
ports the system picks), so that the listener's check of source addresses is real: Linux routes
the whole `127.0.0.0/8` to loopback. `a.b` is drawn for each cluster (`Cluster::ip`): the port of a
member that one test stopped, and still dials, can go to a listener of the test beside it, which
would take those calls as its own members' if both had the same addresses. Their bounds that are
times, rates or large sizes (handshake and request timeouts, snapshot size, wait and rate,
connection caps) are shortened in the tests that reach them, each passing case kept well apart from
its bound for loaded runners; the defaults are pinned by `the_bounds_are_pinned`. A listener's key
can be made to sleep while it signs (`Slow` in `crates/peer/src/tests/mod.rs`, in place of a TPM's): the
test ends the sleep, so none measures how long a signature takes.

The joins through any controller (`crates/controller/tests/join_pass.rs`, and the TPM cases in
`join_tpm.rs`) run three voters of one store on the in-process Raft network, each with a real join
endpoint and a controller certificate of its own on `127.0.0.11` to `127.0.0.13` at one port
(`crates/controller/tests/common/joins.rs`, included by both with `#[path]`); a joining node
connects from `127.0.0.1`, which is no member's address, and a test that must come from a member's
address binds its client to one. `join_pass.rs` installs one log subscriber for its whole program,
to check what is logged during a join. The console sessions through a follower are in
`crates/apiserver/tests/forward.rs` (fake nodes, `testing::Three::form_with`) and, with a real agent,
`crates/controller/tests/follow_leader.rs`.

The membership reconciler's tests (`crates/controller/tests/membership.rs`) run the same way, with
the stores wired as `torngatd` wires them (`torngat_peer::Wired`: the transport's dialer as the Raft
network, the store's own member records as the member list): one store and one listener per member,
each in a directory of its own, so that a member can be stopped and started again from it at its
address. The reconciler's passes are run by the test (`membership::reconcile_once`) until a record
reaches the state waited for, within a bound.

**The release rule.** A known-answer test vector of a stored or wire form (a stored value's exact
bytes, a backup's contents, a message in its encoded form) is only ever added to. The vectors of the
previous release stay in the tests and run on every change: a release reads what the previous one
wrote, or refuses it explicitly, and a vector is never edited or deleted to make a change pass. A
release that changes a form adds the new vector beside the old one and keeps the old one running.
The cluster level (`crates/members/src/tests.rs`, `the_stored_level_known_answers`) is one of them.
So are the control messages of the release before control protocol numbers
(`crates/proto/src/protocol.rs`,
`messages_of_the_release_before_numbers_read_as_none_known_answer`).

**The control protocol number.** A change of `crates/proto/proto/control.proto`, or of the JSON
forms carried in `Register` and `Sync` (the node's report, the objects sent to it), that a peer of
the current control protocol number could misread, or could not do without (a field that must be
understood, a changed meaning, a call removed, a change of `API_VERSION`), raises
`torngat_proto::CONTROL_PROTOCOL` (and the oldest number to the one before it). A change of the
meaning of a field of those JSON forms raises it too. A change that a peer of the current number
skips safely (a new `Sync` kind, which a node declares; a new call with a stated fallback on
`UNIMPLEMENTED`) does not. The rule is in the header of `control.proto`. A test enforces that a
decision was made (`crates/proto/tests/protocol_number.rs`): every PR that changes `control.proto`
appends one line to `crates/proto/proto/control.proto.hashes` (the number, the file's SHA-256, and
"number raised: …" or "same number: …" with the reason); the test prints the line to add. It does
not judge the reason, and does not see the JSON forms. The tests of the rule use numbers injected in tests
(`Controller::with_control_protocol`): a cluster of one build cannot produce a refusal.

**The seam protocol number** (#144). The seam (`crates/proto/proto/seam.proto`) is spoken between
the programs of one controller, which are one executable: one number only is accepted
(`torngat_proto::seam::SEAM_PROTOCOL`), so every change of the file raises it, and so does a
change of meaning without one. `crates/proto/tests/seam_protocol.rs` enforces it: every PR that
changes `seam.proto` appends to `crates/proto/proto/seam.proto.hashes` a line with the new number,
the file's SHA-256 and "number raised: …" (no "same number" line is accepted); the test prints the
line to add. The same file checks that every message of a seam call has a bound in the codec's
table (`every_seam_message_has_a_bound`), that the calls are the pinned list
(`the_seam_s_calls_are_the_pinned_list`), that no field is a cluster key
(`no_seam_field_is_a_cluster_key`), and the encoding by known answers: a vector is never edited
or deleted, and a new protocol number adds new ones. The operations on the wire are also pinned
against the controller program's named operations, with the ones not on the wire yet listed
(`the_list_of_operations_is_pinned`, `crates/torngatd/tests/store_sides.rs`), and the seam's
server, client and wire are scanned for the cluster keys' names
(`no_seam_message_carries_the_cluster_keys`) and the server for a `FAILED_PRECONDITION` other
than the protocol number's (`no_operation_answers_failed_precondition_as_a_status`).

The store's write-budget measurement (writes/s of a single fsyncing replica) is an example, not a
test: `cargo run -p torngat-store --example write_budget --release` (optional `STORM_WRITES=n`).

## Schemas of the API's types

Every type of `api/` that is read or written as JSON has a schema, with the feature `schema`
(`cargo test -p torngat-api --all-features schema`). The tests are `api/src/schema/tests.rs`:
values made from each schema are read by the type and written back, then changed at one place at a
time (a field more or less, `null`, another type, a number past its bound), and the reader and the
schema must agree on each. Where they may differ is one function there, `may_differ`.

A new type: derive `schemars::JsonSchema` beside `serde`'s and add its name to `described!`, or to
`NOT_DESCRIBED` when no client sends or reads it; `every_type_is_described` names one that is in
neither. A time takes `schemars(with = "crate::schema::Time")`, an enum with `#[serde(other)]`
takes `schemars(transform = crate::schema::open)`, and a type with a `Deserialize` of its own needs
a schema by hand and its values in `what_a_name_s_reader_refuses_its_schema_refuses`.
`crate::validate` checks a value against a schema with the keywords the description uses, and
fails on any other.

## The API's description

`api/openapi/customer.json` and `operator.json` are generated and committed. After a change of a
route, of a type of `api/` or of its doc comments:

```sh
cargo run -p torngat-apiserver --features describe --example describe
```

`the_committed_description_is_the_generated_one` fails until then and shows the first lines that
differ. The other tests are in `crates/apiserver/src/describe/tests.rs`
(`cargo test -p torngat-apiserver --all-features describe`). They pin the names that a client's
generated code has: the operations' ids (a permission's name, or the id in `SHARED` where several
calls ask the same one, or none) and the schemas'.

The first paragraph of a doc comment in `api/` is published: say there what a user of the API needs,
and after an empty line what is for who changes the code. An issue or decision in parentheses is
left out; `no_description_says_anything_internal` fails on any other, on a link or a name of the code.
A new parameter needs its text in `api/src/describe.rs`.

## Tests cited by docs/SECURITY-NOTES.md

Each sub-point (the leaf bullet) of `docs/SECURITY-NOTES.md` names the test that enforces it after
`Test:`, `Tests:` or `tested by`, each name in backquotes up to the end of the sentence. A sub-point
with no test says `Not yet enforced (#N)`. `scripts/test-notes-map.sh` checks each name:

- A path (it has a `/` or ends in `.rs` or `.sh`: `scripts/test-image-keys.sh`, `tests/vectors.rs`)
  must exist anywhere in the tree, as given or as the end of a longer path.
- Any other name must be a test function under `crates/` or `api/`: a `fn` with `#[test]`,
  `#[tokio::test]` (or another `#[…::test]`) or `#[ignore …]` among the attributes above it. A
  helper `fn`, a `mod`, a file name or a `fn` in a comment does not count. `a::b` needs `b` to be
  a test whose file, directories or inline modules include `a`; `a::tests` needs a test in a
  module `tests` under `a`; `a::*` any test under `a`; `name_*` a test whose name starts so.
- A word with no `_` and no `::` is checked only if it names a test; otherwise it is prose
  (`openssl`, `Debug`), so a typo in a test name without `_` is not caught.
- In parentheses only the first name is checked (usually the path of the test's file), unless it
  is a `Type::item`, the code under test; the other words there are prose.

The script fails when a name is missing and, without `--lenient`, when a sub-point has neither a
citation nor the marker; CI runs it without `--lenient`, so every sub-point carries one of the two.
It finds tests by reading the sources line by line (rustfmt layout), not by compiling them.
`scripts/test-notes-map-test.sh` tests the script. The labels of the release workflow entry are
checked by `scripts/test-release-workflow.sh`.

## How long a large organization takes to count

`crates/seam/examples/quota_build.rs` writes an organization of 100,000 objects into a store of one replica and times its
first count for the quotas, the questions after it and a count made again. It needs a release build, about 1 GB free in
`TMPDIR`, on a disk, and some minutes, so CI builds it and does not run it:
`TMPDIR=/var/tmp cargo run --release -p torngat-seam --features test-util --example quota_build -- 100000`.

## Load tool (fake nodes)

`crates/loadtest` (`torngat-loadtest`, test tooling: in no image and no release) plays many nodes
against a real `torngatd` controller, over the real control protocol and mTLS, and checks what
they are sent. Build it with `cargo build --release -p torngat-loadtest`; it needs only the
controller's addresses, its CA certificate (`identity/ca.pem`), an administrator's key file
(`torngat admin-key new`, its fingerprint given to `init --admin-key` or added with `torngat
admin-key add`; read from the file, never printed) and, for instances in a customer's project, the key file of a
[service account](user/service-accounts.md) of theirs. The controller must allow file keys
(`torngatd init --tpm optional --peer-address <address> --admin-key <fingerprint>`). Run it on machines other than
the controller's, and raise the open-file limit (`ulimit -n 65536`) on both sides: each fake node holds one connection.

`--api` is an address of the customers' API (`host:port`, port 8443), `--platform-api` one of the
operators' (port 8444), each repeated for each controller (`torngat member list` shows them). A call
is made to the side that has its path: it goes to the address that served the last one; where it cannot connect, or is
answered with a redirect (that controller does not lead), it tries the next address given, never
the redirect's target; a connection that takes more than 5 s (TCP, TLS) counts as one that could
not be made. A call served that way is counted and timed as `api.<call>.moved`, apart
from `api.<call>`, which keeps the timings of a leader's own answers; the calls after it go
straight to the address that served it. A request whose connection fails once it may have been
sent, or whose answer does not come within 60 s, is not tried again elsewhere (it may have been
done): it counts as an error (`api.<call>.err.0`), and the next call starts at the next address.
A call that takes more than 120 s in all is ended as `api.<call>.err.0` too, without moving to
the next address (a backstop above the bounds per address). Any other answer ends the
call where it was given: during an election a controller that knows no leader answers `503`,
which is not tried elsewhere and shows as `api.<call>.err.503` until a leader is elected. With
one address that does not lead, every call fails with the redirect.

The customers' API of a controller that does not lead answers `503`, not a redirect: the tool does not try the next
address, and its calls keep failing there. Give the leader's address as the first `--api`.

1. `torngat-loadtest provision --api HOST:8443 --platform-api HOST:8444 --ca-file ca.pem --key-file admin.pem
   --join HOST:7444 --prefix ld --count 2500 --dir nodes` joins the nodes `ld-00000` to
   `ld-02499` for real: a join token for each through the API, a new P-256 file key, the join
   protocol (16 at once, the join endpoint's limit). Keys and certificates stay in `nodes/`
   (0600); nodes already there are skipped, so it can be run again. A name the controller
   already has as a node (joined from another `--dir`, or one whose files were lost) gets no
   token: the API refuses a token for a node name in use until that node is removed, so use a
   fresh `--prefix` or remove those nodes first.
2. `torngat-loadtest run --prefix ld --count 2500 --dir nodes --control HOST:7443 --api HOST:8443
   --platform-api HOST:8444 --ca-file ca.pem --key-file admin.pem --project system/load --out run.jsonl
   --phase-file phase` plays them (`--api` and `--platform-api` may be repeated, as above; they, `--ca-file` and `--key-file` also give each node the role
   `compute` through the API once it registers; without them the nodes have no role, a warning says so,
   and nothing is placed on them), as `torngat_agent::session` does: connect (TLS sessions resumed
   across reconnects), `Register` with an inventory of `--memory-mib` (640 GiB by default: ten
   instances of 64 GiB fit, and none fit a real controller node), a heartbeat every 2 s from a random point of
   its period (with its stream's number and digest), the `Sync` stream (with the inventory of what it holds, kept
   across its sessions as the agent keeps it) and the `Requests` stream, `ReportInstance` once per instance, generation and
   session (held back after a refusal for the write budget as the agent holds it back, each refusal
   counted as `report_instance.refused`), and the agent's own backoff before every connection
   attempt, the first included (the same code and policy: a random wait under a cap of 1 s that
   doubles to 20 s, back to 1 s only after a session that got its set and lasted 2 minutes). Nodes
   start evenly over `--ramp-secs`. For a customer's project add `--project-key-file app.pem`, as in 3 below:
   without it the run is refused at its start.

   As the agent since #503, a node reads its `Sync` stream beside its reports: a reader takes
   every message as it comes (each set is checked and timed when it arrives) and a worker sends
   the reports of the newest set, so a `ReportInstance` the controller is slow to answer does not
   stop the node reading (`sync.messages_while_reporting` counts the messages read while a report
   was in flight). As the agent, a node follows the leader, with the agent's own rounds
   (`torngat_agent::controllers::Round`): `--control` is only where it starts. Each round tries
   the controller of its last complete comparison, then the controller list that comparison sent
   (from a place taken from the node's name), then `--control`; a controller that does not lead
   refuses with the leader's address, which is dialed next, at once. A session ended by a moved
   leader (its stream, a report or its last heartbeat refused with that address) starts the next
   round at once with the leader named (`leader.followed`), as a request for a new comparison
   does, together at most once per 15 s; otherwise the next round waits as above. A controller
   that goes away is left for the next controller of the list. Counted: `round.refused.followed`
   and `round.refused` (a refusal in a round, its hint followed or not), `round.again` (a hinted
   leader not ready yet, dialed again after a short wait), `round.unserved` (a round in which no
   controller gave a set), `controllers.list_refused` (a controller list that failed its checks,
   ignored whole), `session.end_waits_for_report` (a stream that ended while a report pass was
   in flight: the session ends once that pass does, as the agent's). Unlike the agent, a fake node takes its stream from the leader only,
   never from a voter (`platform/settings/nodestreams`).
3. `torngat-loadtest api --api HOST:8443 --platform-api HOST:8444 --ca-file ca.pem --key-file admin.pem --project
   system/load create --prefix i- --count 25000` creates instances (64 GiB, one vCPU) through the operators'
   API, 32 at once, and the project `system/load` first if there is none. To measure the customers' API, give a
   customer's project, which is there already, and `--project-key-file app.pem`, the key of a service account with the
   role `editor` on it: `--project acme/load --project-key-file app.pem`. `api ... touch --count 1000` gives 1,000 of them a new generation (user data set and cleared in turn).

A call of the tool to the API that is answered `429` with `Retry-After` (nothing was done) is sent again after that
time and up to as much again, five times in all at most. The report counts each `429` (`api.<call>.429`) and each time
a call was sent again (`api.<call>.sent_again`), and times a call served so apart, waits included
(`api.<call>.held_back`): a run with none of them was not held back. A call refused five times is an
`api.<call>.err.429`.

Signals to `run` mark what happens: `SIGUSR2` ends a phase (the next one is named by the content
of `--phase-file`), `SIGUSR1` makes every node end its session and reconnect at once, `SIGHUP`
kills the controller (below), `SIGINT`/`SIGTERM` end the run. Once a phase has ended, every node's latest set is compared with
the API's list of instances (in a task of its own, so that signals are still handled; for up to
`--settle-secs`, 60 by default, and until the scheduler has placed every instance), then the phase
is printed and appended to `--out` as a JSON line; `torngat-loadtest merge a.jsonl b.jsonl` adds up the reports of
several generators by phase.

What the people and the service accounts of organizations do has a mode of its own, `torngat-loadtest people --api ...
--platform-api ... --ca-file ... --key-file ... [--name PHASE] [--out FILE]`, with four steps:

- `sign-in --org acme [--org ...] --people 100 --within-secs 60 --provider HOST:PORT --provider-ca ca.pem --client
  torngat --sessions FILE` (`--client` is the client id in each organization's record of the provider) signs in `p-00000` to `p-00099` in each organization, one of each organization in turn, evenly over that time; `--each 8` does it eight
  times for each of them, `--from` begins at another number. A sign-in is tried again when `torngat login` would: after a `5xx` and after a `429` that
  names no full bound, for 30 s in all. What fails after that is what a person would see. `sign_in` is its time with those waits, `api.exchange` that
  of one try, `sign_in.sent_again` counts the tries after the first and `api.exchange.err.<status>` why.
  The sessions go into a new file (0600), a secret as long as they last: `sign-out --sessions FILE` ends them all and removes it. Those that have not
  ended, after a failure or `SIGINT`, stay in the file, and the same command goes on with them.
  With `--sign-out` in place of `--sessions` each is ended at once.
- `work --rate 50 --secs 60` with who asks and what they ask sends requests at a fixed rate. Who, in turn: each session of `--sessions
  FILE`, `--account-key acme=app.pem` (a service account's key file), `--as-admin system` (the administrator of `--key-file`), and
  `--guess acme`, somebody who sends another made-up session each time; together, if several are given. Only `--as-admin` shows the administrator's key. What, each caller all of it: `--get PATH`, `--touch PATH`
  (one instance, whose user data is written over), `--delete PATH` (of something that is not there: any answer but `404` and `409` is a failure).
  **`--touch` and `--delete` are for test instances only: what the path names is changed, or deleted if it is there.** `{org}` in a path is the caller's
  organization, and `{n}` a number of six digits, as in the names that `api ... create` gives, from 0 to one less than `--objects`. With `--pages`
  each read of a list asks for the page after the last one. `api.get` is the time from the sending, `due.get`
  from the moment the request was due, with its wait for a place among `--in-flight`: compare that one. `late` counts the requests that began over 2 ms
  after their moment. `not_sent` counts those given up at the end: the rate was not reached, and the step fails. The first `--warm-up-secs` (2) come
  before `--secs`, and their times are not in the report. `largest_answer_bytes` is what it says, in the report of one process.
- `hold --post PATH --count 128` (or `--put`) holds that many requests at once, whose bodies come slowly and are never whole, so nothing is
  done. `hold.held` were open to the end (25 s; a body that is not an image's gets 30 s), `hold.answered.<status>` were answered before.

`people` exits non-zero when a read or a change was not served (but for a change answered `409`), a request was not sent, a sign-in or a sign-out failed, a held request was cut
without an answer, or a made-up session was answered with anything but `401` or `429`. `SIGINT` ends a step early, with its report, and non-zero if something was left to send. After ten or so guesses the API answers `429` for a minute to all that
comes from that address, sign-ins and sign-outs too: guess from another machine than the one that measures.

People need a provider that vouches for them. `cargo build -p torngat-loadtest --example people-provider`, then `people-provider DIR` on the
machine of the leading controller: it listens on 127.0.0.1 and writes its address and its `ca.pem` into `DIR`. Reach it from the load
generator through an SSH tunnel. **It vouches for anybody to whoever reaches it: use it on a test cluster alone.** Record it in each
organization: `torngat provider create acme/corp --issuer https://idp.test --client-id torngat --provider-ca ca.pem --max-token-age 86400`,
give roles to `group:corp/people`, in which all of them are, or to `user:corp/p-00000`, and set the sessions' length with `torngat org
update acme --cli-session 86400`: a session is not renewed here. The customers' program finds the provider only with `torngatd tenant
--providers-at 127.0.0.1:PORT`, which is in no release: build `torngatd` with `--features test-util` (`torngat-fetch` refuses it without debug assertions, so an
optimized one is `CARGO_PROFILE_RELEASE_DEBUG_ASSERTIONS=true cargo build --release -p torngatd --features test-util --target-dir target/test-provider`: with a directory of its own, it
is never the `target/release/torngatd` that somebody installs). The sessions are in the store, so all that is not a sign-in
can be measured with the release build after it.

What it reports, per phase: latency (count, median, 99th and 99.9th percentiles, maximum) of
connecting, each RPC (`report_instance` is each `ReportInstance` call; a call that failed is timed
apart as `<call>.failed`, so a refusal that took seconds is seen), the first set (from the stream's opening and from the session's start), the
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

A dense run: every node holds 100 instances, to see the controller's load per node as it is for
a node that reboots with many. Register the nodes with `--memory-mib 102400` on `run` (100 GiB)
and create instances of 1 GiB with `api ... create --memory-mib 1024 --count 100000` for 1,000
nodes (the scheduler fills nodes evenly, so each ends with 100). The report's instances per
node (below) says how close to 100 each node got.

Instances per node: at the end of the run (after the last phase) `run` prints one line, `instances
per node (N nodes): min, median, max, skew`, from the latest set each node got: the fewest, the
median (the lower of two middle values) and the most instances any node holds, and the skew, the
most over the median (1.00 when the nodes hold as many; `-` when the median is 0).

Killing the controller: `run` names the controller process, which must run on the same machine
as the load tool, by `--controller-pid PID` (an id of 2 or more that fits a signed 32-bit number)
or, when a supervisor restarts the controller under a new id each time, by `--controller-pid-file
FILE` (the id, read at each kill; the two options exclude each other). Each `SIGHUP` to `run`
then checks that `/proc/PID/comm` is `--controller-comm` (`torngatd` by default; a process with
another name, such as an id reused after a restart, or a zombie, a dead process not yet reaped, is left alone and the step fails), sends
`SIGKILL` to that exact process (never one found by name) and records `controller.killed`; the
controller's own supervisor (`torngatd run --controller-child` starts its controller program
again) restarts it. Between the check and the kill the id could be reused; the window is the
time of one `kill` call. The time from the kill until every node has a set from a session that
began after the kill is recorded as `controller.recovery` (a set from a session that began
earlier may be the dying controller's and is not counted; a session that begins in the
milliseconds between the kill's return and the process being gone could still count); if some
nodes have none after `--recover-secs` (120 by default) the phase fails
(`controller.not_recovered_nodes` counts them). A `SIGHUP` with neither option, a pid file that
holds no id, a name that does not match, or a kill that fails is a failure too. One kill and its
recovery run at a time: a `SIGHUP` while the last is still being timed is ignored (counted as
`controller.kill_ignored`, logged). To kill during a burst, start `api ... create` and send
`SIGHUP` while it runs, then `SIGUSR2` once it ended: the phase's settle check (above) then waits
until every instance has a node, and its `check.settled` time is the time to all placed; the
checks of the phase (no instance twice, none left out) apply as always.

At three controllers (#156, #157): give every controller's API with `--api` and `--platform-api` (repeated) and its
control endpoint once with `--control`; the nodes find the others in their list. A controller
restart: `--controller-pid-file` of the controller to restart, on the machine of the load tool,
then `SIGHUP` as above; the nodes it served take the next controller of their list, or follow the
leader a refusal names, and `controller.recovery` is the time until every node has a set again,
`session.gap` each node's time without one. A change of leader during a burst: start `api ...
create`, stop the leader's `torngatd` (or its controller program) on its machine while it runs,
then `SIGUSR2` once it ended; the creates move to the new leader (`api.create.moved` for the
calls served at another address than where they started, `api.create.err.0` for those in flight
at the old leader, `api.create.err.503` while no leader is elected), the nodes follow it (`leader.followed`, `session.gap`), and the phase's settle check reads the new leader's
API.

The controller's side is read from its debug log
(`RUST_LOG=...,torngat_controller::node_index=debug,torngat_store::sm=debug`): `node index
built` (rows, read and total time), `leadership confirmed on tick` (once a second: how long the
confirmation took and the store's last log, applied and snapshot indexes, from which the write
rate follows), `leadership confirmed for syncs` (each batch) and `snapshot built` (size and
time); CPU, memory and file descriptors from `/proc`.

## Store simulation

`crates/store/tests/sim.rs` is a seeded simulation of the replicated store. Upstream openraft is
fuzzed separately; this test covers our integration: preconditions, revisions, the fjall state
machine, snapshots, watches, restarts, reads behind a read index, membership changes and
transactions (`Store::transact`).

Per seed it starts 3 voters (even seeds) or 5 voters (odd seeds) with the log and state machine
on disk, snapshotting every 20 entries, and runs 2-4 concurrent clients against whichever node
they believe leads. Clients do compare-and-swap counter increments (read, then put value+1 on
the revision read) and blind puts, creates and deletes. A third of their reads are made on any
voter behind the leader's read index, as a member that is not the leader will serve them: the
index is asked of the believed leader over the simulated network (with its cuts, losses and
delays), then the voter waits until it has applied it and reads. After about a quarter of their
operations they also take a view of a random voter's local state (`Store::local_view`). On top of
these, from draws of their own (so that voters get as many as before membership changes), each
operation is followed a third of the time by a read behind a read index, and a quarter of the
time by a view, on a node that is not a voter: a learner, a node removed from the membership, or
a spare not added. The store's own bounds are 1 s for a read and 1.5 s for a write, within the
clients' 2 s, so that clients meet the store's `Unavailable`. A nemesis meanwhile isolates nodes
(often the leader), partitions the cluster, heals, stops and restarts nodes from their
directories, stalls a replica's state machine for 0.2-2.5 s (as a suspended disk: entries commit,
nothing is applied, writes answer `Unavailable` and commit later), and changes message loss
(0-5% of requests and responses) and delay (0-50 ms). Its draws aim at the voters of the moment
exactly as they did at a fixed membership (for a given seed, the same number of isolates,
partitions, restarts and stalls of voters). Faults on nodes that are not voters (isolate,
restart, stall) come from draws of their own, on top.

Beside each client runs one of transactions, its streams seeded from its client's seed (no draw of
the seed's own stream is taken, so every other part of the seed makes the same draws), for 40 steps, on keys
no other client writes: tickets made with a value of their own if absent, then redeemed by a
transaction that, on condition that the ticket is still at the revision read and that its
redemption key is absent, deletes it and puts its value under a new key (the join's shape);
three accounts made together by one transaction if all are absent, then transfers between two of
them, each on condition that both are at the revisions read; guards that clients rewrite, delete
and make again, and writes guarded by them (a key put on the one condition that a guard it does
not write is at the revision read: #181's placement); and transactions bound to fail (a key never
written must exist), whose values must never be seen. Each transaction is recorded with its
outcome, and each of its operations as a write, so that 2, 4, 6, 8 and 9 check them as they check
single writes. The seed's summary line counts transactions by kind and outcome.

A second nemesis changes the membership at the same time, as the controllers' reconciler will:
every change goes to the leader through `change_membership_if`, conditioned on the membership it
was planned from. Each seed has 3 spare node ids above its voters, used once each (ids are never
reused). Its 10 steps start with one of each kind, in this order: add a spare as a learner (half
the time restarted at once, while its snapshot is on its way), add another, promote a learner to
voter, replace a voter by a learner in one change (joint consensus; half the time the leader is
crashed while the change is in flight), demote a voter to learner (only above three voters),
remove a learner (or a voter above three) for good, move leadership to another voter (leader
transfer); the later steps are drawn. A joint membership left by an interrupted change is first
settled on its last voter set. The leader never commits its own removal: leadership moves first.
A step that finds no leader, or whose change was refused before anything was appended, tries
again up to 5 times. A node removed by an acknowledged change keeps running, and the test network
refuses every message from or to it from then on, as the peer service refuses a member whose
record says `removed`.

At the end it heals, waits for every member of the final membership to apply the same index and
checks:

1. Convergence: every member holds identical keys, values and revisions. Nodes outside the final
   membership (removed, or never added) are checked by 6 as a view of their own state.
2. Durability: the last acknowledged write of every key is present at its revision, or was
   superseded by a later write or delete that the history can explain.
3. Counters: acked increments <= final value <= acked + unknown; on each replica's watch stream
   counter values rise by exactly one between resets.
4. Revisions: an acknowledged revision is one single write's or one transaction's (whose
   operations share it), and revisions respect real-time order; a linearizable read,
   on the leader or on any node behind a read index (learners included), never goes behind an
   acknowledged write that completed before it began, nor behind the revision that a read of the
   same key that completed before it began returned (a revision written by a write of unknown
   outcome included); watchers saw each acknowledged write at its revision, a single write's in a
   group of its own, and replicas agree on the group at every revision (one revision each).
5. Watches: the watchers take groups (`Watch::next_group`); revisions strictly increase from
   group to group between resets (lag, snapshot install or restart), and no acknowledged put
   inside a segment's revision range is missing from it.
6. Local views: no row's revision is above the view's applied index, every row was written, each
   view is the state as of its applied index (no change any watcher saw at or below it is missing,
   none above it is there), and a replica's applied index never goes back. Every source of
   revisions (watchers, acknowledged writes, reads, views, the final state) agrees on what each
   revision wrote (several keys only as the changes of one transaction), and no change known from any of them at or below a view's applied index is
   missing from that view (a put may be missing only if a delete of unknown outcome, invoked
   before the view was taken, could have followed it). A view may be behind by any amount: the store does not bound a view's staleness
   (its callers will).
7. Membership: every member ends with the same committed membership, read once every member has
   applied the final write; an acknowledged change made exactly the membership it asked for; the
   final membership is the last acknowledged one, or one that a later change of unknown outcome
   could have left (its target, or the joint membership on the way); a node id that left the
   membership never comes back; and a node removed by an acknowledged change serves nothing begun
   after its removal committed (no write, no read, no read index).

Each seed also recovers from the loss of a majority (#234), once the clients and both nemeses are
done and before the heal (the cuts still in place): every node is stopped; a voter of the latest
membership is drawn (then the next ones in turn, until one is a voter in every membership its copy
holds and that copy holds at least 2 voters in all) and its directory copied; the copy is forced to be the only voter
(`torngat_store::force_single_voter`) and started alone with no network. A voter stopped between the
install of the leader's snapshot and the purge of its log has applied past its log's last entry, and
forcing its copy is refused: the copy is then started once with no network and stopped, as the
recovery command always does first, must hold what it had applied, and is forced (the seed's summary
line says `repaired: true`). The seed fails unless the copy's stored snapshot is exactly what it had
applied and a leader sent that snapshot to that voter: any other log that ends early has lost
entries (a snapshot the voter built itself proves nothing). One rare case cannot be told apart: the
log lost its end and the voter had stopped exactly at a snapshot a leader sent it. Every stop in the
simulation is graceful,
its `crash_restart` too, so the other way to such a log, a crash after an entry was applied and
before its append was flushed, is not made here. The forced copy must lead at once, be
the only voter of its committed membership and take a write (one that answers `Unavailable`, an
unknown outcome at the clients' bound, counts only once the copy applies it, with its value, within
the 60 s of virtual time the copy had to lead: a loaded disk turns slow fsyncs into virtual time,
#139), and once it applied its whole log:

8. Durability up to the higher of the survivor's applied index and its stored commit index: for
   each key, the last write acknowledged at or below it is there at its revision, or a later
   write explains the state (a higher row, or a delete acknowledged above it and at or below the
   survivor's last log index, or of unknown outcome). Not up to its last log index: an entry past
   its commit may be another leader's than the one the cluster committed at that index.
9. No invented row: each row is an acknowledged write at its revision, or one of unknown outcome
   with its value, and none is above the survivor's last log index.
10. The originals are untouched: the directory of every node that was started (and so stopped for
    the recovery) is byte for byte what it was before the copy, every such node is started again
    from it, the run goes on, and 1 to 7 are checked at its end.
    This one checks the harness (it copies before anything is written), not the store's code.

Transactions are checked on every watch stream, on every final state and local view, and on the
forced copy (there with the higher of its applied and stored commit indexes as the bound of what
must be whole, and its guarded writes only at or below it):

11. All or nothing: a revision's changes (a watch group, the rows of a state at one revision) are
    one single write's or all of one transaction's, nothing more and nothing less (a watch group
    exactly its operations; a change only a transaction makes, a redemption's delete for one,
    never alone); an acknowledged transaction at or below a state's index is there whole, or later
    writes explain each of its keys; nothing a failed transaction, or one bound to fail, wrote is
    seen anywhere, and none bound to fail is acknowledged.
12. Tickets: a ticket's value is in at most one place, the ticket or one redemption, and in
    exactly one in a state at or above its acknowledged creation; at most one redeem of a ticket
    is acknowledged.
13. Accounts: in every state the accounts are all there or none, and their balances add up to
    what they started with.
14. Conditions: on every replica's watch stream, between resets, a transaction's conditions held
    against the last change of each key before its group (a revision condition within the
    stretch must find its change there); a guarded write names a write of its guard at the
    revision it read, and no change of the guard, acknowledged or seen anywhere, lies between
    that revision and the guarded write's.

A seed where no voter's copy can be forced fails. At the end the run prints how many seeds forced
a copy whose log held entries past its applied one, and how many held a membership among them.

The forced copy's cases, one per edge case of the recovery's design, are in
`crates/store/tests/recover.rs`. The command's (`torngatd recover-store`) are in
`crates/torngatd/tests/recover.rs`, on the real program: a three-voter store made by `init` and
grown in the test process with two stores then thrown away, the probe answered by a TLS listener
holding a lost voter's certificate, a voter's real peer listener (`torngat_peer::Wired` on its
own store), a listener that closes each connection, one of another CA, and the stand-ins for any
sign of life: a listener that accepts and stays silent, one that answers a TLS alert, one with a
peer certificate of the cluster not valid yet, and one with the cluster's shared controller
certificate; a tail that only `n1`
appended while cut off (`TestNet::isolate`), applied after the force. Its state file and swap are in
`crates/torngatd/src/recover/tests.rs`; a kept standby's rejoin after a recovery is in
`crates/torngatd/src/reset/tests.rs` (`after_a_recovery_*`, on a running leader).

Every write is classified as acknowledged, definitely failed (precondition failed, or refused by
a non-leader before anything was appended) or unknown (timeout, the store's `Unavailable`, Raft
error, shutdown); unknown writes may or may not have been applied and the checks allow for both.
A membership change is definitely failed only when the leader refused it (not the leader, a
change in progress, a precondition) and its membership did not move; otherwise, and whenever the
leader was crashed during it, it is unknown.

A second test, `simulation_with_production_settings`, runs the same seeds and checks the same
invariants with the production Raft settings that matter between replicas (pre-vote on, at most 16
entries per append) on top of the simulation's own timing. The seed variables apply to both.

### Running

```sh
cargo test -p torngat-store --test sim -- --nocapture   # seeds 0..8, both tests, about 23 s on 20 cores
TORNGAT_SIM_SEEDS=64 cargo test -p torngat-store --test sim -- --nocapture
TORNGAT_SIM_SEED=17 cargo test -p torngat-store --test sim -- --nocapture
TORNGAT_SIM_SEED=17 TORNGAT_SIM_DETERMINISM=1 cargo test -p torngat-store --test sim -- --nocapture
TORNGAT_SIM_SEED=17 TORNGAT_SIM_SCHEDULE=1 cargo test -p torngat-store --test sim -- --nocapture --exact simulation
```

Seeds run in parallel, one per CPU; `TORNGAT_SIM_THREADS=1` runs them one after another
(about 50 s per test for the default seeds in a debug build).

Each seed prints a summary: operations acknowledged, failed and unknown, reads behind a read index
and local views by the role of the node (voter, learner, outside the membership), the nemesis's
faults by kind and by the role of their target, watch resets (snapshot installs, lag or restarts), the last
term (elections), the snapshot index per member, membership changes acknowledged, failed and
unknown, the final voters and learners, the nodes outside the final membership and the messages
the network refused because their sender or receiver was removed, and the recovery (the survivor,
its applied and last log indexes, the rows its forced copy held), and the transactions by
kind, acknowledged, failed and unknown. A failure panics with
`sim seed N: invariant violated: ...`; rerun with `TORNGAT_SIM_SEED=N`, and add
`TORNGAT_SIM_SCHEDULE=1` to print what both nemeses did (`N membership ...` lines are the
membership nemesis, with each change's outcome and, when refused, why), before any check runs;
`--exact simulation` or `--exact simulation_with_production_settings` runs one of the two tests.

### Reproducing a failure

A seed fixes the cluster size, every client's plan, the nemesis schedule and the message
fault decisions. It does not make a run bit-exact: fjall and the log run background threads,
fsync takes real time, the simulated clock is tied to wall time (see below), and which message
meets which fault decision depends on task interleaving. Interleavings and histories are not
reproducible, only schedules.
A failing seed usually fails again but not always; run it several times, and a loop over a
neighbouring range of seeds finds more. `TORNGAT_SIM_DETERMINISM=1` runs the first selected seed
twice and prints how much of the schedule and history repeated. In practice every client's
planned operations and both nemeses' draws repeat exactly, while the outcomes, and therefore the
history, differ between runs. What a nemesis step aims at depends on the moment: an isolate aimed
at "the leader", any step aimed at a member (the members change), and every membership step
(which change applies, and to which node, depends on the membership it finds), so schedules
repeat less once memberships diverge.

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
- Removing the leader itself (the nemesis moves leadership first, as the reconciler will), and
  reusing a node id.
- Member records and the peer service's own refusal of a removed member: the test network
  stands in for it.
- The peer service: a read index travels between replicas as a plain call on the simulated
  network, not through the real transport.
- Raft itself (openraft is fuzzed upstream).
