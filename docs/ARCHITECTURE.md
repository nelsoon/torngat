# Torngat architecture

Status: pre-alpha. This document describes the target architecture; most of it is not built yet.

## Goals

- **One product from 1 to 500 nodes per region.** A single node is a valid cluster; adding nodes
  grows it without reinstalling.
- **Multi-tenant from the start.** Tenancy, identity and isolation are part of the core, not add-ons.
- **Few moving parts.** A small set of Rust daemons, one declarative API, and proven open-source
  data-plane components reused as they are.
- **Built to evolve.** Versioned APIs and driver contracts so components can be replaced without
  rewriting the platform.

## Resource model

```
Organization ─┬─ Folder (nestable) ─ Project
              └─ Project
Project ─ VPC ─ Subnet ─ SecurityGroup ─ FloatingIP ─ LoadBalancer
        ─ Instance ─ Service (containers / functions) ─ Volume ─ Snapshot ─ Image
        ─ Bucket ─ Secret ─ ServiceAccount ─ ResourceClaim ─ NetworkInterface
Infrastructure: Region ─ Zone ─ Cell ─ Node
```

Every object has metadata (validated name, scope, uid, cell, generation, etag, timestamps), a
`spec` (desired state) and a `status` (observed state). API conventions follow Google's API
Improvement Proposals ([AIP](https://google.aip.dev)). Mutations that take time return an
`Operation`, stored under the project it was made in (`ops/operations/<project's path>/<id>`; one
of the platform under `ops/operations/platform/`), with the times it began and ended, and read there: at
`/v1/<its name>`, such as `/v1/orgs/acme/projects/web/operations/<id>`, with a role on the project, and in the
project's list (#555; `handlers::get_operation`, `list_operations`). An operation is the project's only when it
says the uid the project has now; every other id has one answer, a `404`. A list is in the order of the ids,
UUIDs with the time first, and leaves out after the read what is not the project's, so a page can be short; an
operation whose write commits late can have its place before a page that was already read. Creates accept a `request_id` for idempotency. The creates of
instances, volumes, images, networks, provider networks and volume types run to their end in a task of
their own when the client goes away (hyper drops the request's future), so one may be made although its
client left. Updates carry an `etag`. An etag is a
revision token (`crates/apiserver/src/revision.rs`): a format version, the cluster uid and the store
revision, base64url in quotes. It is opaque by contract, not hidden: anyone can decode it, and
it carries no authority (the server only compares it with what it stores). No raw store
revision is part of the API contract, so the token's format can change behind a new version. A
token of another cluster (one from before a restore) or of an older write is refused (`409`), one
that does not decode is a bad request. An update is a JSON merge patch of `labels` and `spec` (RFC 7396,
`crates/apiserver/src/merge.rs`), applied in one place for every kind (`crud::update_object`) to the object as
stored; the result is what `validate()` and the kind's own rules check. The type of the spec says which fields there
are, at every depth, and which can be cleared: there is no list beside it. Without an etag, when the
compare-and-swap loses to another write, the platform's or a client's, the object is read again and the patch applied
and checked again on it, a bounded number of times (`CAS_RETRIES`); an object made again under the name is refused
(`409`). An update that changes nothing writes nothing, for every kind: the answer is the stored object, with its etag
and times as they are. It is a rule of the API that nothing sent in a body is ignored without a word: a field that the
type does not have, at any depth, and a name sent twice are refused, at a create and at an update alike. The same holds
for the query: each route takes the parameters that its handler's type reads (`query.rs`), and the gate refuses any
other, and one sent twice. A create of an object takes its `labels` and its `spec`: there is no object yet that a
`metadata`, a `status`, a `uid` or an `etag` could match, so one is refused, by its name. An update may have the
`metadata` and the `status` that the object has, so that it can be sent back as it was read: each is compared with what
a `GET` answers this caller, on every attempt, and one that differs refuses the update (`400`). Every create is read
through `merge.rs`: `Input` for those, `Only` for a body of another form (a custom role has no `spec`), `Tagged` where a
part of it is tagged. A custom role's `PATCH` names its fields themselves too (`UpdateRoleRequest`), by the same rules,
and none of them can be cleared. It is read as a `Flat`: a field of the role as read that the request's type does not
have is the platform's, and is compared as `metadata` is. So is the `PUT` of an organization's limits.

What a tenant may read of an instance, a volume, an image or a network, and of its organization,
folders, projects and identity providers, is a type of its own, a view (`api/src/view.rs`): it lists the fields shown,
and leaves out what is the operator's (the node, the pool, the format state, the cell). A field
added to the stored metadata or status is hidden until it is added to the view and to the pinned
list beside it; the `spec` is shown whole. Every route that does not ask for a permission on the
platform answers such a type, or a guest's console (`crates/apiserver/src/answer.rs`; the version has
nothing to hide): what a route answers is read from its handler's type, so a handler that is not
declared with one does not compile into the route table, and one that answers a stored object there
fails a test. A handler makes the view from the stored object at its end (`Show`). A test sends a
request to every one of these routes, on stored objects with every field set, and holds the answers,
the pages and the errors against the pinned lists (`answer/tests/mod.rs`): a new route needs its request there.

The route table also knows the types of each call, read from the handler in the same way
(`crates/apiserver/src/shape.rs`): its query, its body and its answer. Only a type named there as one of the API's
is known, and free JSON is not, so a handler that takes or answers it does not compile into the table. A change
(`merge::Update`) names the type of its spec, and keeps the spec as it was sent until it is merged and read by that type. A custom method
that shares a path (`POST {node}:<method>`) is a call of its own with a handler of its own; the table's code picks it by
the suffix. The API's description will be written from these. The body of every error is
`torngat_api::error::ErrorBody`, and `ApiError::kinds` is the table of the errors there are, with their HTTP status.

**Pages of lists** (`crates/apiserver/src/pages.rs`, #555, Q819 a). Every list of both sides is made there, and nowhere else
(a test reads the code for it). A page has at most `page_size` items (100, at most 1,000) and 4 MiB of them as JSON,
and what is read for it comes through `Seam::list_within`: the store ends a listing at 1,000 rows or 4 MiB of keys and values,
caps what its caller asks for, and says whether more follows. The two are not one size, as an answer is not what is stored,
so a page ends at whichever comes first, with the token of the last item given; what was read and not given is on
the next page. The first item is given however large it is, so that a list always goes on. An item is
complete (its status, notes, names) before it is counted. Clients go by the token alone: a short page is not the last.

What the platform has for every tenant is read in the catalog of an organization,
`GET /v1/orgs/{org}/catalog/{images,volumeTypes,networks}` (`crates/apiserver/src/catalog.rs`), by whoever may read the
organization (`tenancy.organizations.get`, in every predefined role of a tenant), and is the same in each.
Its items are types of their own (`api/src/view/catalog.rs`) with less than a view: what a tenant chooses by. What a tenant
could not use now (an image that is not ready, a provider network not open to projects, anything being deleted) is
answered as if it did not exist, and a list reads on over it, so no page or token tells of it.

The operator reads where every project's objects are with
`GET /v1/platform/placement/{instances,volumes,images}` (`crates/apiserver/src/platform/placement.rs`; permission
`platform.placement.list`, in `platform.admin` only): one list for each kind, by `org`, `project`,
`name`, `uid`, `node` and, for volumes, `pool`. It answers a type of its own (`api/src/placement.rs`),
not the stored objects: nothing a customer wrote is in it but the names. A request with a filter reads
at most 10,000 objects, or about 64 MiB of them, and then answers what it found, so a page can be short, or empty, with a
token: only a page without one is the last.

**The API's description** (#562; `api/openapi/`): OpenAPI 3.1, one document for the customers' API
and one for the operators', each with its side's routes and only the types they reach.
`crates/apiserver/src/describe.rs` makes them from the route table (path, who may call, scope, the
types a handler takes and answers) and the errors' table, with the feature `describe`, which no release
build has; a test compares them with the committed files. What is sent is described as strictly as
the server reads it, what is answered open: a later release may add a field, a value or a kind. A
type that differs has two schemas, the one that is sent named `...Input`. Every sentence in the files is
of `api/` (Apache-2.0): the first paragraph of a type's or a field's doc comment, which is
written for the public, or a text in `api/src/describe.rs`. Nothing serves the files yet.

The types of `api/` say what they are as JSON Schema 2020-12: `schemars::JsonSchema`, only with the feature `schema` of
`torngat-api`, which no release build has (`scripts/test-no-schemas.sh`). Most schemas are derived
from the attributes `serde` uses; those of the types read by code of our own, and of the enums that
read a value they do not know, are in `api/src/schema.rs`. See docs/TESTING.md.

**Organizations and projects** (`crates/apiserver/src/tenancy.rs`, types in `api/src/tenancy.rs`; #555, being built: made,
read, changed and deleted; the folders below). Four names are reserved, refused by the function that writes an
organization; no code treats an organization by its name but the platform's own, `system` (#553, `tenancy/platform.rs`):
made empty by `init`, by `restore` and by the operators' program of a leader that finds none, never deleted, and with no
identity provider of its own; one marked for deletion is made active again; a damaged one is logged and left, and fails
neither a start nor a restore. What the platform needs to start, join, restore, recover or admit an operator runs in no
organization, this one included. The operators' side of the API serves it and no other organization, the customers'
side the others and not this one (below, the sides). In the keyspace `tenancy`:

| Key | Holds |
|---|---|
| `organizations/<org>`, `orgs/<org>/projects/<project>` | the object, its status left empty |
| `state/organizations/<org>`, `state/orgs/<org>/projects/<project>` | its *state key*: the uid of the object that has the name, and whether it is being deleted or, an organization, gone |
| `orgs/<org>/folders/<folder>`, `state/orgs/<org>/folders/<folder>` | the same two of a folder |
| `orgs/<org>/tree` | the tree of the organization's folders: each one's uid and the folder it is in; no record when there is none |
| `orgs/<org>/infolder/<folder>/<project>` | that the project, whose uid it holds, is directly in the folder: an index for the folder's list (`crates/seam/src/in_folder.rs`, version 1) |
| `requests/organizations/<request id>` | what an organization's create with this id asked (name, spec, labels) and the uid it got; it goes with the organization |

A create writes them in one transaction, on the condition that none is there; a change of an organization writes the object only, a change of a project also its state key, as it is,
since its record is read for each decision about it.
So a state key's revision names one object in one state, as one decision read it, and every write for a request is
conditioned on the revisions that its decision was made from (below, "What a decision reads"; `Authorized::within`,
`transact_within`): it lands in that object while it is not being deleted, or nowhere. The status is computed at each read from the state key. A state key that cannot be read, or
that does not agree with its object, answers `503`, never "free".

**A delete** (`crates/apiserver/src/tenancy/delete.rs`) is refused at once, with nothing written, when something is in the
object. Else it ends the object first and cleans up after, each step one write on
the state key's revision: *mark* (`deleting`); read again what is in the object, which can only get less while the mark
stands (it is read once more when the removal of a role binding moved the state key meanwhile); *put back* (`active`) if something is there, and refuse with its list, or *end*: the object is deleted, and its
state key with it (a project) or `gone` for ever (an organization). Only then what it left is removed: an
organization's own request record, all that `iam` holds of it (its identity providers, which do not keep it from being
deleted, and role bindings) or, of a project, the role bindings on it, then the rows of `LEFT` (request records, operations), in pages of one transaction,
each on the condition that its owner is gone (no project has the name; the organization's state key is `gone` as read). A delete cut short is sent again by its caller and goes on; a create of a
project clears first what a cut delete left, so a new project starts with nothing. What is in a project is what is
under its path in `compute`, `images`, `storage` and `network`: a new keyspace must be listed there, or a test fails.
The *end* of a project is the controller program's operation `Project.End`, which destroys the project's key in the same
transaction, on its own checks ([the three programs](#the-controllers-three-programs-step-2)). When it refuses, because the
key of a volume of the project is not destroyed, the API puts the project back to active and answers with the reason.
When its answer is lost, the project may be gone, so nothing is put back: the delete sent again finds out. A project made
again under the name has another uid, so another key.

**Folders** (`crates/apiserver/src/tenancy/folders.rs`, #559) are made, read, listed, changed, moved and
deleted. Where a folder is, the tree says; the `parent` in
its own record is for people, and who writes one writes the other. A create writes the record, the state key and the
tree in one transaction, on the state of the folder it is made in and on the tree as it was read, so that of two at once
the second reads the tree again, ten times at most, then answers `409`. The tree refuses more than 256 folders and a
fifth one down. A change of a folder's texts writes its record alone, as no decision reads it. A delete has the steps of
a project's: refused while a folder or a project is directly in it, then the mark, another look, and an *end* that
takes the record, the state key and the place in the tree in one write; it has no key and no suspension of its own. The role
bindings on it go after the end, in pages, however many there are, and a create of the name clears first what a cut
delete left. With a tree that cannot be read none is made or deleted (`503`); the administrator's key still reads and
changes one, and the answer then has no `ancestors`. A list with `parent` reads on until its page is full, so its token
is the name of a folder that the page shows.

**A project in a folder** (`crates/apiserver/src/tenancy/in_folder.rs`, #559) is made on the state of that folder, which the
tree must have, and its record names the folder. Every decision goes by the record. So that the list of a folder reads its
own projects only, an entry for each is in the index `infolder`, written and removed in the record's own transaction: by
the create, by each change and move, and by `Project.End`, which reads the folder from the record. Whoever adds another writer of a project's
`parent` writes the entry too (`every_writer_of_what_a_decision_reads_moves_a_state_key` compares the two after each
write). A list reads the entries, then the records and states of eight at a time, and shows those that agree. A delete of
a folder looks at the index before its mark, to refuse at once, and under the mark at the records of all the
organization's projects, as an entry can be lost and a new folder of the name would then have the project. An entry that
no project agrees with is logged, in no list, and removed after the end of its folder or its organization.

**A move** (`:move`, `crates/apiserver/src/tenancy/moves.rs`, #559) puts a folder or a project into another folder of its
organization, or directly under it (`"parent": null`). The permission is asked on the thing, on its present place and on
the new one, where no role of an approval or under a condition counts, and the write rests on all three, on the record as it was read (else `409`, with no other try) and on the
state of the new place. A project's move writes its record and state key, and takes its entry from one folder's list to the
other's; a folder's writes its record, its state key and the tree, tried again when another change of the tree came first.
Nothing below is written: a decision about a project reads the tree, so it finds the new chain. The largest move, a
guest's from the fourth folder down to the fourth of another chain, has 14 of the store's 16 conditions.

**A record is what its key says** (`crates/seam/src/record.rs`; #571). The keys of instances, volumes, images and
networks are built, and read back, in one place, and the controller and the seam's operations decode such a record only
with its key, whose scope and name replace those in the record. The lists of who may write what go by the key, so this
makes them hold for what is done with a record too. The node index logs a record that said otherwise and sends its
node the corrected one. The kinds that are the platform's alone are decoded as they are stored.

<a id="what-an-organization-holds"></a>
**What an organization holds** (`crates/seam/src/ledger.rs`; #145). The controller program sums, from the records, what
each organization and each of its projects holds: instances, vCPUs, memory, volumes, storage, images, networks and
projects. It is the count that [quotas](#quotas) are checked against.
- What one record counts is said in one place (`ledger/count.rs`). Whatever is listed counts, also while it is made or
  deleted. An instance that is wanted stopped and is parked or on no node counts no vCPU and no memory, unless its start is
  asked: that counts from the asking, and not once the instance is being deleted. A boot disk counts once in the storage, at
  the larger of what its instance asks and what its volume has. It is one of the volumes only if it is to be kept
  (`boot_disk.keep`), and then from its instance's record on: so the write that asks for it is checked, and the delete that
  leaves it to the customer adds nothing. The volumes of an image count in the storage alone. A record that does not decode counts as one of its kind, its
  size not known: the answer says how many there are and the log names their keys.
- The sums are in memory, in no record. An organization is read when it is first asked for, from this replica's own copy
  and after a confirmation of the lead, up to four at once; from then on it follows the store's watch, which carries what
  this replica applies whoever leads, so a change of lead reads nothing again. A watch that lagged drops all of it, and a
  change that does not fit the sums drops those of its organization. While an organization is read, up to 32,768 changes of
  it are kept; with more it is read again. An organization that is deleted leaves the memory.
- A recount reads all of an organization's records beside what is summed, which goes on answering until the new sums take its
  place. If the two differ, the log names the organization.
- Only the leader answers (`Seam::quota_use`, the call `Quota.Use`): it confirms its lead, takes in what the watch has
  queued and sums. A question waits 15 seconds; the reading goes on without it.
- The operator reads it at `GET /v1/platform/quotas` and `/v1/platform/quotas/{org}` (`platform/quotas.rs`). A page asks for
  all its organizations without waiting for a count, 16 at once for all pages together, and again for those that are not
  counted, for 10 seconds in all; what is not known then is left out.
- An organization's own people read it at `GET /v1/orgs/{org}/quota`, and a project's at
  `GET /v1/orgs/{org}/projects/{project}/quota` (`quotas.rs`), with the limits as the ledger enforces them (`Quota`). The customers'
  API asks without waiting for a count too, again for up to 10 seconds, then answers `503`. The controller program lets in 8 of its
  questions at once and refuses it a recount. It begins a count for them only of an organization whose record is in its copy; for
  another name it answers "not known now", which is asked again, so one made just before is answered a moment later.

<a id="quotas"></a>
**Quotas** (`crates/seam/src/ledger/places.rs`, `crates/seam/src/quotas.rs`; #145). The operator limits each of those numbers
for an organization, in `quotas/orgs/<org>`; what it leaves out follows the defaults (`platform/settings/quotas`), and what
these leave out the figures that the platform comes with (`quotas::shipped`). The controller program checks what a customer
asks for before it writes it.
- **Who is checked.** Each caller of the controller program writes for customers or not (`Seam::writes_for_customers`): the
  customers' API does. The scheduler, the operators' API and the platform's own work are never held back, and `system` has no
  limit. So a boot disk of an instance that was let in, or the volumes of an image, are always made.
- **What is checked.** Every write of that caller that makes a counted record, or makes one count for more (`Adds`): a create,
  a larger disk, a start. For a larger one the difference counts. A write that adds nothing asks nothing, so an organization over
  its limit can still change and delete what it has.
- **The place.** Such a write asks the ledger's task, in one message, whether it fits and takes a place there: from then on its
  key counts as the larger of what is stored and what the write makes, until the watch has shown what became of it. So two
  writes at once cannot pass a limit together. The write goes to the store pinned to the lead that its place was taken in
  (`Store::transact_in`). One without a clear answer keeps its place until a barrier has answered (`Store::barrier`): then it
  has landed, or never will. The places are not in what a lagged watch or a recount drops.
- **The limits of a project.** An organization limits its own projects, in `quotas/projects/<org>/<project>`: of the same
  numbers but `projects`, and without defaults. The ledger holds them with the counts, of the build and of the watch, and a write is
  held to those of the project first and then to those of the organization. They are of the project's id, so those of a project that
  had the name before hold nobody.
- **The answers.** Over the limit by what is stored alone: `403 RESOURCE_EXHAUSTED`, with `QUOTA_EXCEEDED` in `error.details`
  for each limit, the project's before the organization's. Over it only with the places of others: the write waits up to a second for them, then `503` with
  `Retry-After`. A record of limits that cannot be read, where it decides: `503 QUOTA_UNREADABLE` until it is set
  again, by the operator or, that of a project, by the organization. Before one of these is answered the write's own conditions are read: if one fails, the answer is that, as without a quota. So a
  request whose id was used before gets its first answer, and a name that is taken is said to be.
- What is held of records that cannot be read is not known, so the check goes by what is known, and the operator sees how many
  there are.
- The two API programs ask the one ledger of the controller program that leads. A write that adds costs one more confirmation of
  the lead.
- `PUT` and `DELETE /v1/platform/quotas/{org}` and `PUT /v1/platform/settings/quotas` write the records, on the condition of their
  etag. A limit below what is held is taken, and the answer says so (`over`): nothing is deleted or stopped. The delete of an
  organization takes its record along.
- `PUT` and `DELETE /v1/orgs/{org}/projects/{project}/quota` (`quotas.rs`) do the same for a project. The permission is asked on the
  organization by the route and on the project by the handler, whose suspension and deny rules so hold too. The write is also on the
  condition of the project's record: one that is deleted meanwhile is left no limits.

**One object for a uid** (`used` in `crates/seam/src/record.rs`, `crates/controller/src/one_uid.rs`; #571). Of the
instances, the volumes or the images that say one uid, the one at a key that the customers' API cannot write is used;
without exactly one such, none is. The node index keeps the others out of every node's set (two customers' instances
hold their nodes instead), and the passes over deletes, disks, storage, images and addresses do nothing for them, but
count them as present. The uid of an instance or an image that a volume names is looked up in the record's own scope,
an image's also among the platform's. `Volume.Key` and `Volume.DestroyKey` look for the uid among the volumes of the
platform and of its own organization before they write a first key record under it.

**What is made in a project** (`crates/apiserver/src/creates.rs`). Every create of an instance, a volume, an image or a
network in a project goes through one function, `creates::create_in`, and is one transaction: the object, on the
condition that none has its name; its operation, if it has one; the record of its request id, if it has one; and the
condition of `transact_within` on the project. Its uid comes from the controller program (`creates::with_new_uid`).
For the customers' API that is 50 a second for all customers together: at most 25
creates of one principal ask for one at once (`Places::wait_for_uid`), its further ones wait, and a create that
got none within 6 seconds is answered `503` with `Retry-After`. The operators' API makes its uids itself, without a wait.
So nothing is made in a project that does not exist, is being deleted, or
is another one with the same name than the request saw. The record of a request id (`ops/requests/<project's path>/<id>`
for instances, `ops/volumerequests/...` for volumes, `ops/imagerequests/...` for images; format version 1) says what was asked, and a create that asks for
something else with the id is refused. It holds the project's uid and counts for that project only: one of an earlier
project of the name, or from before the format had a version, is replaced by the create that uses the id. An id is used
only by a create that made something. What `creates::parts` makes stays at least two conditions and two writes under the
store's limits. An operation holds its project's uid: a create's from the project it was made in; a
delete's read after the instance, the volume or the image, whose revision then proves it. The scheduler makes volumes in a project on the
condition of their owner's record, not of the project.

**What names a volume type** (an instance's boot disk, a volume, an image, also one of the platform). The create reads the
type and is made on the condition that its record is still at that revision; when only the record changed, it reads the type
again (`creates::make`). The delete of a type (`delete_type_then`,
`crates/apiserver/src/platform/volume_types.rs`) marks it with
`metadata.delete_time`, reads the instances, the images and then the volumes, and deletes it, or takes the mark off when
one names it. A create made before the mark is so found, and one after it is refused. A delete that finds a mark, left by
one cut short or set by one that still runs, goes on from it: each ends on the marked revision, so one of them decides.
Only the API writes a type's record; the controller's passes read it, whether it is marked or not.

## Components

| Daemon | Role |
|---|---|
| `torngat-controller` | Holds desired state in an embedded Raft store and runs reconcile loops |
| `torngat-apiserver` | Public and operator APIs: TLS, authentication, authorization, quotas, audit |
| `torngat-agent` | Runs on every node: reports inventory, drives workloads, network and storage |
| `torngat-gateway` | North-south traffic: NAT, floating IPs, BGP |
| `torngat` | Command-line client |

- Desired state and durable status go through Raft (3 or 5 voters; 1 on a single node). Liveness
  and metrics are soft state kept in memory; only a node's reachability, a change of it after
  a minute, is written (see **Node states: reachability**). The controller's in-memory tables of
  liveness, the `Requests` links and console sessions, the renewal limits, the fault notes of a
  node's calls, the sync stream limits and the inventories being read are keyed by the node's id
  from its authenticated identity, not its name (#181): a node removed and joined again under the
  name starts with none of it. The node index's per-name state is forgotten when the name's record
  goes or changes id; the per-pass log notes of refused memberships and removals are by name and
  only space warnings.
- Agents connect out to the controller that leads and keep one connection (with HTTP/2 keepalive:
  a ping every 5 s, 5 s for its answer), and a second one to the voter that serves their `Sync`
  stream while the setting below is `voters`. Each keeps the list of controllers the leader sends it
  (`Sync` kind `CONTROLLERS`, `<data>/controllers.json`) and tries in a round: its own endpoint on a
  controller, the controller of its last comparison, its list from a place taken from its name, its
  `node.json` address. A controller that does not lead refuses every control call before its
  handler (`crates/controller/src/leader.rs`, `leader::admit`, the gate `Gated` of `serve`, which
  sees the call's path) with `UNAVAILABLE` and the leader's node and endpoint in metadata, but,
  while the setting `platform/settings/nodestreams` is `voters` (off by default; #144 7d), a node's
  `Sync` stream and its `Heartbeat` on a voting controller that knows a leader and applied a read
  index of it less than 3 s ago (`node_index::decide`); those two it refuses otherwise with
  `torngat-not-current: 1` and no hint. There each batch of syncs and heartbeats asks a read
  index of the leader after its calls were queued (at least 100 ms apart), the index is built by a
  read behind one, the caller is checked against the index (`service::stream_caller`), and every
  node identity is read again every 5 s behind a read index and compared with the index, a
  difference rebuilding it (that read goes before the syncs queued when it is due, and is given
  up after 1 s); a heartbeat there is not liveness. With the setting `leader`, no new stream
  or heartbeat is refused as not current (a stream served as a follower when the setting turns
  to `leader` still ends so). A stream served as the leader never goes on as a follower's: deposed,
  the controller ends it naming the leader (`sync_service::end_lost`), even if by then it could
  serve it as a follower; one served as a follower goes on when it takes over. The gate takes the
  call from its exact path `/<service>/<method>`. The list sent to nodes marks the
  voters that serve streams (`ListedController.streams`). Administrators set the setting through
  `GET`/`PUT /v1/platform/settings/nodestreams` (`torngat streams`; its body has an etag, the
  stored format is `NodeStreams`). The node (7d-2, `crates/agent/src/controllers.rs` `choose`,
  `HoldBack`, `after_voter`; `Voter` in `session`): after `Register` at the leader it takes its
  stream from the marked voter its name chooses (not the session's controller, compared by the
  socket address the session's connection reached; not one held back; the node of a member of
  the store chooses none: a controller's or a standby's, from `node.json`'s member section
  (`Follow::member`), or a node the leader, on a stream of its own, told to join since the agent
  started; a voter's stream never reaches the member hook), with that stream's heartbeats there;
  the leader's heartbeats then carry no stream and count for liveness. Any end of that stream but a new
  comparison asked, a stream that does not open within 5 s (`VOTER_OPEN`: the session's
  `Requests` waits for it), or one whose comparison is not complete within 30 s of its opening
  (`VOTER_COMPARE`, Q218 a) costs only the stream: it is taken from the leader at once in the session, no hint
  followed, the voter held back 60 to 90 s; a new comparison asked there reopens on it only
  within the node's one 15 s allowance (`QuickWait`, kept in `Kept`). The voter's stream ends
  with the session. A voter serves no stream to a member of the store (it would name itself as
  that member's leader; `World::is_member`, checked again as each message is taken,
  `take_served`). A `Sync` stream a controller ends because it no
  longer leads
  ends with the same refusal, after waiting at most the store's longest election timeout (1.2 s)
  for a leader it can name (or to be confirmed as the leader again). The agent dials that hint
  next and never keeps it (`crates/agent/src/controllers.rs`); a hinted leader that cannot serve
  yet (a retry hint) is dialed again, after spread waits (0.5 s doubling, each drawn over the
  upper half of its step), within that hint and at most 10 s, before the round goes on. Calls
  made once (member certificates,
  the host target) go through the same rounds (`to_leader`); they move on after any `UNAVAILABLE`, a leader's own
  included, and follow no hint back to a controller that answered them an `UNAVAILABLE` other than the refusal of
  a controller that does not lead in the round (a hint back to one that refused that way is followed: it may lead
  now, or know the leader). The agent keeps a fence on disk (the
  store history and the highest revision it acted on) and refuses a comparison of that history
  below it. Only a whole round without a session waits. They connect again after a random
  wait under a cap that starts at 1 s and doubles to 20 s, reset only by a session whose stream reached
  its first comparison and lasted 2 minutes (a wait ends early when a usable renewed certificate appears in
  the node's certificate file), and their periodic calls start at a random point of their period
  (`crates/agent/src/backoff.rs`), so that a fleet does not come back, or call, in step after a
  controller restart. Control, join and API connections set `TCP_NODELAY` on both sides; the
  control endpoint's pending-connection queue is sized for every node coming back at once
  (`CONTROL_BACKLOG`, capped by the kernel at `net.core.somaxconn`, which the image raises).
- The control protocol (agent and controllers, port 7443) has a number (`torngat_proto::protocol`):
  a release speaks its own and the one before it (number 1: 1 and "none", a release before
  numbers). The agent announces both in `Register` and on the first `Sync` page, the controller in
  the `Register` answer and in `Start`; a session is spoken in the highest number both speak
  (`agree`). With none in common the controller refuses `Register` and `Sync`
  (`FAILED_PRECONDITION`, its numbers in `torngat-control-protocol` and
  `torngat-control-protocol-oldest`) after authentication and before reading the report. A
  refused `Register` is logged once per node and numbers, at most once a minute per node
  (`Faults::spaced`, 60 s); a refused `Sync` stream is logged and holds the node back like any
  refused inventory. A node that shares none with a controller's `Register` answer ends the
  session before its first heartbeat; one that shares none with a `Start` (heartbeats have
  started by then) takes nothing from that stream and ends the session. Either way the round
  ends, the agent says so once a minute and tries again after a minute more than its usual wait,
  and stops nothing. The controller keeps the node's number as
  `status.control_protocol` (server-set). The three protocol numbers share no constant and no
  rule: the control number is agreed per session; the peer protocol number
  (`torngat_peer::PEER_PROTOCOL`) follows the cluster level; the local protocol
  (`torngat_local::PROTOCOL`) is matched exactly between one node's agent and controller program.
- The control endpoint bounds a call at 30 s (a stream only until it starts) and a node's writing
  calls (`Register`, the reports, `GetVolumeKey`) to 16 in flight, by the node's id; more wait.
  `crates/controller/src/write_budget.rs` charges the store writes each node's calls cause against
  a bucket per node (#158) and, in mode `enforce`, refuses a charged write on an empty bucket
  (`RESOURCE_EXHAUSTED` with `torngat-retry-after-ms`, at least 1 s; the call writes nothing); it
  logs once a minute when anything moved. A key request's writes (`GetVolumeKey`: its project's
  key record and its volume's, each made once) are counted after the call as exempt, as many as
  `Volume.Key` says it proposed, and are never refused (#144 S2-3b, Q367 a; #158). The budget
  runs on the setting `platform/settings/nodewrites` (`torngat_api::settings::NodeWrites`,
  versioned, strict reader: writes a second 1 to 50, burst 50 to 5,000, mode `count` or
  `enforce`, each field optional; a field absent, or no record, is the release's default, 5, 200
  and `enforce`, and is named in the answer's `defaults`; a value that does not decode is a `500`
  from the API; `GET`/`PUT /v1/platform/settings/nodewrites`, `torngat node-writes`). The control
  service follows it through its node index, which watches the key with the rest
  (`NodeIndex::node_writes`): the defaults until the index is first built, then the first value
  read replaces them and, if it differs, forgets every bucket (`WriteBudget::start`); the defaults
  for a value that does not decode (never "no limit"); the last value while the index is rebuilt.
  A change cuts each bucket to the new burst and raises none: they fill at the new rate
  (`WriteBudget::set`). The constants `MODE`, `BURST`, `EVERY` equal the setting's defaults
  (`the_constants_are_the_settings_defaults`).
- A node is its name and its unique id (#181): its join makes one id and writes it into the node's identity
  (`NodeIdentity.node_uid`) and its record (`metadata.uid`) in the same write; `torngatd init`, for the first node,
  writes one id into both in two writes (an offline command).
  `identity::authenticate` and `stream_caller` return both (`identity::Caller`). `Register` refuses a caller whose id
  is not the record's ("node is not enrolled", nothing written), and the heartbeat and `Sync` refuse it too. What is
  placed on or made for a node copies the id (`status.node_uid` of an instance, an image, a storage pool, a host
  network); every reader compares it (`crates/controller/src/node_refs.rs`), and a reference whose id is not that of
  the record of its name is on no node: not sent, not served, its status says why. The four writes that place
  something on a node are store transactions conditioned on the node's record as read (`node_refs::place` for the
  scheduler and the image pass, `Kind::create_on_node` in `crates/apiserver/src/crud.rs` for pools and host
  networks), so they and a node's removal exclude each other. `torngatd restore` gives the restored node the id of
  the backup's record of its name (owner's decision Q244 a) and refuses a backup whose identities have none (Q243 a);
  the controller and `recover-store` refuse a store that holds such an identity.
- A node's record is made by the one write of its join (#167, owner's decision Q263 a), in phase
  `joining`, with the roles and labels of its registration in advance, or the roles of the
  automatic setup, or none; the first node's by `torngatd init`,
  with the roles chosen there, in phase `provisioning`. The automatic setup
  (`platform/settings/newnodes`, `torngat_api::settings::NewNodes`, versioned, strict reader; set
  by an administrator through `PUT /v1/platform/settings/defaultnoderoles`) names the roles a new node
  receives: `compute`, `storage`, `gateway`, never a member role (Q251 a). It is read in the join's
  write only, and that write is conditional on it as read (at its revision, or absent; if the
  setting or the registration below changes in between, the join reads both again and writes
  again: three writes at most, then, for a token not bound to the name, one more read of the
  registration alone, so that an unbound token whose name was registered in the meantime is
  refused rather than told to retry; then `ABORTED`), so nothing
  reads it for a node that has a record and an administrator's later change is never undone. A
  value that cannot be read gives no role and is logged. A registration in advance
  (`platform/noderegistrations/<name>`, `torngat_api::registration::NodeRegistration`, versioned,
  strict reader; made and deleted by an administrator through `/v1/platform/nodeRegistrations`,
  `crates/apiserver/src/platform/registrations.rs`, in one transaction conditioned on the name having no
  identity, no record and no registration; #74, Q250 a) gives the node of that name its roles
  (the same allow-list) and labels instead of the setup, also with no role. The join reads it with
  the setup, deletes it in its one write and conditions that write on it as read (absent, or at
  its revision); a registered name joins only with a token whose record names it (`check_token`,
  Q253 b), checked again at each try. A registration's fields for a TPM, a serial and a BMC
  address are refused in this release. A restore does not bring back the registration of the name
  it enrolls (`crates/torngatd/src/backup.rs`). A node's labels are otherwise set by an administrator only, through the node
  update. No removal record is made at a join: the
  role is in the record's first value. `Register` makes no record (a node with an identity and
  none is refused "node is not enrolled", and its heartbeat "register first"; it can still open
  `Sync` on the leader and renew its certificate until its identity is deleted, gaining nothing
  new) and turns either phase into `active`, keeping the spec. Before that nothing is placed on
  the node, it gets
  no volume key, no host target and no member role, and its heartbeat is refused. On the leader,
  `Sync` (`stream_caller`) authenticates only, so a `joining` node that skips `Register` gets the
  objects any node without a role gets: its roles; its networks (`networks_of`: every egress
  provider network, the same for any node, the host networks tied to it and its own uid); the
  controller list; the image settings; its storage (`storage_of`: the storage pools made on it,
  their volumes, the volume types those volumes use, and the images importing on that node); and
  a member instruction only if a member record of its name exists (`member_of`: join while a
  current record is being added, leave for its latest record otherwise). No instance, volume key
  or host target. A controller that does not lead
  refuses its `Sync` "register first".
- **Node states: placement** (#167 PR 5; owner's decisions Q256, Q257 a, Q258 a, Q264, Q265 c). A node's spec carries
  `placement`, the node's own (`eligible`, the default and not written, or `ineligible`), and `role_placement`, a map
  from a role to the same words, which takes `compute` only in this release; they replaced `spec.unschedulable`. Both
  are set by an administrator through the node update, a change of either only with the node's etag (so a blind
  update never reopens a node); `maintenance` is in the format and refused. An entry exists only for a role the node
  holds: refused otherwise, and dropped by the API server in the write that takes the role away (RR-6's one
  transaction, the one that opens its removal), so a role given back starts `eligible`. The effective placement of a
  role is the stricter of the node's and the role's (`NodeSpec::configured_placement` in `api/src/node.rs`), then
  `ineligible` unless the role's health is `ready` (the derived placement, `Node::placement_of`); it is computed at
  each placement and at each read and never written. The scheduler places a new instance only on a node whose
  effective `compute` is `eligible` (`Node::takes_instances`, from the node record alone), and a new image import
  only goes to a pool whose node's own placement is `eligible` (`images_once`; the role's health does not close
  imports). Nothing else reads it: it stops and moves nothing, starts and ends no removal, and the node is not told. A
  node's deletion closes the node with its phase and puts the earlier placement back if the deletion is refused or
  fails.
- **Node states: health per role** (#167 PR 6; owner's decisions Q255 b, Q266 a and the derived placement).
  `status.roles` lists each role a node holds or that is being removed from it, with `compute`'s placement (`set`,
  `effective`, `from`: `node`, `role` or `health`, and with `health` its `reason`) and each role's health: `state`
  (`starting`, `ready`, `error`, `removing`, `unknown`; `off` only in the last health of an offline node's role), a
  pinned lowercase `reason`, `since`, counts and a `message` for people. It is a view: the API builds it at each
  read (`roles_view` in `api/src/node/health.rs`, called by `with_server_status`) from the node record and
  `status.role_removals`, never stores it and never takes it from input. A page of nodes reads what the server keeps
  apart from their records (the removals of `compute`, the boot checks, the identities) together (#160,
  `crates/apiserver/src/platform/node_records.rs`), after the nodes: for each kind the first node's record, then one range up
  to as many rows as the page has nodes, and alone only those the range did not reach (records of other nodes were in
  it); each record is linearizable, the kinds and the nodes are not one view. The instances that hold a removal of
  `compute` come after them, from the controller's node index (`torngat_seam::InstancesByNode`: the serving program
  tells it on the operators' socket of the local channel, `torngat_seam::channel::on_nodes`), which first catches up with every write answered before; an
  index that cannot tell, or an instance or a node that does not decode, has every instance read from the store
  instead (`removals::all_holders`), which grows with the cluster. `compute` is `removing` while its removal
  is not over (the controller's record, so whatever the node reports), else from the node's compute report: `active`
  is `ready` (with `instances`), `active` with an `error` token is `error` (the agent sets `no_acceleration` while
  its kept roles hold `compute` and `/dev/kvm` is absent, the test of the trait `kvm`), absent, `off` or `held`
  while held is `starting`, kept while not held is `removing` (`node_still_holds`), a later release's state is
  `unknown`. Only `ready` takes work: the scheduler reads the same function on the stored record, which holds no
  removal list (a role being removed is not held). The member roles show `removing` (their removal not over),
  `error` (display only: `member_error`, then `cannot_catch_up` when the node reports `status.member_fault`, #141,
  before the member record's state, its `removing` and `removed` included; on `controller`, then the scheduler's
  reason, then `customers_api_not_running`, #571), else their member record's state;
  `storage` and `gateway` are listed by name. `since` is the removal's time, or `status.compute_since`
  (`status.member_fault_since` for the member fault), which `Register` stamps when the report's state or error
  changes. `NodePhase` has `provisioning`, `joining`, `active` and `decommissioned`; only `active` is in service
  (`identity::in_service`).
- **Node states: reachability** (#167 PR 7; owner's decision Q267 a). `status.reachability` (`state` `online` or
  `offline`, `since`, and with `offline` `last_seen`) is server-set and display only. The leader's liveness table
  (soft state, `LIVENESS_TIMEOUT` 10 s) still decides placement and image imports; reachability records only its
  changes, slower: a pass on the leader (`reachability_once` in `crates/controller/src/reachability.rs`, every 5 s in
  the scheduler's rounds) writes `offline` once the leader has heard no heartbeat of an `active` node for
  `REACHABILITY_OFFLINE_AFTER` (60 s, at least three times the agent's longest backoff between ordinary attempts, so
  a controller restart or a change of leader shows no node offline) and has itself led as long (`led_since`, kept
  by the scheduling round, `crates/controller/src/sched.rs`: one term; the minute restarts after any failed confirmation, as a heartbeat counts only once a
  quorum confirmed the leader for it), and its liveness source has listened as long without a break
  (`listening_since`, the later of the two: a source that cannot tell runs no pass; #144 S2-4c, Q311 a),
  with `last_seen` from that table; `online` at the pass after the next
  heartbeat, or in the node's next `Register` write. Only a heartbeat heard in this lead counts for either. Two
  writes per outage, none while nothing changes; each is a conditioned write of the node record, so it moves the
  record's revision like `Register` (an etag read before is refused; RR-6's conditioned writes meet it as they meet
  a `Register` write). The roles view alone reads it: while `offline`, a role with a health shows `unknown`
  (`node_offline`) with its health under `last` and `last_seen` as `last_time`, except a role being removed, which
  stays `removing` with the node's last report under `last`. `Node::health_of` and `Node::takes_instances` do not read
  it, and a source check pins its readers (`reachability_decides_nothing`). `node list` shows it as `REACHABLE`.
- A suspension of an organization or a project (#552 R3-12) is one record under `holds/orgs/`
  (`crates/seam/src/holds.rs`), written by the operator's routes under `/v1/platform/suspensions`
  (`crates/apiserver/src/platform/suspensions.rs`); resumed, it moves to `holds/ended/` with its id, and
  the operator's note on it is apart, `platform/holdnotes/<uid>`. The scheduler's view
  and the node index each keep the suspended scopes from their watch: the scheduler places and
  starts nothing under one, and each node is told the suspended scopes of what is on it (`Sync` kind
  `HOLDS`, `torngat_api::node::NodeHolds`, `World::holds_of`), always, also when there is none,
  and before any instance that comes with them. The agent (`crates/agent/src/holds.rs`) asks at
  each start: it stops what is suspended, reports it `stopped` with a fixed message, and starts
  nothing before it was told. The instance's record is not touched, so a resume alone gives back
  what the customer wants. The gate reads the suspensions of the request's organization and project with
  the grants (`crates/apiserver/src/load.rs`), and refuses under one what
  `Permission::under_a_suspension` (`crates/iam/src/suspension.rs`) says, to a caller who may do it
  otherwise; a route's exception is in the route table (`Needs::past_a_suspension`). The scheduling code
  removes no instance under a suspension (`crates/controller/src/deletes.rs`). A suspension can allow
  deletes (`deletes` in the record, changed in place by `PATCH`, which writes the state key again as
  the suspension did): the gate and the delete pass then let deletes through where every suspension over the
  object says so. At the level `changes` a suspension is not among the suspended scopes of the view and the
  index, so the instances are placed and run and no node is told of it; the gate, the delete pass and
  the clean-up of uploads read the record and treat it as one at `stopped`. A record that cannot be
  read is `stopped`, with deletes refused (`Terms::UNREADABLE`).
- When the agent cannot list what runs (systemd does not answer), any instance assigned to it may
  run: it starts none, and an instance that is to run keeps the state last told
  (`Runtime::unlisted_for`, `reconcile` in `crates/agent/src/reconcile.rs`). A stop that fails is reported
  as always, and so is why nothing starts while `compute` is being removed. A failed
  list makes no pass by itself: on a node where nothing changes only the log says it. After a pass
  whose list failed another follows, about 10 seconds after it ended; `systemctl` has no time limit,
  so one that never returns holds them. In a pass after a minute (`UNLISTED_LONG`) each instance
  that is to run gets a message about it, with the phase and the generation last known
  (`last_known`); none if that phase is `stopped`.
- A node learns its roles from its record (`Sync` kind `ROLES`, `torngat_api::node::NodeRoles`,
  `World::roles_of`), takes them only from a complete comparison and keeps them whole
  (`<data>/roles.json`, `crates/agent/src/roles.rs`). Its guest paths (the QEMU runtime, the
  instance network with its DHCP and metadata, the console) are constructed only when the roles
  kept hold `compute` or while the node still has instances of its own (their state on disk,
  `qemu::instances_kept`; `roles::guests`), so no instance is left without them (`by_roles` and
  `guest_paths` in `crates/torngatd/src/main.rs`); without them the agent runs on a runtime of
  `None`, which starts, stops and reports nothing. A change of whether the node runs them (new
  roles kept, or its last instance gone) ends the agent (`Stopped::Roles`, decided from that state
  each time: `Kept::must_restart`) and `torngatd` starts it again in the same process; no instance
  is stopped for it. While its kept roles lack `compute` (or its roles file cannot be used:
  `roles::OnDisk::Unusable`) and only instances keep the guest paths, the agent starts none
  (`Kept::holds_starts`, `reconcile`'s `held`); a node with no roles file is not held. Roles that
  cannot be written only hold starts and never decide the guest paths. Before the agent ends to drop
  them, the DHCP leases and the metadata files are emptied (`Network::clear`); if that fails, the
  restart waits for a later pass.
- The roles also carry the removals of the node's roles (`NodeRoles.removals`, #240 RR-5): the
  role, the removal's number and whether its force has started. Roles kept that carry a removal of
  `compute` forced, after roles that did not, and every start of the agent with such roles kept,
  begin a sweep (`crates/agent/src/sweep.rs`; roles that cannot be written begin none): a task
  owned by the agent's `Kept`, beside the session's loop (which keeps reading the stream and is
  woken when a sweep ends), aborted when the agent's run ends. Through systemd only
  (`qemu::SystemdSweep`; the agent has no `CAP_KILL`): every running guest, as systemd lists the
  units, is asked to shut down and given 120 s (`FORCED_STOP_GRACE`), then every `torngat-vm-*`
  unit (the instances' and their init and forget helpers) and `torngat-vms.slice` are stopped,
  then the slice's processes are read from the kernel (`cgroup.procs` under `/sys/fs/cgroup`, in
  the control group `systemctl show` names before the stop; only when the agent's own group in
  `/proc/self/cgroup` is the host's, and a group not there is empty only when systemd says the
  slice is stopped). A sweep that is not clean is done again after `SWEEP_RETRY` (10 s), doubled
  up to 5 min, and at once when the node is newly told forced. The image tool (`qemu-img`) runs
  in `torngat-images.slice`, which the sweep leaves. It runs whether or not the agent runs its
  guest paths. The agent reports `status.compute` (its state, the instances it keeps, the removal
  number, `swept` once a sweep found the slice empty, and what is unfinished: `units`, `state`,
  `tables`), from one read of the roles on disk, sent at once when it changes. The controller
  stores it with the node, validated: a report that decodes but fails its checks is dropped,
  warned about once, and the rest of the status is kept (none stored reads as not swept); a
  status that does not decode at all (a wrong type, for example) still refuses the whole
  `Register` as a malformed node status. A restore or a recovery drops it. The node is told a
  removal forced only from the leader's stored start of its force (below, RR-6).
- A controller stops (SIGINT or SIGTERM) in this order: its scheduling program, which ends at once,
  within its unit's 10 s (#144 S2-8c), and beside it the operators' and the customers' program (#571), each within its unit's 8 s; its serving program (S2-6e), with the
  control and join endpoints. The listeners of each of the last three stop together (`Stop`: listening sockets closed at once, requests and
  calls in progress given `STOP_GRACE`, 1 s; connections accepted or queued before the socket closed
  are served in it too, their handshake given `STOP_HANDSHAKES`, 500 ms, and an API connection's first
  request `STOP_FIRST_REQUEST`, 250 ms: `tls::incoming_diverted`), within 5 s and its unit's 8 s
  (systemd stops these first and in this order, by their units' `After=`); then the controller
  program: the seam's servers (their calls and running writes given `CALL_WITHIN`, 30 s; a
  connection with no running call is cut after 1 s), then the peer listener and the store, within
  `STOP_LIMIT` (112 s; the agent's stop, which waits for all of them, has the same one) or
  until a second signal. The bounded parts are the scheduling unit's 10 s, the serving unit's 8 s, that
  second, that grace and the store's two waits (30 s each), 109 s (109.3 s measured)
  (`the_stop_fits_in_the_units_stop_timeout`); the peer listener's graceful close and Raft's stop
  have no bound of their own. Then the program exits without dropping its runtime (`exit_now`), so
  the agent's tasks and the tools they run are left to systemd as before. A call that meets the
  stopping store answers `UNAVAILABLE` (`StoreError::Closed`: Raft's "stopped" after `Store::shutdown` was
  called; Raft stopping by itself stays an internal error). The agent role exits at once on a stop
  signal. Raft stopping by itself on a controller (a storage error, a snapshot the store refuses)
  also stops the controller program, through the same stop order, with status 1 (`Store::fatal`), so that
  systemd starts it again; until then the store answers nothing, local reads included.
- `Store::shutdown` stops Raft, then waits in two steps, each with its own error: up to
  `RELEASE_TIMEOUT` (30 s) until nothing holds the log and the database ("still in use": a holder
  that did not end, a fault or a disk that stalls its writes), then up to `CLOSE_TIMEOUT` (30 s)
  for their close, the last handle's sync of pending writes ("did not finish closing": a slow or
  stalled disk). The store's own handle is dropped on a blocking thread, so the close is timed
  even when that handle is the last. Raft's stop itself is not bounded: a disk suspended in the
  middle of one of Raft's storage calls holds it (#160), and the log's close may run at its end
  (when Raft's task holds the last handle), before the close wait; in `torngatd run`,
  `STOP_LIMIT` bounds the stop as a whole. A close past `CLOSE_TIMEOUT` goes on on its thread:
  `torngatd restore` and `recover-store`, which drop their runtime as they end, end only once it
  has finished (never, on a disk that does not answer); `torngatd run` ends without waiting
  (`exit_now`).
- Store calls are bounded (`crates/store`): a read waits at most `READ_TIMEOUT` (5 s) for the
  leader's read index and its own replica's apply, a write at most `WRITE_TIMEOUT` (10 s) to be
  committed and applied; past that, or without a quorum, they answer `StoreError::Unavailable`
  (`UNAVAILABLE` on the control endpoint, 503 on the API). For a write that is an unknown outcome,
  never a refusal: the entry may still be committed. A leader whose disk stalls keeps leading;
  only its calls answer `Unavailable`.
- Writes are log entries, one revision each (the entry's index). A `put` or a `delete` changes one
  key under a precondition on it (absent, at a revision); `Store::transact` (#258) changes up to
  16 keys at once under up to 16 conditions (a key exists, is absent, is at a revision), also on
  keys it does not write, all decided at apply against the state just before the entry: all its
  operations or none, under one revision, and a caller told every failed condition. An apply
  writes its entries in one synced batch, so no reader sees a part of one, and a watch gets each
  entry's changes as one group (`Watch::next_group`; `next` gives them one by one, and a lag
  falls between groups; the node index applies a revision's changes whole before it tells any node
  of them, so a node never gets two contents under one revision, and tells nothing from a group its
  queue may have cut: a rebuild follows). A transaction is a log entry of its own version: a replica that does not
  know the version stops rather than skip it. Its callers outside the store are the join
  (its token's delete, the node's identity, the node's record and its registration's delete in one
  write, conditioned on the automatic setup and the registration as read, #258, #167), the API
  server's creation of a registration in advance and
  the API server's change of `compute` in a node's roles and its node deletion (the node record and its removal record in one
  write, #240 RR-6), the leader's repair open of a removal of `compute` (conditioned on the
  node record as read), the API server's creation of an instance with its operation (conditioned
  on the name being free), its delete of an instance with the delete's operation and the end of a
  create still pending (conditioned on both as read), its delete of a volume and the removal that ends it, each with the
  delete's operation, and the leader's completion of an operation with its instance's link
  cleared (conditioned on the instance as read, #157), with no gate: the operator must update every controller to a release that
  reads the entry before the next of them (alpha: all are updated together); nothing checks it. A member on a build before #408 refuses the appends that
  hold it: if they are half or more of the voters, nothing commits from the first join on until
  enough are updated, and the join's write, answered not confirmed, commits then or is dropped if
  leadership moves first (whole or none, possibly later); fewer than half stop following. Nothing
  committed is lost.
- Reads are up to date by default. The leader reads behind its own read index (a quorum confirms
  it still leads, then it waits for its apply). Another replica reads the same way: the peer
  service (`crates/peer`, `Cluster.ReadIndex`) asks the leader for a read index
  (`Store::read_index`) and the replica waits until it has applied it (`Store::linearized`,
  openraft's follower read), one read per index.
  Every member that does not lead also applies a read index of the leader each second and records
  when it asked (`torngat_members::leader::follow_leader`, the follower half of `Current`): its copy
  is fresh for 3 s after that, behind until 10 s, then lost. It is the bound on how far behind the
  leader a copy may be when something is served from it (#144 8d). A caller that needs a read
  index of its own asked now (the node index of a controller that does not lead, 7d) takes one
  through the same source (`Current::read_index`, `Current::read_prefixes`), which also records
  it. A confirmation as the leader ends the follower half: a member deposed soon after it took
  over is not fresh as a follower on a read index it applied before it led.
  A replica's local state without the leader (`Store::local_view`, with its applied index as the
  revision, and `Store::local_get`; both for the peer transport, the first for its authorization
  (its member list), the second for the stored level, which gives the peer protocol number and the
  standby's start-up check of its own numbers) may be behind by any amount; only the callers the
  design allows use it, and a test pins them by file. `Store::local_list` (one page of it) and
  `Store::wait_applied` (until a position is applied, by a deadline) are there for API reads served
  from a member's copy, which come with R3; the ledger reads the first there too, to count what an organization holds, after a
  confirmation of the lead ([below](#what-an-organization-holds)); how each read is served (the leader, the copy, or the
  copy behind a read index) is `routes::read_mode`, decided by the caller, `consistency=leader`
  and the copy's follower half.
- Raft's log (`log/` in the store's directory) is kept in files of at most 64 MiB or 16,384 records,
  and its newest entries in memory as well: at most 64 MiB or 8,192 of them, those of the file being
  written included, and only that file's own may go over (`open_log` in `crates/store/src/lib.rs`,
  which gives the reasons). An entry that left memory is read from its file, as for a follower that
  is far behind; one read for a follower stops at 4 MiB. A file is deleted once the purge after a
  snapshot passed every entry in it. A log written with other limits opens as it is.
- A stopped store can be read and forced offline, with no Raft core (`crates/store/src/recover.rs`),
  for the recovery of a controller whose cluster lost its majority (#234): `summary` shows its
  vote, its log's last, purged and committed entries, its applied entry and every membership it
  holds; `force_single_voter` writes a vote of the stored term + 1 for this node, then one
  membership entry after the log's last whose only voter is this node, so that the store, started
  alone, leads at once and commits its whole log after its applied entry. Opening a store's
  database rewrites the database's own files, so the recovery runs both on a copy of the store,
  never on the original.
- `torngatd recover-store` (`crates/torngatd/src/recover.rs`, disaster recovery only) makes a
  stopped controller the only voter of its store, the cluster uid and its Raft id kept. It copies
  `store/` to `store.new/` holding the original's locks (files and directories synced), starts the
  copy once with no network and stops it (Raft repairs at a start), reads its summary and applied
  rows, checks (a controller voter in every membership the copy holds, both keys of the cluster,
  `--without` naming every other voter's node, `--keep-standby` naming standbys), probes every
  other voter at its recorded peer address with this controller's peer certificate
  (`torngat_pki::member::peer_probe_config`: any sign of life once a connection is accepted
  refuses the recovery, no override; only a refused, timed-out or unreachable connection, or a
  certificate the cluster CA did not sign, is no answer; a fault of this
  node's own refuses too; a voter without an address is not probed), and asks for the first 8 hex
  digits of the cluster uid. It probes again, then forces the copy with the vote and last entry
  it showed, forces it again (which must write nothing), records phase `forced` in `recover.json`
  (versioned, no secret), starts the copy alone with no network and writes through Raft: the
  recovery record (`platform/raft/recovery`, versioned, `torngat_members::recovery`); the keys,
  settings and node records checked again on the whole applied log; every other membership ended
  and this one kept, the id counter 1000 past every id it knows, the roles `controller` and
  `standby-controller` taken from every other node but the standbys kept, join tokens deleted and
  renewal tokens dropped, the administrator key given (alone), a new history. It stops the copy,
  records the name of `replaced/<uid>-<time>/` in phase `forced`, makes that directory with
  `section.json`, records phase `swap`, moves the original `store/` and `member/` there untouched,
  renames the copy `store/` and removes `recover.json`. A run that finds a copy and no state file
  throws the copy away and starts again; one that finds phase `forced` throws away the copy, the
  directory it names (while it holds only its `section.json`) and the state, and stops; one that
  finds `swap` finishes it;
  `run`, the offline commands, `member reset` and a restore in place refuse while `recover.json`
  exists. `--show` reads a copy and prints the vote, last entry and voters. A kept standby is made
  a member again by the reconciler and rejoins by itself (same uid). A restore drops the recovery
  record.
- The meeting rule (`crates/torngatd/src/meeting.rs`, #234) settles the recovered controller and
  the old voters. While the recovery record is `active` and an old voter with an address is still
  `waiting`, the recovered controller, when it leads its store, calls each such voter at its
  recorded peer address, all together (`Recovered`, peer protocol 1: generation, forced position,
  the recovery's age by its wall clock but never less than its own run time), every 10 s, every
  60 s after 10 min; another leader of its lineage hands leadership back to it while it is a voter
  in reach not being removed. Only on a controller that is the only voter of its replica as loaded
  from disk (the membership Raft's core loaded: the recovered controller until its cluster grows)
  is the first round awaited (at most 10 s) before its services start; any other starts at once.
  An old voter answers from its own replica alone: `follows` (a working leader, with that leader's
  record as its own records hold it; the caller calls a leader that is not an old voter of the
  record too, in the same round, checked against its own records, at each distinct place given,
  at most 3; and an old voter with no recorded address where another places it), `wait` (no
  working leader for less than 60 s), `left` (no working leader for 60 s, or a leader that has led
  for less than the age plus 60 s: it writes itself away as a plain node first, through the same
  path as a leave), `refused` (a leader that has led for longer). One `refused` makes the record
  `void`, naming that leader and its address: every controller of the recovered store writes
  `recover.json` phase `void` and its run ends (its services never start after it); at each start
  a void controller runs its agent and a control endpoint that sends every call to that leader, no
  store and no API, until `torngatd member reset`. A call closed before TLS, or refused as removed
  (the old side removed the recovered controller) changes nothing and is logged as an error. The
  leave guard (`Guard`,
  in every controller and standby) holds an instruction that ends this node's membership (a leave,
  a join of a later id) until the node's own replica confirms it (its record `removing` or
  `removed` at its last read behind the leader, every 10 s, or out of a committed membership) or a
  voter of its committed membership refuses its key as removed: the leader at that read or, when
  no read is made, the one voter it asks at that sample (Q10-2 a′; a voter's peer listener takes
  a former member's address for this, unless a forced recovery still waits for an old voter).
  Time without a working leader is no evidence (S1-6b).
- Controllers use the same resource API as external clients, never the store directly.
- Each agent holds one `Sync` stream (`control.proto`) of what is wanted on its node, object by
  object, each kind on its own (instances, pools, volumes, volume types, images, the image
  settings, the node's networks), each object at the store revision it was last changed at. The
  node opens it with its inventory (kind, id and revision of what it holds, no content); the
  controller compares it with what it wants there and sends only the differences (`Put` for what
  is new or changed, `Remove` for what it does not want on that node), then `Compared`, then each
  change as it happens, numbered: a `Put`, or a `Remove` when an object leaves the node (deleted,
  moved, no longer in a phase the node looks after), derived from the change with nothing stored.
  This is a level-triggered reconcile: once a comparison is complete, the node holds exactly what
  the controller wants there, whatever happened before (a first connection, an agent restart, a
  restore). So a node that holds nothing gets everything, one that comes back gets what changed
  meanwhile, and after a controller restart a node whose state did not change gets nothing. A
  `Remove` drops the object on the node, and its handler does what it does with an object it is
  not sent: an instance is stopped and its runtime state removed, its disks kept; a volume, pool
  or image is left on the node as it is (storage deletes a volume only while the controller lists
  it as deleting). The handlers act only on a complete comparison (an answer cut short gives
  them nothing) and on later changes, and the controller sends only while it is the confirmed
  leader. A store restored from a backup starts a new history (`Start.history`): each node's
  next comparison is a rebase, in which it takes the restored store's lower revisions; what the
  backup does not have is removed then. Heartbeats carry the stream's number, its last message
  and a digest of what the node holds; a digest that differs, a node that stalled, a queue that
  ran over, a change or an answer not taken in time end the stream with `ABORTED` and "compare
  again" (or, when the transport has no room left for that status, just end it, which the node
  takes the same way), and the node opens a new one at once: a change that did not reach the
  node is repaired by that comparison, within a bound stated in
  `crates/controller/src/node_index/sync.rs`. The pure decisions are in
  `crates/controller/src/sync_plan.rs` (controller) and `crates/agent/src/sync.rs` (node), the
  wiring in `crates/controller/src/sync_service.rs` and `crates/controller/src/node_index/sync.rs`.
  The agent's handlers act on lists built from what it holds (`crates/agent/src/synced.rs`).
- The agent's session (`session` in `crates/agent/src/session.rs`, #503) runs two parts beside each
  other in one task, with its answers to the controller's requests. The **reader** owns the stream:
  it applies each message as it comes, so the heartbeats carry the last message really applied, also
  while a pass runs. It does what is not an action on storage, instances or networks (the list of
  controllers, the fence, the roles kept, the lists decoded, and the leader's word on the node's
  membership taken for the choice of its streams), and publishes one whole **view** (instances,
  storage, networks, the leader's word on the node's membership of the store), built from one
  complete comparison and the changes after it, never patched (the networks are the last value that
  could be decoded: one that cannot keeps the one before); while a stream's comparison is not
  complete it publishes "no view". Only the newest view is kept (a `watch`). The **worker** owns
  storage, images, the runtime's reports, the network and the write budget's hold: it wakes on one
  kind of event (a new view, the retry tick, an image step's end, the end of a hold of its reports,
  a forced sweep's end) and runs one pass on the newest view; several changes that come during a
  pass are one wake-up. Its storage part takes the newest view again at each step (a pool, a volume,
  then the mappings of volumes no longer listed; `Storage::reconcile`, given a source of views, not
  a view): each step uses that one view to its end; the walk goes by uid, skips a volume no longer
  listed (a withdrawn `Deleting` is not carried out from the volume's next step on), and leaves one
  listed behind it to the next pass, which begins at once. Storage begins no step once the reader
  ended, while there is no view, on a view of another stream than its pass's (the worker first sends
  its reports again), or when the newest view of the same stream has no storage lists (`assigned:
  None`); its pass then ends and the rest of the pass goes on. A pool walk that ends before its last
  pool ends the storage part there (no volume stepped, no mapping closed); the mappings of volumes
  no longer listed are closed only at the end of a complete walk, so a walk cut short leaves them
  open until a later full pass. A volume is opened only under its **grant** (`status.grants`, made by the
  controller's disks and images passes, `crates/controller/src/grants.rs`): the grant is stored at the
  volume's next `epoch`; the node reads it, gets the key with that epoch, opens the volume and reports it
  (`open`, in the grant). A node knows its grants by its node uid, which the answer to `Register` tells it. To
  end, the grant is marked `ending`; the node reads that, closes, detaches and reports it, and
  only then is the grant removed and the volume free for another use. What the agent keeps of a volume between its steps (a key refusal
  and when to ask again, the mark of a format of this process, the last report) is one value, lent
  whole to the volume's step. The steps of all images importing on the node run at once, but at
  most two read their upload from the controller, one of a project's image and one of a platform
  image; the others wait without a call, so that the heartbeats have a stream of the session's
  connection (it has 32; `UploadTurns`, `crates/agent/src/import.rs`). A read that fails for now
  (the controller has too many to read, an answer that is cut, too short or does not come) gives its
  turn on and asks for the rest after 5 to 60 s, from the last byte written on (`Upload`); its import
  fails after 30 minutes of a session without a new byte, or a day in all sessions. A new session
  reads it from the start: a write that fails later is told to the handle it was made with, which
  ended with the old one. The checksum is of all its parts together: if it does not match, the upload
  is read once more from the start. A controller that does not have the upload ends the import at
  once, but not in a session after the one the read began in: the first may lead again. The images keep the view the pass started with, and the image part of
  a pass begins only while storage would still begin a step; the instances and networks keep the
  view the pass started with to its end until the dispatcher (D1). Storage does not wait for a
  restart for the roles that a newer view of the same stream makes due (a deviation from the #503
  spec's rule 3, for the owner's approval): it runs whatever the roles, and a start reads the roles
  kept itself. The worker takes each new view in the order a message was taken before: a restart for
  the roles first (decided then, on the instances the node has after the pass in flight; it ends the
  session), then the ready marker, then the member hook, then the pass. Once the reader has ended,
  the worker still takes its last view up to the pass, and begins no pass. A stream that ends while
  the connection works (a voter's, or the leader's asking for a new comparison, at most once per 15
  s as a new session would) is opened again at once in the same session: the pass in flight goes on
  (its storage part ends at its step in flight), no pass begins before the new stream's `Compared`,
  and the worker sends its reports again as in a new session.
  **Stated limit until the dispatcher (D1):** a lost connection, a leader that changed or refused,
  a message the node refused for any reason but its order, a message whose instances cannot be
  decoded, or a new comparison asked again within 15 s, ends the reader and the session. A lost
  connection that ends the requests link drops the pass in flight at once, at the step it is in,
  as before #503 (a format runs in a task of its own and is not cut). Otherwise the next session
  opens only once the worker stops: at its next report that fails (a refusal for the write budget
  only holds reports), or at the end of its pass. Either way the session ends with the reader's
  result first, so a refusal that names the leader is kept for the next connect. A forced sweep
  can begin during a pass: a start checks the hold and is counted in flight in one step right
  before it begins (roles kept during the pass hold the next start), and a sweep is clean only
  when no start was in flight when it began, none began until its slice was read and none was cut
  since the sweep before (a pass dropped mid-start); otherwise it sweeps again (owner's decision
  Q462 a).
  A reopen in the session that fails uses up the 15 s allowance, so the
  next connect takes the usual wait.
- The controller serves these streams from a per-node index kept in memory: one watch on its
  store, read in full at start and again whenever the watch lagged or a snapshot was installed.
  A change recomputes only the nodes it touches, and queues on each open stream what changed for
  that node; a rebuild compares what was placed on each node with the new read and queues the
  differences. The index answers only while its controller is confirmed as the Raft leader, and calls
  itself current at a confirmation only once its watch holds every change up to it: over the seam's
  socket the watch is another stream than the confirmation, so it asks a mark (`Watch::toward`, one
  small message each way per batch of heartbeats and stream starts, none if nothing was written since
  the last mark). A watch that is not there in time (500 ms after the answer at least) makes the
  confirmation a late one: heartbeats read the store, streams wait, and nothing is rebuilt; what it
  brought is applied all the same.
  Heartbeats are answered from the same index (no key read; one leadership confirmation serves
  the heartbeats queued together), only for a node that registered: one whose record is past
  `joining` and `provisioning` (owner's decision Q272 b; the index keeps each record's phase),
  and reports that change nothing (`Register`,
  `ReportInstance`) write nothing, so a reconnecting agent costs no Raft writes.
- A report the controller refuses for a node's write budget (#158: `RESOURCE_EXHAUSTED` on
  `ReportInstance`, `ReportPool`, `ReportVolume` or `ReportImage`, with `torngat-retry-after-ms`)
  does not end the agent's session (`crates/agent/src/budget.rs`). The report is not marked as
  sent (an image's result stays pending), and no report that costs a write is sent before the
  hint is over (at most 60 s, at least 1 s, plus up to a quarter at random); then a pass sends the
  latest state. Reports that give back (an instance reported stopped that newly confirms its
  delete, a volume deleted or closed, a pool released) are sent all the same, and no start or
  stop waits for a report. `CANCELLED` on a report (the server's timeout) counts as a refusal
  with no hint, up to the fifth in a row with no report taken in between, which ends the session
  as any other error does.
  `RESOURCE_EXHAUSTED` without the header is not the budget's (tonic gives that code itself, for a
  message too large) and ends the session as before. A `Register` refused for the budget waits
  the same time (`budget::wait_after`): at a session's start it is sent again on the same
  connection, at most three times (`budget::REGISTER_RESENDS`), then the session ends as before;
  in the status loop nothing is sent before the wait is over, then the latest status is. One of
  the status loop that fails otherwise in a session that goes on is sent again after the waits
  between connections (at random under 1 s, then 2 s, up to 20 s) where the failure passes by
  itself (`UNAVAILABLE`, `ABORTED`, `CANCELLED`, `DEADLINE_EXCEEDED`, `INTERNAL`, and `UNKNOWN`,
  which tonic gives for a call cut short on a connection that lives on); any other, such as
  `INVALID_ARGUMENT`, waits for the next look (60 s; the full inventory's, up to 30 min).
- One wait that does follow from a held report: a volume's first format starts only once the
  controller stored `format_started` (see the volume rules), and that report costs a write. Held
  back, it delays the format, and so the start of an instance that waits for that new disk, by up
  to the hint and its spread: about a second in this release (the controller's hint is 1 s); at
  most 75 s if a controller asks for more.
- Work that writes desired state or uses the CA or the platform key is leader-only: the
  scheduler's rounds, the membership reconciler, node and member certificates, joins, volume
  keys, backups, the keys given to a controller member and its `ready` step each run only once
  `Store::confirm_leader` has confirmed, just before, that
  this controller leads (a quorum acknowledged it after the call); a round also stops before its
  next pass once the replica no longer takes itself for the leader. Since #144 S2-4b
  there are three loops, each with its own confirmation (since S2-8c the scheduling program runs the
  first two, `Sched::run`, and the controller program its own, `run_own_loop`): the scheduling round
  (`sched::tick`: deletes, the removal of compute, disks, storage, interfaces, images,
  reachability), the scheduler's placement loop (`scheduler::run`), both through the scheduling
  caller's handle, and the controller's own loop (`housekeeping::run`: the membership
  reconciler each round; join and renewal tokens, volume keys, the keys given to a member, the
  level and the certificates' warning each minute), on the store. The scheduler's placement loop
  confirms before each of its passes, builds and uses its view only inside the lead it
  confirmed, and pins each placement to that lead and to its fence (`Seam::transact_in`): a
  placement lands in the lead and the view it was decided in or never; one the fence refuses
  gives its room back and makes the next pass build its view again. The same
  pass completes the operations its view holds as due (one conditioned transaction each, not
  pinned: done twice, the second finds the instance changed). After its first confirmation of a
  lead it places nothing until every `active` node that takes instances was heard in that lead,
  or for 20 s (`PLACEMENT_HOLD`, set by `torngatd`): a delay, never more than a leader may do. From
  an hour after a lead began, the scheduling round each minute reads the next 1,000 operations and removes the first 16 of
  them that ended 30 days ago or earlier, with their request records (`ops::Removal`: at most 17 reads and two writes; it
  goes on after the last one looked at, or past a project whose next ones are all recent, which is kept in memory). What was
  past its confirmation when leadership was lost writes nothing that lands: its reads are
  linearizable and its writes compare-and-swap through Raft, which refuses them on a replica
  that no longer leads. Every controller renews its own certificates. The store can change its
  voters (`Store::change_voters_if`, from the membership read) and hand leadership to a named
  voter (`Store::transfer_leader`); the membership reconciler makes its voter changes with the
  same openraft call and precondition (below).
- The administrator is known by a key, not a secret on a node. `torngat admin-key new` makes an
  ECDSA P-256 key and a self-signed certificate on the administrator's machine; the store keeps
  1 to 4 named fingerprints (SHA-256 of the public key) at `platform/settings/adminkeys`
  (versioned, `crates/apiserver/src/admin_keys.rs`, carried by backups), written by `torngatd
  init --admin-key`, `restore --admin-key`, `set-admin-key` (offline, only voter) and the
  `/v1/platform/adminKeys` routes (compare-and-swap; never fewer than one, never the caller's own
  key; a removal can name the fingerprint it expects). `set-admin-key` and `restore` delete the
  admin token's digest (`platform/settings/admintoken`), so a binary made before keys refuses the
  store; `restore` never takes the backup's keys. Both API listeners use
  `torngat_pki::admin::api_server_config` (HTTP/1.1, no early data) and ask for a client
  certificate without requiring one (`AdminVerifier`: one certificate, a P-256 key, its possession
  proved by the handshake; no issuer, name or date is checked). `serve_tls` puts the fingerprint
  of the connection's certificate on each request (`ClientKey`), and the API's gate refuses a key
  not in a list read at most 1 s ago (`admin_keys::KeyCache`, a coalesced `Cached`: a flood of
  unknown keys costs one read per second) and confirms a listed key with a linearizable read: a
  removed key is refused from its next request; an added one is taken at once on the controller
  that wrote it, within 1 s elsewhere. `Authorization` is taken off every
  request, and read by the customers' program alone, on its network listener (`tokens.rs`, below). A store without readable keys
  is refused by `torngatd run`.
- Every request passes the API's gate (`auth::gate`, `crates/apiserver/src/auth.rs`) in three steps,
  before its handler and before its body is read (#554):
  1. *Limits and placement* (`admit`): whether the caller's address is held back, and where the
     request is served; the caller's key is not looked at.
  2. *Authentication* (`authenticate`): the key the connection proved gives a
     `torngat_iam::Principal`: an `AdminKey` (its name in the store and its fingerprint). A
     `User` is a person who signed in (`Person`, #557: of an organization or of the platform, by whose
     provider vouched for them): `auth/session.rs` makes one of the session in `Authorization`, and at
     the exchange `tokens.rs` one of a provider's token, checked with `crates/oidc` against the
     identity providers of the organization in the path. A `ServiceAccount` (#558) is a program:
     `auth/account.rs` makes one of the key that the connection proved, when it is no administrator's,
     by its record in the organization in the path. Only a gate that was given the keys to check a
     token with does any of this (`customers_router`): that of the customers' program's listeners on the network
     (`serve_customers_until`). Where that program has a web interface (`SignIns::web`,
     `crates/apiserver/src/web.rs`: the origins of its pages), there is one for browsers (`Listener::Browsers`), and there
     alone a session comes in a cookie, one name for each
     organization, only with the application's own `Origin`; a layer outside the gate answers a
     browser's preflight and lets those pages read the answers. A key and a bearer are nothing on it. A browser that can
     binds such a session to a key of its own (*A session tied to its browser*, under the web interface's pages). What one address can make it
     read for these credentials is bounded by two rules (`auth/bounds.rs`): a share of the places of such reads,
     past which it is told to come again (`503`), and a key that nobody recorded counts against the address
     once in a minute, and is held back alone after 120 refusals in it (`429`). A controller that does not lead looks at no session: `503`.
     Handlers read the principal; the raw key and the bearer are taken off the request.
  3. *Authorization* (`authorize`): what the route asks of its caller, declared with it in the
     table (`routes::Access`, an argument of `Routes::add`): a permission and where its scope is
     in the path, or any authenticated caller (`GET /v1/version`), or whoever is signed in
     (`SignedIn`; for reads alone): at all (`GET /v1/roles`), or to the organization in the path
     (`torngat_iam::belongs`: its own users through a provider that is not disabled, its
     service accounts, and in `system` the administrator's key; `GET /v1/orgs/{org}/whoami`, and its custom roles), or a person with a
     provider's token, for a session (`Exchange`: `POST /v1/orgs/{org}/sessions`), or whoever has a session
     about that one, a person to switch and a service account to impersonate (`Session`: `GET` and `DELETE /v1/orgs/{org}/sessions/current`, `POST /v1/orgs/{org}/sessions:switch` and `:impersonate`). A
     person, or a service account, calls the routes of an organization and of what is in it, and no other, so not `GET /v1/roles`. The gate
     reads what the decision needs (`load.rs`, below) and the evaluator (`torngat_iam::Evaluator`) decides; only
     an allow goes on, a denial is `403`, a read or an evaluation that fails `503`. Where a role binding or a deny
     rule has a condition that could change the answer, the program that judges it is asked in between (`conditions.rs`, below). Then the request is served here or sent to the leader. (A path that does
     not decode gives no scope and no decision: `400` where it is served, else sent on.)

  `crates/iam` holds the principal, the catalogue of permissions (`service.resource.verb`, no
  wildcard) and the evaluator, and does no I/O. The gate's evaluator is `Roles`: `decide` with the
  predefined catalogue and, for each decision, the custom roles read for it; it allows the
  administrator's key everything, which the gate refuses before it on the customers' side (below). A custom method that shares a
  path (`POST {node}:<method>`) has a permission of its own; a suffix the route lists is not part of the scope.

  **Roles** are in the same crate. A role is a named list of
  permissions; the roles there are (`Catalogue`: `viewer`, `editor`, `admin`, `auditor` on an
  organization, a folder or a project; `service-account-key-admin` on an organization, for people alone
  (`RoleName::check_on`, `check_to`); `platform.viewer`, `platform.admin` on the platform) are a
  value given to each decision, so that customers' own roles are more entries of it. A role
  binding (`api/src/iam.rs`; people say *grant*) gives one role to one user, group or service account on one node,
  and reaches everything below that node. As stored (`iam/<the node's path>/bindings/<id>`, `BindingRecord` in
  `crates/iam/src/grant.rs`) it has a format of its own, version 1, at most 1,536 bytes beside its condition, which has
  its own 8 KiB, so that the most there can be for one decision fit in one read; the types of the request and the answer are apart from it. `decide` is given the catalogue, the facts the gate read
  (the node, those above it up to the organization, their grants, the identity providers), who
  asks, the permission and the scope. It answers what allowed the request, for the log, or which
  roles would have, for the caller; or that it cannot decide, which is never an allow. A stored
  binding that is damaged, or names a role not known, gives nothing and is passed over (`damaged`
  names it for the log), as a binding only ever gives. The order is
  fixed: what refuses everyone (nothing for now), the organization's deny rules, the credential's own ceiling, the
  administrator's key, grants, else refused. The ceiling has one rule: `WITHHELD_FROM_ACCOUNTS`, what no service account
  has whatever its role: `iam.serviceAccountKeys.create` and `iam.serviceAccounts.trust`. So an account that is `admin` adds
  no key, makes no account trust another organization's, and gives `admin` to nobody, as it does not hold all of it. `may_give_role` says whether someone holds all of a role they want to
  give, `may_give_this` also whether what they hold only for a time can come back to them, and `standing` why a stored grant gives nothing.

  A **guest** is a person of one organization in another that lets them in, once both organizations' administrators agree
  (#559). `decide` is given those organizations as facts (`Facts::outside`: the uid, the providers, the suspension) and takes a
  person of one as somebody, for whom only a role binding counts that says their organization, with its uid, beside the
  provider. The role gives them what it gives anybody; docs/SECURITY-NOTES.md says what else holds. A role binding or a deny
  rule names people of another organization only while both agree. The API reads that, the other's state and its provider in one view
  (`agreed_with` in `crates/apiserver/src/external.rs`), and writes on the condition that the other's state key is as it was.

  They come by a **switch**, a session at the other organization made of the one that they have at their own
  (`POST /v1/orgs/{org}/sessions:switch`, `crates/apiserver/src/auth/switch.rs`), without the provider's token. It is stored by the code
  of the exchange, in places of its own, `iam/orgs/<at>/visits/<home>/sessions/<2>/<62>/<id>` with `.../visits/<home>/count`
  beside them, and names the session at home. Its token begins with `torngatv1.<home>.`, which tells the gate where to look.
  A decision about a guest reads six keys more, in the same view (`load/switched.rs`): their organization's state and suspension,
  the session at home, their provider, and what each organization says of the other. Any of them that is not as it was ends the
  switch. The first two of a write's conditions for it are the state and the session at home, as whoever changes the others
  puts the state again. With the tree of the folders it is 15 of the 16 keys that one read can have, and with two
  left free the largest create has 16 of 16 conditions. When what one says of the other changes, the switches from before go (`switch::clear`, after the write).

  A **service** of another organization comes as a service account of this one: `Account::acting_for` says which service acts as
  it. Its roles are the account's; it is somebody only while the other organization is in `Facts::outside`, whose suspension holds
  it too, and `belongs` never takes it for the organization's own. It comes by the same route as a guest, with its key instead of
  a session, and names the account there and the reference that its own organization has for that one. Its session is a switch
  without a session at home (`StoredSession::make_service`, `Impersonation`), an hour long, bound to the key: every request there
  is on a connection with that key and has the session as its bearer. `credential` in `auth.rs` takes the two together only for a
  bearer with a switch's form; an administrator's key is still judged first and alone. A decision about it reads seven keys more:
  its organization's state and suspension, what each organization says of the other, the record of its key, what its own organization
  says of it there (`outsideaccounts`), and the account there, whose `trusts` must have it (`says_so` in `trusts.rs`). With the tree of
  the folders that is all of the 16 keys that one read can have: one more needs a larger bound in the store, or a read of its
  own in one view with the first, as for the folders above. A write has one condition more than one of the organization's own,
  the state of the service's organization, which every change of the key, the account and what is allowed puts again. It has 32 sessions as one
  account at most, in the places of its organization's switches, and one more ends none.

  What each organization says of others (`crates/apiserver/src/external.rs`, `/v1/orgs/{org}/externalOrganizations`) is one record
  a side, `iam/orgs/<org>/outside/<other>` (`crates/iam/src/agreement.rs`), written by that organization alone: whether it lets
  the other's people in, and its own out. The two agree one way when one lets in and the other lets out. A read answers
  `agreed`, or `waiting` for all other cases, a name that nobody has among them, from the same reads each time: the other's state
  key and record. Every write puts the organization's own state key again, so the bounds are exact (32 let in, 1,024 let out to).

  In which other organizations a **service account** may act (`crates/apiserver/src/allowed.rs`,
  `/v1/orgs/{org}/serviceAccounts/{account}/externalOrganizations`) is one record for each,
  `iam/orgs/<org>/outsideaccounts/<account>/<other>` (`crates/iam/src/allowed.rs`), with the account's uid and a reference that the
  server makes: 16 random bytes, in the clear, as it is no secret. The other organization trusts the account with that reference (below),
  and each decision about a switch of the account reads it. Every write puts the organization's state key again, as every
  write of an account does, so there are 1,024 at most of all accounts together, and none for an account that is gone. An account's
  delete takes them with it: up to 8 in its own write, as a transaction has 16 operations; more are deleted before it, 15 in a write
  (`end_most`), and the account last.

  Which accounts of others one **trusts**, to act as it, is in its own record (`crates/apiserver/src/trusts.rs`,
  `/v1/orgs/{org}/serviceAccounts/{account}/trusts/{other}/{trusted}`): `trusts` of `AccountRecord` (`crates/iam/src/account.rs`), 4 at
  most and left out when there is none, each with both names, both uids and the reference. The server looks the uids up, and makes one
  only while both organizations agree and the other one allows its account here with that reference; the write is on the other's state
  key too. Each decision about a switch reads it again.

  A **deny rule** (`api/src/deny.rs`, `crates/iam/src/deny.rs`; #560) says what an organization's callers may not do in it, whatever their roles give. It is on the organization or
  on one of its projects and reaches all that is below; it names up to 4 principals (all, every user, every service
  account, or one user, group or account), up to 4 it lets through, and up to 16 permissions, or the set `changes` (each
  that is not a `get` or a `list`, but for `iam.denyRules.delete`, as no rule denies what repairs the rules, nor the list of the suspensions). An
  organization has 32 at most. As stored (`DenyRuleRecord`, version 1, at most 8 KiB)
  it is read whole or not at all. `decide` is given every rule of the organization (`Facts::rules`): it keeps those on
  the nodes of the chain that are about the caller, once for all the permissions of a request. One that cannot be read is
  an error for every caller of the organization, unlike a damaged role binding, which gives nothing. A caller whom a grant
  would have allowed is told the rules by name; any other gets the refusal they would get without them. No rule is about
  an administrator's key. They are stored at `iam/orgs/<org>/denyrules/<name>`, and the gate (`load.rs`) reads them for a
  user in an organization with the rest, in one view; not for a permission that no rule can deny. A refusal names up to four
  (`PermissionDenied::decided_by`, reason `DENIED_BY_RULE`); rules that cannot be read are `503`, reason
  `DENY_RULES_UNREADABLE`.

  Rules are made, listed, read and deleted at `/v1/orgs/{org}/denyRules` (`crates/apiserver/src/deny_rules.rs`), those on a
  project too: a permission on the project alone does not do. None is changed. The server puts the uid of the node, of each
  provider and of each service account in what is stored. Every write is made on the revision of the organization's state key, read before the rules, and puts
  that key again as it is: so the bound of 32 is exact, and what was decided before is decided again. An identity provider that a
  rule is about is not deleted (`none_names`), nor is a service account (`none_names_account`); one that only an exception
  names is. The rules on a project that is deleted stay, as
  `node_gone`, and hold nothing.

  The **role bindings of an organization and of a project** (`crates/apiserver/src/role_bindings.rs`) are
  created, listed, read and deleted at `/v1/orgs/{org}/roleBindings` and
  `/v1/orgs/{org}/projects/{project}/roleBindings`; the platform's have no route yet. None is changed. A create
  names the identity provider, or the service account with its owner, and the server sets its uid. It
  asks two things of its caller, in one decision: `iam.roleBindings.create`, and that they hold every
  permission of the role there (`Authorized::giving`). Each write is made on the revision of the node's state key, read before the
  node's role bindings and the organization's providers, and puts that key again; a create also
  on the revision of the provider or the account, read in the same view. Only the accounts that are named are
  read, by key, as all that there can be would not fit in one read; for an answer's `status`, a policy's too, after the
  role bindings. An account is the organization's own (a project's cannot be recorded yet), and can be disabled; the role binding of one that was deleted stays, with the reason
  `account_gone`, until it is removed. So the bound of 256, the refusal of a second one that gives the
  same, and that of removing the last `admin` of an organization hold when requests come at once. The last `admin` goes only while
  the organization's super admin opens (`super_admin::opens`): the account and its code, as read, are then among the
  conditions of the write. One is removed while its project is `deleting`
  too, and the delete goes on after it.

  **Access for a time** (#557; `api/src/access.rs`, `crates/iam/src/access.rs`) has the routes of its eligibilities
  and of its requests. An eligibility (`iam/orgs/<org>/eligible/<uid>`) says who may ask for which role, where and
  for how long at most, and who may approve it, who needs no role for that. A request (`iam/orgs/<org>/requests/<uid>`,
  one of the platform's support `iam/orgs/<org>/supportrequests/<uid>`)
  keeps what was asked, what was approved and how it ended. Neither gives anything: an approval makes an ordinary role
  binding for the person, of the origin `approval`, that names the request and ends at a time by its condition
  (`Formula::until`). `decide` treats it as any other with a condition. For giving to others it counts too, which no other with a
  condition does (`Counts`): but what is held by it alone is not given where it can come back to its holder. `Reach` says that, from who
  asks and whom the request names, and is a part of what the request gives (`Gives`). An eligibility and a request
  can be on the organization, on a folder or on a project of it (#559); what the platform's support asks for on a folder is refused.

  Eligibilities are made, listed, read and deleted at `/v1/orgs/{org}/eligibilities` (`crates/apiserver/src/eligibilities.rs`),
  those on a folder and on a project too. A create asks that its caller hold all of the role in its place: for a folder or a project, with
  `Authorized::giving_in`, which decides on it beside the organization. It asks for `iam.roleBindings.create` there too, so
  that a deny rule about giving roles holds it. The writes are made as those of deny rules
  are. Both reads let in whoever belongs to the organization, and guests, and ask for `iam.eligibilities.list` or `.get` themselves
  (`Authorized::lacks`): without it, a caller gets those that name them, and a guest `403`. A list is then read on until the page is
  full, so that its token is of one that was shown. The answer's status judges
  each of those named as a role binding's status does (`Given::status_on`).

  Requests are at `/v1/orgs/{org}/accessRequests` (`crates/apiserver/src/access_requests.rs`): asked for, listed, read, and answered
  or ended with `:approve`, `:deny`, `:cancel` and `:revoke`. The gate asks no permission for those that write (`Access::Named`, in `routes.rs`: whom a record names), and refuses
  the methods that their route does not list as past a suspension while the organization is suspended; the handler finds the caller in the
  eligibility, or asks for `iam.accessRequests.cancel` or `.revoke`. The state of a request is computed when it is read
  (`AccessRequestRecord::over`): nothing writes that its time is over. The lists of both read on with `pages::picked`. What the
  customer is answered is `AccessRequestView`, which leaves out which administrator's key did something.

  Whether what is asked for, or approved, is in the folder that an eligibility or a request is on, only the tree says: a
  record's `lets` and `is_within` compare names alone. `place` reads the state key, the record of a project and the tree in one read
  (`load::folders::placed`), and the write rests on the state key and, below a folder, on the tree as it was read: a move of the
  place puts the first again and a move of a folder above it writes the second. An approval asks both, that its place is in the one
  that was asked for and in the eligibility's, so what was moved out since is not approved. A move asks nothing of an access that
  runs: its role binding is on its node and goes along with it. The delete of a folder looks at none of these, as that of a project:
  the role bindings on it are cleared, and an eligibility or a request names the uid of the folder that is gone.

  `:approve` (`crates/apiserver/src/access_requests/approve.rs`) is the one write that makes a role binding without a permission of its
  caller. In one write, on the organization's state key, the request's revision and, for a folder or a project, that of its state key and
  what says where it is (`Place::stays`), it stores
  the role binding (`Origin::Approval`, for the person who asked, with the condition `Formula::until`) and what was approved in the
  request, and removes up to four role bindings of approvals there that ran out. The role binding is judged before
  as any other is (`Given::status`, `Given::takes`). `:deny`, `:cancel` and `:revoke` are one function (`end_in`); `:revoke` removes the role
  binding too. The plain delete of such a role binding marks its request (`without_its_binding`), and works when the request is gone or cannot
  be read.

  **The platform's support** asks on the operators' API, `/v1/platform/organizations/{org}/accessRequests`
  (`crates/apiserver/src/platform/access_requests.rs`; #552): asked for, listed, read, and ended with `:cancel` and `:revoke`, by the same
  functions (`one_more`, `end_in`), whose side says which requests they reach. That side reads its own kind alone, and answers
  `SupportRequest`: the key that asked, and of the organization's people only that they answered. The customers' list has both kinds, merged
  by id (`pages::merged`). `:approve` and `:deny` of one ask for `iam.accessRequests.approveSupport` in the place of an eligibility
  (`is_to_answer`), and the approver has to hold what is given, as whoever makes a role binding does. The role binding is for
  `platform_support`, whichever key asked. The operators' program writes these requests, so what one says it gave is not used: `end_in` and
  the approval find its role binding by the request's id (`of_request`), and `:revoke` ends that also when the request says otherwise or is
  gone.

  The **first administrator of an organization** is named by its super admin, which comes before its first identity
  provider: a provider is recorded only while that account opens (`super_admin::comes_first`, #557), on the condition that
  no code was made since. **One more administrator, for an organization that lost its own**, is named by that account too, once the
  operator recovered it (`:recoverSuperAdmin`, `crates/apiserver/src/platform/super_admin_codes.rs`): the operators' API names nobody
  in an organization, and its caller may write no provider and no role binding there (`PLATFORM_WRITES`).

  `GET .../policy` answers all that counts on an organization, a folder or a project in one list: its own role
  bindings and, for who may list them there, those of each node above it, each with the node it is on.
  Otherwise `inherited_hidden` is `true`. Its etag is of the node's state key, so it changes with the node's
  own role bindings and not with those above.

  **Why a principal has a permission, or does not** (#560) is said by `explain` (`crates/iam/src/decide/explain.rs`),
  for the access troubleshooter, `POST /v1/orgs/{org}/policy:troubleshoot` (`crates/apiserver/src/troubleshoot.rs`,
  `api/src/troubleshoot.rs`; permission `iam.policyTroubleshooter.get` on the organization, of `auditor` and `admin`). It is given
  the outcome of `decide` and never decides: it lists each role binding and each deny rule about the principal with what
  it does, and is an error when the list does not account for the outcome. The handler finds the principal in the organization of the
  path by one read of its provider, account or local user (the platform's support has no record), and then makes the decision that the gate would make for them: `Loads::read`,
  `auth::with_bound_roles` and `conditions::judge` are the gate's own. So one call costs two decisions, the asker's and the one asked
  about, in the ordinary turns; it has no bound of its own. It is a read (`Group::Reads`) with a `POST` for its body. A record that
  cannot be read is told as `undecided`, but that of the principal itself, which is refused, as it says who they are; a list
  that does not account for the outcome is a `500`. A permission is explained only on a kind of place that a
  request asks it on (`routes::asked_on`, made from the route table and from the few that a handler asks past its route). A provider
  without a `groups_claim` says nobody's groups, so its people are decided as such, whatever the question says.

  The **limits of an organization** (`crates/apiserver/src/constraints.rs`, #561) are one record,
  `iam/orgs/<org>/constraints` (`api/src/constraints.rs`, version 1), read and replaced whole at
  `/v1/orgs/{org}/constraints`; no record is no limit. Each kind made in a project says what it asks that a
  limit may be on (`Asks`), all of it at its create and what rises at a change. `creates::make` and
  `put_held` check that on every attempt and write on the condition that the record is as read, or still
  absent: when only that fails they read and check again. The gate does not read the record, and a change of
  it leaves the organization's state key as it is. What the controllers write is not asked.

  **Custom constraints** (#561): formulas in CEL that an organization's administrator writes, each true for
  an object of one kind to be made or changed. `api/src/custom_constraint.rs` has the limit, its bounds and the plain scan
  of a formula before any parser, and `api/src/custom_constraint/views.rs` the fields that a formula reads, a numbered view
  for each kind (`limit/instance/1`). The program that runs the formulas knows the fields and their types from
  `formulas/views/*.json`, which a test of `api/` makes from the types and compares.
  An organization's are one record, `iam/orgs/<org>/customlimits` (`api/src/custom_constraint/record.rs`, version 1): the
  text of each formula, and what its check found. `/v1/orgs/{org}/constraints/custom` makes, changes and deletes them one
  by one (`crates/apiserver/src/custom_constraints.rs`), each write on the condition that the record is as read. A new or
  changed formula is checked by the program first, outside the write's retries: without its answer nothing is stored
  (`503`). A change replaces the limit in one write. Deleting asks nothing of the program. A record that cannot be read
  answers `503` to all of it, and is deleted whole at the collection's own `DELETE`.
  `POST /v1/orgs/{org}/constraints/custom:test` tries a formula on one object, given or existing, and stores nothing
  (`crates/apiserver/src/custom_constraints/trial.rs`).
  Each create and change of an instance, a volume, an image or a network asks them where it asks the fixed limits
  (`constraints::held`), of the object as it would be stored (`crates/apiserver/src/custom_constraints/judge.rs`). Only a
  clear `true` passes: a formula that is false is `400 CONSTRAINT_VIOLATED`, told with the fixed limits that the request
  is over; one without an answer is `400 CONSTRAINT_FAILED`; no program, or no time left for the formula, is `503`. A change is asked about by the limits
  that read a field it changes, by the fields that the check found or by the formula's own words, and by those that
  read nothing of the object, which the list of the check alone says. A stop and a delete ask nothing,
  nor does a kind without a limit: that is one read more. A limit that another version of the program checked is
  checked again in the same request, until it is saved again.
  The write is on the condition that the record is as read, or still absent; and when a formula reads the project's
  tags, that the organization's state key is, which every write of a tag puts again. The largest create has 14 of a
  transaction's 16 conditions with that, two of them left free.
  `crates/apiserver/src/formulas.rs` is what the API holds of the program: one organization has at most two requests
  with it at once. The customers' program alone can reach it, so the platform's own organization, the only one that
  the operators' side makes anything in, has no custom constraints; if its record had one, what that is on would be refused.
  `crates/formula-client` is how the API asks that program: over a local socket, version 1 of a protocol of ours
  (four bytes of length, a JSON body of at most 192 KiB), at most four requests at once and 250 ms for each. One that
  was sent is followed to its end also when its caller is gone. Whatever is not an answer in the protocol fails every
  formula of the request, and only a clear `true` passes.

  `formulas/` is that program, `torngat-formulas`: Go, with Google's `cel-go` and all its modules in `formulas/vendor/`,
  built static and without cgo. It does the same five steps for a check and before a first run: the parser with its
  own bounds, a walk that refuses what is not in our part of the language (`internal/formula/language.go`), the check
  of types against the view, a look at the types it gave, and the making of the program to run, which it keeps by view
  and text (2,048 of them) when the request says so: not for a formula that is only tried. A run has a cost limit and 50 ms, a request 200 ms, and four requests run at once. It
  runs on a controller and a standby controller ([the formula program](#the-formula-program)); the check of a custom constraint asks it, and each create or change that one is on.
  `formulas/README.md` has the rules for its tests and for another version of the library.

  The same program judges the **conditions** of role bindings and deny rules (below) when it is started with the word
  `conditions`: it then serves one view, `condition/1` (`formulas/conditions/views/`, made from
  `crates/formula-client/src/condition.rs`), takes 96 formulas in a request instead of 8 (a decision that needs more asks again), and answers no limit. The view
  has `resource.tags` and `request.time`. `resource` is the organization or the project that is asked about, and its tags
  are its own and those that it inherits; another meaning of either is another view. Its part of the language is a list of its own
  (`ofConditions`), shorter than that of the limits: no arithmetic, no function on texts or lists, no loop. A tag is asked for by its exact key and compared with exact values only
  (`has(resource.tags.env)`, `'env' in resource.tags`, `==`, `!=` and `in ['a', 'b']`; `resource.tags['cost-center']` for a
  key with a hyphen), and the check answers which keys and values those are. A time is compared with another, or with one
  that is written (`timestamp('2027-03-01T00:00:00Z')`); there are no durations. The API gives the time: the program never
  reads a clock for it. In the client that is `Formulas::for_conditions`, `check_conditions` (32 formulas at most, as its answer repeats the values) and `evaluate_conditions`. It
  has a unit of its own on a node ([the formula program](#the-formula-program)).

  The API asks it in **one place**, `judge` in `crates/apiserver/src/conditions.rs`, which makes every decision on a caller:
  1. It asks the evaluator. When that decides, no formula is asked: nearly every request ends here.
  2. When a condition without an answer keeps it open (`NoAnswer`), `formulas_asked` names the formulas that could make
     the difference, those of the rules on what the caller gives to others too, each with where it is stored. The
     decision takes a place to wait in and gives back the one that it read in; with none free nothing is asked.
  3. The tags of the node are put under the names that these formulas have for them, found by the uids in their records.
  4. Those of the organization's role bindings and those of its deny rules are asked at the same time, in a request
     each. Then the evaluator is asked again; only while it is still open are those of the role bindings on the
     folders asked, from the top one down, and those on the project last: each folder and the project in a request of
     its own, one after the other, and none once it is decided.
  5. What the program says goes into `Facts::answers`, and the evaluator decides with it. A formula without an answer
     is not there.

  All of it has 500 ms (`DECIDED_WITHIN` in `formulas.rs`), with one time of day. `formulas.rs` also has the bounds, each
  with its number, in the order that a decision passes them: 64 decisions wait at once, 16 of one organization, and two requests of
  one organization are with the program, one of them for its projects and folders. An answer is true, false, or that the formula needs a tag
  that the node does not have, which gives nothing and does refuse. Without one the request is answered `503`, reason
  `CONDITION_UNANSWERED`. A write does not rest on such a decision for more than 5 s: `Authorized` makes it again before
  the commit (`ANSWERS_HOLD` in `auth/proof.rs`).

  `GET /v1/roles` and `GET /v1/roles/{role}` (`crates/apiserver/src/roles.rs`) answer the predefined roles from
  the catalogue, the same for every caller, on the operators' side; nothing is read. An organization reads its own at
  `/v1/orgs/{org}/roles`.

  An organization's **service accounts** (`crates/apiserver/src/service_accounts.rs`, #558) are made, listed, read,
  disabled and deleted at `/v1/orgs/{org}/serviceAccounts`, and their keys added and removed under
  `.../{account}/keys`. The gate of the customers' network listener takes a recorded key (`customers_router`), and no other. A key is recorded by the fingerprint of its public half alone. Stored in `iam`, each value
  with its version (`crates/iam/src/account.rs`): the account (`orgs/<org>/serviceaccounts/<name>`), each key under
  its fingerprint (`orgs/<org>/accountkeys/<fingerprint>`, its 64 hex digits in two halves:
  whose it is, by the uid of the account and of the organization (`organization_uid`), its end, whether the
  account is disabled, and the addresses that it works from), and how many there are (`orgs/<org>/accountkeycount`).
  Those addresses (`usable_from`, up to 16 ranges) are compared with the connection's own, which each listener puts on its
  requests (`auth::Peer`), when the key is checked: outside them it is a key that nobody has. No header is asked. A service of
  another organization that acts as the account is held by them too, beside those of its own account (`work_from` in
  `load/switched.rs`).
  Every write is one transaction on the organization's state key, active, and puts it again; a key's record is
  written only with its account's. So the limits are exact: 256 accounts and 2,048 keys an organization, 2 keys an
  account, ended ones among them. An account whose record cannot be read is listed as `unreadable`, and takes no
  change but its delete, which finds its keys by its name in their records. A `DELETE` of an account or of a key takes
  the account's etag. The delete of an organization removes all of it.

  A **custom role** (`crates/iam/src/custom.rs`) is made by an organization, or by the platform's
  operators, for itself (no route makes one of the platform's yet). It is told from a predefined role by its owner, a
  field beside the name in a grant (`role_owner`, with the role's uid), as the two can have the
  same name. A catalogue is the predefined roles, shared, and beside them the custom ones of the one
  owner the request is about, decoded from their records (`iam/orgs/<org>/roles/<name>`,
  `iam/platform/roles/<name>`): made for one decision (`Evaluator::with_stored`) and dropped with it. A
  grant of one is written on the revision of the role's record too, and has its uid. Whoever writes a role
  puts its owner's state key again. `Permission::class` says which permissions a custom role may hold.

  An organization's are made, listed, read, changed and deleted at `/v1/orgs/{org}/roles`
  (`crates/apiserver/src/custom_roles.rs`): written with `iam.roles.create`, `update` and `delete`, read by
  everyone who belongs to the organization. The two reads also answer the predefined roles that can be
  given there, which have no `owner`. A release can add a predefined role under a name in use: read by that
  name it is the organization's own role, and the predefined one is in the list. A create, and a change that
  adds permissions, also ask in the same decision that the caller holds each of those on the organization
  (`Gives::Permissions`). Each write is made on the revision of the organization's state key, read before
  its roles, so the bound of 64 is exact. A
  delete looks first for role bindings in the organization that give the role, and is refused while there is one.

  A **tag** (`api/src/tag.rs`, `crates/iam/src/tag.rs`) is a key and one of its values (`env`, `prod`), for
  rules to read: defined on an organization, attached to it or to a project, which has the
  organization's tags too and its own value first (`Facts::tags`). It is not a label, which no decision
  reads. `NodeFacts.tags` is filled for a user's decisions, and the time (`Facts.now`) for none (`None`). Nothing here
  decides on either by itself: a condition does.

  A **condition** (`crates/iam/src/condition.rs`) is a formula (CEL) on a role binding, which gives its role only when it is
  true, for the tags of the node asked about and the time. `crates/iam` runs none. `formulas_asked` names those that could make the
  difference for a question, each once, and none when a binding without a condition allows; whoever decides
  has them answered and gives `decide` the answers (`Facts::answers`: true, false, or not there). A binding whose
  formula has no answer does not allow, and nothing is decided when it could have. `standing` does not judge a
  condition; `may_give` and `is_last_administrator` leave such bindings out. As stored it is an optional field of the
  binding's record, version 1, with a title, the formula and the uids of the tags that it names. A node has room for 32
  and for 16 KiB of them (`room_for`). A deny rule can have a condition of the same form, in its record and within its
  8 KiB. It refuses unless the formula is false: with no answer nothing is decided. A rule without a condition refuses
  whatever the others say. `formulas_asked` names the formulas of both. Every answer that has the binding or the rule shows
  it as `spec.condition` (`api/src/condition.rs`).

  A request for a role binding or a deny rule can ask for a condition, as a title and a formula (`crates/apiserver/src/conditions/save.rs`).
  The formula program checks the formula once, before the write is tried, and names the tags in it; without its answer
  nothing is stored (`503`). Each try of the write then looks those names up in the organization's tag keys and stores the uids that they
  have. The checks have one turn of an organization's two, the one that its projects share, so that they leave one for its
  decisions. The platform's side has no program for conditions, so there is none on its own organizations.

  Tag keys are made, listed, read and deleted at `/v1/orgs/{org}/tagKeys` (`crates/apiserver/src/tags.rs`), with
  `iam.tagKeys.create`, `list` and `delete` asked on the organization; a value is added to a key at
  `.../tagKeys/{key}/values` and deleted at `.../values/{value}`. A key and its values are one record
  (`iam/orgs/<org>/tag-keys/<name>`), so the etag is the key's and changes with its values. Each write is made on the
  revisions of the record and of the organization's state key, read before it, and puts that key again: the bounds of
  16 keys and of 16 values a key are exact. A node's tags are one record beside its role bindings
  (`iam/orgs/<org>/tags`, `iam/orgs/<org>/projects/<project>/tags`). A delete of a key or a value looks through them
  first, in the turn that it shares with the deletes of providers and custom roles, and is refused while one has it.
  It reads all the role bindings of the organization's projects on the way, as they are under the same prefix, and starts
  again when the state key moved meanwhile, ten times at most, then `409 ABORTED`. So it is while the condition of a deny
  rule or of a role binding names the key or the value (`none_reads`), which is a second pass over the role bindings.
  What stores a condition therefore puts the organization's state key again, for a role binding on a project too.

  A project is not deleted while a deny rule on it or on its organization reads a tag of its own (`kept_by_a_rule` in
  `tenancy/delete.rs`). The mark is made on the organization's state key too, as read before the tags and the rules, so
  what is written before the mark is seen. A rule made after the mark does not stop that delete; one that was cut and is
  sent again looks again, and puts the project back.

  A tag is attached, listed and taken off at `/v1/orgs/{org}/tagBindings` and
  `/v1/orgs/{org}/projects/{project}/tagBindings` (`crates/apiserver/src/tag_bindings.rs`). `GET` answers the tags that
  count on the node, inherited ones too, each with the node it is on. `POST {key, value}` takes the place of another
  value of the key. `iam.tagBindings.create` and `delete` are asked on the organization, for a project's tags too.
  `DELETE .../tagBindings/{key}` takes off one, `?key_uid=<uid>` one whose key is gone or cannot be read, and
  `?all=true` all of them, for the organization's super admin alone (in `system`, the administrator's key); any other
  query is refused. Each write is made on the
  revisions of the organization's state key, which it puts again, of the project's and of the node's tags. The key's
  record needs no condition: its writers put the organization's state key, which is read first.

  A **session** (#558) is what a person who signed in sends in place of their
  provider's token, which they exchange for it at each sign-in; it ends the organization's
  `cli_session_seconds` after that token's issue, or, of the web interface (`client: web`), its `web_session_seconds` after
  it. One that is not of
  the web interface has a second time, `vouched_until`, the end of the provider's token: past it the gate takes the
  session no more until it is renewed, but to end it. A renewal is a request to the exchange with a new token of the same person and the
  session's own text; it moves that second time and takes the new groups, writes over the one record on the condition that it is as
  read, and changes neither the session's end, id or secret nor the count. The clean-up and the counts go by the end. A
  sign-in is told from a renewal by a secret: the `nonce` that the client asked the provider with is made of its SHA-256
  (`PROGRAM_NONCE_PREFIX`), and a token that a refresh gave has no such secret to go with it. A switch is made to end no later than the
  session at home lets its person in at that moment, and is not renewed. The gate
  takes a provider's token at the exchange alone, and a session everywhere else
  (`crates/apiserver/src/auth/session.rs`): it reads the session's record with its organization's
  state, 64 such reads at once and 8 for one address, and compares the secret before anything is read for a decision. The
  decision then reads the provider's record, whose `metadata.generation` must be the one in the
  session, so any change of a provider's settings ends its sessions, and undoing it brings none back.
  The session's record is a condition of the request's first write.
  `GET` and `DELETE /v1/orgs/{org}/sessions/current` show and end the caller's own. Its token is in
  `crates/pki/src/session.rs`, beside the join token; its record (the person, their provider and the
  generation of its record, the end; never the secret) in `crates/iam/src/session.rs`, at
  `iam/orgs/<org>/sessions/<2>/<62>/<id>`, the 64 digits being a hash that is the same for all the
  sessions of one person, and an operator's at `iam/platform/sessions/...`. `sessioncount` beside
  `sessions` says how many there are. `api/src/session.rs` is what a client sends for one, and is
  answered, at `POST /v1/orgs/{org}/sessions`. That route is the exchange (`crates/apiserver/src/auth/exchange.rs`):
  the gate checks the provider's token as any person's, and the handler reads, in one view, the organization's state, the
  provider's record, the count and the person's sessions, and writes the session and the count on the condition that the
  first three are as read, or tries again, five times. A person's ninth session ends their oldest, and one of the
  web interface the oldest of that kind. Sessions that ended
  are removed by later exchanges, with no work in the background. A count that is missing or damaged is made from the
  sessions, a page at a time, while nobody can add or remove one. A restore brings back neither sessions nor counts, and a
  recovery deletes them (`drop_sessions` in `crates/torngatd/src/recover.rs`).

  **What is asked on** (`On` in `crates/apiserver/src/auth.rs`), and each node of the path that a decision reads, is a
  `Node`: the platform, an organization, a folder or a project. A resource is in a `Scope`, which a folder is not: what
  serves a resource takes its scope from the node (`Resolved::scope`, `Authorized::scope_there`), and so do what
  reads a suspension and the delete of an organization or a project. A route is about what its path names, with one exception: where
  its query takes a `parent` (`Route::takes_a_parent`: the create and the list of folders and of projects), the permission is asked on
  the folder that this names, so the gate reads that one parameter, strictly, before the decision
  (`the_routes_that_take_a_parent_known_answer`).

  **What a decision reads** (`crates/apiserver/src/load.rs`) is one `Store.ReadSet` for the request,
  and nothing of it is kept for another: for the administrator's key the state keys of the
  organization and the project in the path; for a user also the role
  bindings on each and its tags, the organization's identity providers, custom roles and deny rules and the project's record, or the
  platform's state key, bindings, providers and custom roles. A state, record, provider or record of tags that cannot be read
  refuses (`503`), and so do more than 64 custom roles or 32 deny rules. The stop of an identity provider (`:disable`) alone passes over the damaged record of another provider than
  the caller's own (`On::Stop`, `Plan::stops_a_provider`). Below the root,
  that is so only for a user who belongs to it: anyone else is refused `403` whatever is there. At
  most 32 run at once in one program for users and 32 for the administrator's keys, each with 3 s
  from the wait for its turn on. The set has in it the key that the caller's check rested on (for an
  administrator's key, the list of them; a person's provider is among those of the organization, and is read once); when that is at another revision, the caller is checked
  again first. For the administrator's key on the platform the gate reads nothing.

  **The folders above** (`crates/apiserver/src/load/folders.rs`, #559) are in one record for each organization that
  has any, its tree (`tenancy/orgs/<org>/tree`; `FolderTree` in `crates/iam/src/tree.rs`, format version 1): each
  folder's parent and uid, at most 256 folders, four deep. The set of a user who asks
  about a project or a folder has the tree in it. It is looked at only when the project's record names a folder, or a
  folder is asked about: then a **second** `Store.ReadSet` has the states and the role bindings of the folders above,
  and again the state keys, the tree and the caller's records of the first. Both are one view when each of these is at
  the revision it had in the first, since every writer of what a decision reads puts a state key again
  (`every_writer_of_what_a_decision_reads_moves_a_state_key`), but for a stop of a provider sent again, which changes
  nothing that is read. Else both are made again, three times within the 3 s,
  then `503`. A tree that cannot be read, or that does not have the folder, and a folder whose state is not the tree's
  refuse with `503` too. The folders go into the chain between the organization and the project, so their state keys
  are conditions of the request's write; the tree is none, as a move puts the state key of what it moves again. The
  second read has places of its own, 16 in one program, asked for while the first's is held. The administrator's key
  and the super admin need no role binding: one read, without the tree. The policy of a project or a folder reads
  the folders above it for them, and is refused with `503` where it cannot.
  The handler gets an `Authorized`: the caller, and the nodes of the path with their state and the
  revision (or absence) of each state key. A create takes the project it writes in from there
  (`within`) and so reads it once, a list its scope (`there`: `404` when the project is not there),
  and a permission that only the body shows to be needed is asked with `also`: today
  `platform.nodes.makeController`, when a change of a node gives it `controller` or
  `standby-controller`, which is the administrator key's alone. The same is asked (`asking`, which decides the
  request again with it) before the update of a node that has the role `controller` already makes the
  controller's record that is missing: no conditions of an earlier commit stand for it, so that write has its own.

  **What a write proves** (`crates/apiserver/src/auth/proof.rs`). A handler writes with its `Authorized`
  (`put`, `delete`, `transact`, and as the `Kv` that `crates/seam` and `crates/members` write with), not with
  the store's handle. It adds to the first commit one condition for each state key the decision read, at its
  revision or absent, and one for what the caller's check rested on: seven at most, of the store's 16
  (`the_largest_create_leaves_room_for_a_quota` counts the largest create with them). When one of these
  fails nothing is written, and the request is decided again from the check of its caller on: refused, or
  written on what was read then; `ABORTED` when the name has another object by then, and after 10 decisions in
  all. A create needs its project active, a change only not being deleted, a delete of what is in a project
  neither. A node of which only the identity is left has no record to mark: the first commit of its removal
  is the delete of the absent record, which writes nothing but takes the proof. What the request writes
  after its first commit (`finishing`) is not proved, so that a role taken away in between leaves nothing
  half done. So whoever changes what a decision reads (a role binding, a provider, a project's record) puts
  the state key of that place again in the same transaction. A renewal token, the
  level's hold, the renewal of a member and the end of the wait for one, which the controller program writes
  (`Node.RenewalToken`, `Level.Hold`, `Members.Renew`, `Members.EndWait`), are asked with these conditions
  (`Authorized::operate`, `torngat_seam::Proof`): the operation adds them to
  its write, and when one fails it answers `ProofMoved`, nothing written, and the request is decided again as
  above. The end of a wait that clears the node's report time writes twice, each time with them: moved in
  between, the time is cleared and there is no mark, and the same request finishes it. Each key must be on
  the caller's read list. An answer that writes nothing does not look at the proof: a hold already
  as asked, a refusal. The four operations that make a member record follow its node's
  roles and address are given these conditions only when the update of the node changed nothing,
  and then the first write alone, which is one of them (`Authorized::operate_in_turn`) or the node's own address
  set back: else they follow the update's proved commit. A controller's record that the update did not give the
  role for always has them. The end of a project (`Project.End`) and of a node's removal
  (`Node.Remove`) take none for good: each ends what a proved commit began, the project's mark, and the
  node's, decommissioned, or the delete of its absent record where only the identity is left. A change
  of the list of administrator keys is made on the revision at which the caller's key was still on it. A
  delete of a project or an organization that goes on from the mark of an earlier one is decided at the gate
  only: it does what that mark decided, and the mark was proved.
- Every route is on a side of the API, the customers' or the operators' (`Side` and `sides_of`,
  `crates/apiserver/src/routes.rs`; #571), which its path says: `/v1/platform/...`, `/v1/version` and `/v1/roles` are the operators' alone;
  `/v1/orgs/{org}` with what is below it is on both. The
  organization in a request's path says which side has it (#553; `Side::of_organization`, applied by the gate): the
  operators' the platform's own, `system`, and the customers' every other. On the customers' side `system` is a name
  that is not there; on the operators' side any other name is an unknown path. An administrator's key is refused on the customers' side
  (`403`, `ADMIN_KEY_REFUSED`; Q839), so it does nothing in a customer's organization. There its holder is the platform's support
  (`Principal::Support`; #552), who has what a role binding for `platform_support` gives; only an approval makes one.
  The handlers of the operators' routes are in `crates/apiserver/src/platform/`, a file for each kind of
  object, and no customers' route has one from there (`an_operators_handler_is_in_platform`). `routes::all` makes the
  router of both sides or of one. Each side's router is served on listeners of its own: the customers' in a program of
  its own ([below](#the-customers-program)), the operators' in theirs ([below](#the-operators-program); #571).
- An authenticated request that is served here takes a place, or is answered `429` at once
  (`crates/apiserver/src/places.rs`): 320 in all for the customers' side, of which 64 are kept for a loopback listener and for callers that run the platform,
  both of which that side has no more (Q839), so 256 for its callers, and at most 128 for
  one of them; the operators' side has 128 of its own, 32 for its loopback listener and 16 for
  administrator keys, and at most 64 for one key. The gate takes it after the key matched and before the
  permission; it is given back once the system took the last byte of the answer or the connection ended, and not before
  the task that finishes the request's work ends. The version takes none. A connection is reset once
  whatever is written to it, an answer without a place too, has waited 30 s for its client (`sending.rs`), the `101`
  that opens a console too; once that is taken the console's own time counts. The system takes little ahead of the client
  on these connections (`TCP_NOTSENT_LOWAT`), so a client that reads slowly shows and is not cut. One that closes its own
  side before its answer is written loses the rest.
  Such a request's body has 30 s, an image part's 30 s without a byte (`body_time.rs`), then `408`.
- The API answers on every voting controller, and on a controller that is a learner while it is promoted (it runs
  the controller's services before it votes; it does not lead, so it answers as any controller that does not lead). Every route is registered with its group
  (`crates/apiserver/src/routes.rs`: resource writes and reads, operations, console, upload, nodes
  and members, security settings and tokens, backup, version), and the group says where it is
  served. In this version every route but `GET /v1/version` is served by the leader. On a
  controller that does not lead, the gate first makes sure its copy follows the leader
  closely (`Current::catch_up`: a read index of the leader asked less than 3 s ago and applied,
  or one asked now, each request answered within 3 s); a member that cannot catch up (cut off
  from the leader, no leader known) answers every request `503` with `Retry-After: 1`, the version
  and callers without a certificate included, and counts no refusal. A member that knows no
  leader answers so at once, however fresh its copy, on every route that does not accept a
  slightly-old read: every route in this version (Q121; the gate follows the route's read rule,
  `Route::copy_read` and `routes::wants_on`, through `Follow::under` in
  `crates/members/src/leader.rs`, which 7d's node streams use too). Then it checks the caller's
  key against its own copy of the keys (`KeyCache::held_here`, `Store::local_get`, refusals from
  a copy read at most 1 s ago) only for a request it sends on or the version
  (`auth::key_check`; anything else served off the leader needs the current check), refuses any
  other caller `401`, then answers the administrator `307` to the same path and query at the
  leader's API (the IP address of its member record at the port of the side asked, 8443 for the
  customers' and 8444 for the operators' (#571),
  `torngat_members::leader::Leader`), before the request's body is read, or `503` with
  `Retry-After: 1` when it has not applied the keys yet; then it reads and
  drops the body within bounds, so that a client still sending it gets the answer (far less of it
  when the caller is not known yet and the answer is the server's own fault, a `5xx`, or the `429` of the
  key checks in flight: `auth::drain_unknown`). The client
  proves its key to the leader again; no controller acts or writes for another. The CLI takes
  several API addresses and goes on to the next one only when nothing was done at one (nothing
  sent, a `503` with `Retry-After`, a `429`, a `503` to a read, 3 redirects, each a `307` before
  any handler), with one more round after `Retry-After` (at most 2 s) when nothing was done at any
  address; it follows at most 3 redirects, each to `https://` at an IP address (never a name), the
  same path and query, and a server verified by the cluster CA as the side's name (`api.torngat`,
  or `platform.torngat` for `/v1/platform/...`). `torngatd tenant` warns when `--api-tls` does not
  take the peer address at port 8443, and `torngatd platform` when a `--platform-api-tls` given does not at 8444. Reads served by a
  controller from its own copy come later, group by group, from the same table. A console session
  is sent to the leader in the same way, before the upgrade; a session ends, with close code 1012,
  once its controller no longer leads (`AppState.leader` not `Me`, or `AppState.current` lost after
  it held the lead, `Current::lost_since` the session's opening; looked at every 500 ms; a close by
  the node after that is reported the same). A session that breaks off while the controller leads
  (the node's link lost, its agent stopped) ends with 1012 too: 1000 is only for one whose
  `Console` stream ended without an error while the node's `Requests` stream is still open 200 ms
  later (`Session::cut`, set in `console` of `crates/controller/src/service.rs`; a stream that was
  only dropped is read as ended too, so the link decides). Its caller is checked again about once a minute, the
  credential and then the permission (`Authorized::still`): the session ends with 1008 when they may
  not use it any more. A check that the store does not answer, or that finds no place, is made again
  after 5 to 10 s, and the session ends with 1013 after 2 minutes without a good one. The session's
  channels to the node are dropped before the close frame, which is given 1 s; a client that closes
  is answered with its own code, within the same time.
- A member that does not run the controller's services (a standby, a controller member before it
  holds the keys; #144 8c, `crates/torngatd/src/standby_api.rs`) serves the operators' API alone
  (#571) on the same two listeners as a voter, with `AppState.runs` = `Runs::NoServices`: `routes::place_on` takes
  `Leading::Me` for no leader known and `auth::key_check_on` always checks the key from its copy,
  so it answers the version and sends on or answers `503`, whatever its replica takes itself for;
  its consoles and backup refuse, it has no uploads, and its `current` is never recorded. Its
  certificate (`platform.torngat`) is the leader's, for a key its operators' program makes (`tls/platform-api.key` in that program's
  directory), asked through its controller program on the peer connection once its own record
  learns (`learner` or `ready`, `known_members::Members::learns`: no request while `adding`) (`Cluster.IssueApiCertificate`,
  `crates/peer/src/api_cert.rs`; the leader's checks in `member_certs::issue_api`), written to
  `tls/platform-api.pem`, renewed at two thirds of its life. Its listeners open once it holds one and are
  opened again every 30 s after a failure: they never stop the store. It never reports that it runs
  the services. Under a leader of an earlier release (the call unknown, or answered for
  `api.torngat`) it serves no API and says so once a minute.
- Joins through any controller (`crates/controller/src/join_pass.rs`): the join endpoint of a
  controller that does not lead offers each accepted connection, before any TLS
  (`tls::incoming_diverted`, a `Divert`), to the pass, which looks at who leads (`Leader::leading`,
  no store read) and copies the TCP connection's bytes both ways, unread, to the leader's join
  endpoint (the IP address of its member record at port 7444, `Known.join`), from this
  controller's own peer address. The joining node's TLS session, and the token inside it, run to the
  leader; the controller in between does no TLS and reads no message (a source test pins that the
  module names neither). It serves the connection itself (as before: `UNAVAILABLE` off the leader)
  when it leads, knows no leader or no address for it, cannot connect within 3 s, or the connection
  comes from a current member's address (a connection is passed on once). Bounds: 64 passed at once
  (more closed), 60 s idle, 180 s in all, 2 MiB toward the leader and 1 MiB back, and 1 s once the
  leader has closed its side. A connection passed on is logged at info, at debug when it sent the
  leader nothing. The leader counts
  a renewal attempt under the passing controller's address. `torngatd run` warns when `--join` does
  not take the peer address at port 7444.
- Settings that every join looks at are kept in the store and read through a cache of a bounded
  age (`torngat_store::Cached`, 5 s): the TPM vendor roots (`platform/settings/tpmroots`, checked
  by TPM joins), a versioned value carried by backups; a value that cannot be read refuses the
  request.
- The cluster level (`platform/settings/level`, `crates/members/src/level.rs`) is the release,
  `year.release`, that every member of the store's Raft group runs: a versioned value
  `{"version":1,"year":2026,"release":1,"hold":false}` carried by backups, made by `torngatd init` for
  its own release, and kept as it is by `restore`. The confirmed leader raises it
  (`crates/controller/src/level.rs`, a pass of the controller's own loop, each minute) to the
  lowest release that the nodes of the current members (member records not removed) reported as
  their `agent_version`, never above its own release, and only if every member reported one; it
  never lowers it, and writes by compare-and-swap on the revision it read. An administrator can
  keep it from rising (`hold`, in the same value, so a rise decided before the hold cannot be
  written after it): `GET` and `PUT /v1/platform/settings/level`, `torngat level`. Its first use:
  each member reads it from its own replica every 5 s and sets the peer protocol's active number
  to the one `member::peer_protocol` maps it to (number 1 for every level so far).
- An instance is deleted in two steps, so that what it holds is freed only once it no longer
  runs. `DELETE` on an instance placed on a node marks it (`metadata.delete_time` and a new
  generation; the API shows phase `deleting`) and answers an operation that waits for that
  node; the instance stays in its node's `Sync` set, and nothing changes it any more. The agent
  treats it as stopped: it never starts it, stops it if it runs (a clean stop, then a hard stop;
  its taps go), and reports it `stopped` at the generation it saw. On that report, and only for
  that generation or a later one, the controller's pass (`crates/controller/src/deletes.rs`)
  completes the operation and removes the object, in one write; then, as for any instance that is gone, the
  interface pass releases its addresses, the disks pass its volumes once the node closed them
  (its boot disk deleted, unless the write that removed the object found `boot_disk.keep` set in
  it: that write settles it, whatever the passes did), and the node gets its `Remove`. Until then its
  address is given to no other instance, its volumes stay attached to it, and the scheduler
  never places it and counts it on its node. A node that does not answer keeps the instance
  deleting, with all of that held; nothing forces it yet. An instance with no node runs nowhere
  and is removed at once.
- A volume is deleted in the same two steps, and its `DELETE` answers an operation too, recorded in the write that
  marks the volume (`status.pending_operation`; phase `deleting`) or, where it has no pool yet, removes it. Its node
  frees the blocks and reports it; the serving program then gives the space back, has the key destroyed and removes the
  record, with the operation done in that last write (`remove_volume`, `crates/controller/src/storage.rs`). A volume that
  the platform marks by itself, such as a boot disk, has no operation until a `DELETE` asks for one.
- An image's create and delete answer an operation too, also those of the platform's images (`ops/operations/platform`).
  The leader's image pass ends the create's when the image is ready or failed, and the delete's in the write that removes
  the image, once its volumes are gone (`step`, `crates/controller/src/images.rs`). One function deletes volumes and images
  in the API (`Kind::delete_followed`), and one makes what answers an operation in a project (`create_followed`: instances
  and images). A create of the platform's takes no `request_id`: its record belongs to a project.
- Storage, network and device drivers talk to the agent over versioned gRPC contracts, so drivers
  can live outside this repository.

## Compute

Users request **capabilities** (live-migratable, GPU, SR-IOV, confidential, real-time…); the
platform chooses the runtime.

| Workload | Runtime |
|---|---|
| Virtual machines | QEMU/KVM or Cloud Hypervisor, chosen by capability |
| Containers (OCI images) and functions | Cloud Hypervisor microVMs with a minimal Rust guest init |
| WASM | Wasmtime, one sandboxed host process per project |

Node hardware is described by a typed, nested inventory (NUMA nodes, GPUs and partitions, NICs and
virtual functions), and devices are allocated through claims, so topology-aware placement is part
of the model from day one.

Placement today (#157): the leader's scheduler runs in its own loop (`scheduler::run`, beside the
rounds, #157 PR B1), a pass at once after one that placed something, else one each tick. It
decides each pending instance in key order from a view of the nodes and the instances kept in
memory (the node with the most free memory that takes instances, is live and has a place; among
equals the last in key order), counts it on that node at once, and writes it without waiting for
the answer, up to 64 placements in flight on a controller; the store groups writes made together
into one disk sync. Each placement is one store transaction on the node's record and the
instance as the view holds them (#181), pinned to the lead it was decided in, so a refused one
gives its room back and is decided again in a later pass.

The view (`crates/controller/src/scheduler/view.rs`) is built once per lead and kept by a task
that applies the store's changes to the nodes and the instances in order. It is used only while
it is settled: it is built after every placement call of the controller ended, then a barrier
(`Store::barrier`, a blank entry applied after every write sent before it), then one
linearizable read, and the lead is compared after the read; so a placement whose answer was
unknown (`Unavailable`, `Closed`, `Raft`, `Io`) is in it or can never land. Each later pass
first waits until the view holds every change up to its own confirmation. An unknown answer
keeps its room and makes the view unsettled, as does a feed that lags or ends, a pass dropped
with writes in flight, or a view that does not reach the pass's confirmation in time; the next pass
builds it again. A barrier's success does not prove the lead; the read and the lead compared
after it do. While the store answers no barrier or read in time, nothing is placed: the
scheduler is paused (`store_unanswered`), and says so in the log once, then each minute, and
when it places again. Instances with disks are placed by the same loop, from the `World` the
round reads and hands it (used by one pass, dropped if read in another lead); one that the
`World` does not list yet waits. They still go one at a time, their volumes attached first.

A start is asked, and granted by the same passes (#145, `scheduler/starts.rs`): `:start` records
`status.start_asked` and its operation and leaves the wish, `spec.power_state`, at `stopped`. Before its
placements, and only when the hold below does not hold it, a pass answers what was asked, up to 256: it
writes the wish, a new generation and the phase `scheduled`, in one transaction on the node's record and the
instance as the view holds them, pinned to the lead; or, where the instance's node is gone, silent or cannot run
instances, or the project is suspended, it ends the operation with why and writes nothing else but the message. An
instance on no node is wanted running from then on and placed as any other. The agent never reads
`start_asked`: it goes by the wish. A `:stop` writes the wish itself. Both operations end as a create's does
(below), but only on what the node reports of the generation that the stop or the grant made.

A stopped instance gives its node's memory back (`status.parked`, `ops::to_park`): the completion of its stop
marks it, or a write of its own where it stopped without an operation, on the proof that a delete uses, the node's
report `stopped` at the present generation. It stays on its node, with its disks and what the node keeps of it, as
one of the node's instances with no memory. A start of a parked instance is granted only if its node has the memory free
in the pass's view, less what the pass granted already; else it ends `NO_CAPACITY`. The same write takes the mark away,
so the memory is counted again before the agent may start the machine. The grants come before the placements of their
pass, which leave their room alone (it is counted beside the view), and an answer that is unknown, or a pass dropped with
a grant in flight, unsettles the view as a placement does. A start that found its room taken by another of the same
pass waits for the next: the other may not have landed. One that was asked before the instance was parked kept its memory
all along and is granted without asking. Only a start that a person asks can fail so: an instance that is wanted
running holds its memory, whatever its guest, its node or a suspension does. Its size (`vcpus`, `memory_mib`) changes only
on the same proof, or on no node, and with no start asked (`Instance::may_resize`): the API checks it on the record that
its write is conditioned on, and the controller program checks it again of the customers' caller, so what is counted for
a machine is what it was started with.

After a new lead (a restart, a change of leader) its liveness table is empty: placing at once
would put everything on the first nodes back. So the loop places nothing until every `active`
node that takes instances (`Node::takes_instances`) was heard since its first confirmation of
the lead, or for 20 s, the agent's longest wait between connection attempts (`PLACEMENT_HOLD`,
#157 PR B2; off in `Controller::new`, set by `torngatd`). Both count from the later of that
confirmation and the opening of the liveness source the scheduling code reads (`Heard::since`,
`listening_since`, #144 S2-4c): in one process the table's making, never later than a lead, so
nothing changes; a source that opened again later starts the hold again, and one that cannot
tell holds it. Since S2-8a the hold has one form of that rule: an opening later than the hold's
start restarts it whenever it is read, at the lead's first confirmation too (the hold no longer
keeps the opening it saw then). Meanwhile it is paused with the reason
`waiting_for_nodes`; the hold is over for the rest of the lead once it ends. The same pass
completes the operations of instances that reached their state, from its view (which keeps them
as due), up to 256 a pass, 64 in flight in a window of their own beside the placements' (whose
gate must keep meaning "every placement call ended"); the hold does not hold them, an
unknown answer to one leaves the view settled, and after the first store error or unknown answer
the pass starts no other, so a silent store costs it one wave, not one per wave. The round no longer completes operations. The
scheduler's state is shown by the API on the leader's own node as `status.scheduler` (`placing`,
or `paused` with its reason and since when), from memory and never stored. Since #571 AS-3 the
scheduling program says it to the controller program on its own socket (`Client::report_scheduler`)
and the operators' API asks for it there (`Seam::scheduler_state`); the serving program holds none.
While the scheduling program gets no table (the liveness stream's gaps, below) its scheduler says
`waiting_for_nodes` itself, since the pass that found it so (or the hold's start, while the hold of a
new lead holds). What it cannot say, the controller program does: `scheduler_not_running` once no
state call is open and none stayed for 5 s (`SchedulerSays`), counted from the latest of that
program's start, the lead's beginning (`SchedulerSays::follow`, run by the scheduling socket's server)
and the end of the last call that stayed, so that a new lead does not show it at once and a program
that ends again and again does; warned once a minute, in that program's log. A pass under way ends
when the stream opens again under it (`scheduler::place`): the next one holds for the nodes not heard since. `store_unanswered` and
`scheduler_not_running` show the `controller` role in `error`.

A new instance without disks costs four store writes: the API's create (the instance and its
operation in one transaction), its placement, its node's report, and the operation done with the
instance's link cleared (one transaction).

## Networking

- Tenant networks on OVS/OVN with Geneve overlays; dual stack, IPv6 first.
- Network interfaces are resources with a binding type (virtio, vhost-user, SR-IOV VF, vDPA,
  passthrough, InfiniBand VF). Features such as security groups and live migration depend on it.
- Scale-out by zone, with BGP/EVPN integration to the physical network.
- Addresses (`crates/controller/src/interfaces.rs`): a private network's are kept in its own status; a provider
  network's in a record of their own, `network/allocations/provider/<name>` (#144 S2-4n,
  `crates/seam/src/allocations.rs`: version 1, the network's uid, address to owner), never in the provider network's
  object, so that the scheduling code reads provider networks and writes none. The interface pass gives an address in
  one transaction conditioned on the record and on the provider network as it read them, and frees those no instance
  or node wants in one transaction conditioned on the record and on each instance as it read (or wrote) it; the API shows the record as the network's `status.allocations` and
  deletes it with the network, in one transaction; the node index sends each node its own NAT address from the egress
  network's record. The projects' networks are read under `network/orgs`, never the whole keyspace.

## Storage

- Ceph (block, object, file) for clusters of three or more nodes.
- ZFS and an S3-compatible object store for single nodes and edge sites.
- Local NVMe volumes for fast, non-replicated disks.
- Image uploads (`crates/uploads`) are kept on the disk of the controller that led when each part came, until
  shared storage (R4). Each controller that runs the controller's services removes its own, leader or not, every
  minute and at its start (`crates/controller/src/uploads.rs`, #443): it lists its uploads, then reads every image
  and every suspension linearizably (on the leader through the store, elsewhere behind a read index of the leader), and removes the listed
  uploads of images gone, being deleted, ready, failed or from a URL; a failed read removes nothing. It removes an
  unfinished one after 24 hours without a change, which a suspension makes begin again. The scheduler's
  image pass touches no upload.
- Uploads leave the store room (`crates/uploads/src/space.rs`, #571): the program that writes them refuses a byte that
  would leave less than a fifth of the disk free (at least 5 GiB, at most 50), or give an organization more than is then
  left for the others, writes 32 parts at once, 4 of one organization, and finishes 4 uploads at once, one of an
  organization. It counts in memory, from what it finds on its disk at its first upload: an upload's directory holds a
  file with its organization's name beside the parts.
- A finished upload is its parts and a small file that lists their sizes and the checksum (`crates/uploads/src/finished.rs`):
  the parts are read for the checksum, never copied, and read from part to part by the image's node.

## Identity and security

- Organization → folder → project hierarchy with inherited role bindings, deny policies and
  resource tags. Policy decisions use Cedar; organization constraints use CEL.
- Sign-in with an organization's OpenID Connect provider (#557, being built): `crates/oidc` checks a
  provider's key set and its ID tokens, with no I/O and the time as an argument, and fetches and holds
  the key sets (`ProviderKeys`): in memory, in the background, each program for itself. A token goes through
  types: `Unverified` (its form), `Signed` (its provider's record and signature), `Identity` (its times,
  subject and groups; `torngat_api::identity::Groups` tells "not stated" from "none"). `Algorithm` is a closed table with a row per algorithm (its name, its keys' type,
  how such a key is read): ES256, RS256 and ML-DSA-44, 65 and 87. The CLI uses its form check on a renewed
  token. The API's gate makes a
  `torngat_iam::Person` of an `Identity` (`crates/apiserver/src/tokens.rs`), and `api/src/whoami.rs` is what a caller is told of itself.
  The providers of an organization are read once a second at most before a token's signature is checked
  (while too many others are being read, the list as last read is used, which refuses nobody);
  the exchange's own read then has the provider's record in it, and at another revision the token is
  checked again against the record of that moment. The record's revision is a condition of the
  session's write. Everywhere else the condition is the revision of the caller's session's record, and
  each decision compares the generation of the provider's record with the session's.
- Accounts that Torngat keeps itself (#557, being built): `crates/accounts` checks a
  sign-in and an enrolment with a passkey, with no I/O and the time as an argument. `Passkeys` gives out a
  challenge as a sealed text that comes back with the answer, so the server keeps nothing for it; an
  enrolment is two steps, and counts after one sign-in with the new passkey. `Passkey` is what is stored, in
  a form of our own. The library that does the check (`webauthn-rs`) is named in `src/passkey.rs` alone.
  An account is two records (`src/account.rs`): the newest code that lets somebody enrol, which the
  operators' side writes, and the account with its passkeys, which the customers' API writes and which is
  open only while it has answered that code. The one there will be first is an organization's super
  admin: `crates/iam/src/super_admin.rs` says where both are stored (`iam/emergency/orgs/<org>` and
  `iam/orgs/<org>/local/emergency/...`), and `decide` gives a `Person` with the mark `super_admin` what
  `admin` has in its organization. It signs in at `/v1/orgs/{org}/passkeys:challenge` and `:signIn`
  (`crates/apiserver/src/auth/passkey.rs`), for one session at a fixed key. The operators' API makes the
  codes (`:newSetupCode` for an organization with nothing in it, `:recoverSuperAdmin`;
  `crates/apiserver/src/platform/super_admin_codes.rs`), and a code is used at `passkeys:beginEnrolment`,
  `:enrol` and `:confirmEnrolment` (`crates/apiserver/src/auth/passkey/enrolment.rs`). A program is signed in
  with a passkey too (`torngat login --super-admin`; `crates/apiserver/src/auth/passkey/program.rs`): it opens the sign-in's page with the
  hash of a secret and the port that it listens on, the page gets a code for the passkey at `passkeys:signInProgram` and posts it there, and the
  program hands code and secret in at `passkeys:redeem`, on the listener for programs. These seven,
  `GET /v1/orgs/{org}/signIn` and the exchange of a provider's code (below) are all that takes a request of nobody known. The same three enrol another passkey, up to four, for
  the account itself, which brings no code but the answer of a passkey that it has. An `admin` removes one at
  `superAdmin:removePasskey` (`crates/apiserver/src/super_admin.rs`), never the last. The platform's
  administrator reads at `GET /v1/platform/organizations/{org}/superAdmin` whether the account opens, since when, by how
  many passkeys, and until when a code waits; no more.
  An organization's local users have the same two records each, under their uid. Who such a user is, whether
  they are disabled and the number that ends their sessions is a third one (`crates/accounts/src/user.rs`), and a
  fourth has the uid at the user's name. `crates/iam/src/local.rs` says where: `users/<uid>`, `usernames/<name>`,
  `accounts/<uid>` and `codes/<uid>`, under `iam/orgs/<org>/local/`. An `admin` makes one at `/v1/orgs/{org}/users` (`api/src/user.rs`,
  `crates/apiserver/src/users.rs`), at most 256, and is answered the code for their first passkey, once; `:disable`, `:enable`
  and `:revokeSessions` on one stop them, let them in again and end their sessions, `:resetPasskeys` answers a new code and shuts the
  account until it is used (of another administrator, or of one whom an eligibility names for `admin`, by the super admin alone), `:removePasskey` takes one passkey away, never the last, and `:rename` moves the name. A user is
  deleted once they are disabled and no role binding, no deny rule and no eligibility names them. Local users can be in groups
  (`/v1/orgs/{org}/groups`, `api/src/group.rs`, `crates/apiserver/src/groups.rs`), at most 64: a group is a record at `groups/<uid>`
  (`crates/accounts/src/group.rs`) and its uid at `groupnames/<name>`, beside the users, and who is in it is in the users' own records, by the
  group's uid. `:addMember` and `:removeMember` write the user, whose sessions end by it, and a group is deleted once nobody is in it and no role binding, no deny rule and no eligibility names it. These name it by `local` and its uid. A user signs in, enrols
  a passkey and signs a program in (`torngat login --user`, whose page has `/user` at the end of its address) by the super admin's requests with `?account=user` (`crates/apiserver/src/auth/passkey/user.rs`):
  the device says the uid, an administrator's code comes with the user's name, and what is written rests on the user's
  record, the account and the code as they were read. The session is one as anybody's (`exchange::Stored::add_one`). What names a user
  shows the name that their record has then (`local_users::named`), and keeps the uid alone. No identity
  provider can be named `local`, which stands for the provider in their names with the organization's own uid as its
  uid (`crates/apiserver/src/local_users.rs`). A session of one, and a switch made of it, lets them in only while the
  gate finds their record there, not disabled, with the generation that the session has: the record is one key more in
  the set of a decision, for a guest it is read in the place of the provider's. It is no condition of a write, as every
  act on a user puts the organization's state key again. A role binding, a deny rule and an eligibility name a user who is there,
  and those of another organization without a look; the last administrator can be one who is not disabled.
- An organization's identity providers (`api/src/identity.rs`, `crates/apiserver/src/identity_providers.rs`):
  recorded, changed and deleted at `/v1/orgs/{org}/identityProviders`. One of a provider's client ids can be
  the web interface's (`web_client_id`): `GET /v1/orgs/{org}/signIn` tells a page of the sign-in, before anybody is
  known, the providers that have one (`crates/apiserver/src/auth/passkey/providers.rs`), and the exchange makes a session of
  the web interface only of a token for that client. In the keyspace `iam`:

  | Key | Holds |
  |---|---|
  | `orgs/<org>/providers/<name>` | the provider |
  | `gone/orgs/<org>/providers/<name>` | that a provider of this name was deleted (its uid if its record could be read, when): the name is never used again |
  | `orgs/<org>/providerchange` | when the organization last recorded or deleted a provider |
  | `orgs/<org>/providersecrets/<uid>` | the client secret of the provider of this uid, sealed (`crates/seam/src/provider_secret.rs`, version 1), with the id of the platform key that sealed it, a hash of what it is for, when it was set and by whom |

  A create or a delete writes the last one on the condition that it is as read, in one transaction with the
  record: they come one after the other, at most one a minute. A create takes no request id, as a project's
  does not: sent again, it answers `409`. Every write here puts the organization's state key again, as it is,
  which moves its revision, so that a write let in before it is decided again.
  A provider is deleted once it is disabled and no role binding in the organization or on one of its projects
  names it (`role_bindings::none_names`, a search in pages): the refusal names ten of them. As none is made
  for a disabled provider, the condition on the record that the delete read covers the search too. For one of the
  platform's, the role bindings on the platform alone are searched.
  `status.keys_generation` goes up with a change of `ca`, `disabled` or `keys_generation`, at most once a minute
  (`status.keys_time`) unless the provider is left disabled; `ProviderKeys` holds keys for one generation only.
  `disabled` is changed by `POST .../{provider}:disable`, on whatever the provider is by then, and `:enable`, with the
  etag read; a `PATCH` that changes it is refused.
- A person's session at the CLI (`crates/cli/src/session.rs`): a file (format 3) with the token of a session that the
  API made, until when the API takes it (`until`) and renews it (`ends`), who signed in (`whose`: of the kind `provider`, with the
  issuer, client id and `sub`, or `emergency`, the super admin's; a kind it does not know is refused), the refresh token and the
  cluster's CA (another cluster's API gets nothing). `Client::fetch` reads the
  file for each request and sends the session's token with no client certificate (but for a service account's, below). A minute before the end, or once in a
  command after a `401`, it renews under a lock on `<name>.lock`: a new ID token from the provider, handed to
  `POST /v1/orgs/{org}/sessions` with the session's token, which stays and is taken for longer; the time in the file tells another command
  that it was. Past `ends` nobody is asked, and the refresh token goes. `issuer.rs` is the client for the provider's
  documents and token endpoint: the system's certificate authorities or one given, and private addresses
  and any port too, unlike `crates/fetch`, of which it uses the TLS setup, the roots and the writing of a form.
  `torngat login` (`login.rs`) makes a session: discovery, the browser, a listener on loopback for its
  answer, the code exchanged, the ID token checked by `torngat_oidc` and its nonce, the exchange for a session with the secret that
  the nonce is made of, the file.
  `torngat org switch` makes one at another organization of a session kept beside it, whose name its file holds (`home`): it is
  renewed by another switch, after that session is renewed if it must be, and holds nothing of the provider's.
  It also makes that session, or the person's own where they go back, the current one (`session/current.rs`): `~/.config/torngat/current` names the
  session, its organization and its cluster, and no secret. `chosen` takes it after what is named and before `admin.pem` and the only session, once in a
  command. A request for another organization is made by the session that goes with it (`Client::or_linked`), and the client prints
  in which organization the first change is made (`Client::say_organization`).
  With a service account's key, `torngat service-account impersonate` (`--key-file`, `--from`, `--external-id`) makes an impersonation. `whose` then
  says where the key's file is and the key's fingerprint, of which organization the account is, and whom it acts as with which
  reference: every request has the key and the token, and the next impersonation is asked for with the key alone, also when the file has
  another key than the impersonation was made with.
- The platform's identity providers, those that operators will sign in through (`/v1/platform/identityProviders`,
  on the operators' side only; `crates/apiserver/src/platform/identity_providers.rs`): the same records, rules and code, for
  another `Owner`, at `iam/platform/providers/<name>`, `iam/gone/platform/providers/<name>` and
  `iam/platform/providerchange`. Every write puts the platform's state key, `iam/platform/state` (`{"v":1}`), again, in
  `platform::state::write`, the one place that writes it. The first such write makes it: a cluster made before has
  none, which the gate takes as it is. One that cannot be read refuses these writes, but for the stop of a provider,
  which leaves it as it is. Each is made on the proof of its request (`crates/apiserver/src/auth/proof.rs`), as an
  organization's are.
- A web sign-in at a provider that asks our client for a secret (#558): `crates/keys` seals that
  secret under the platform key as it wraps a project's key (`Secret::seal`, `Text`, `src/text.rs`), padded to one
  length and bound to the organization, the provider and a hash of its issuer, web client id and certificate
  (`ProviderBinding`). `crates/oidc` keeps the token endpoint of the discovery document with the keys that it
  fetches (`KeySet::exchanges_codes` says whether there is one that takes a secret in the form), and exchanges a
  code there for an ID token (`ProviderKeys::id_token`, `src/code.rs`): one request, one try, and the token alone is
  kept, which the caller then checks as any other.
  The sign-in itself: `server_finishes` of `GET /v1/orgs/{org}/signIn` tells the page to send the code, its PKCE verifier and
  the `nonce` to the exchange (grant `provider_code`), with no token. The gate lets it in as a request of nobody known
  (`passkey::let_in`). `SignIn::by_code` (`crates/apiserver/src/tokens/code.rs`) reads the provider once, waits up to 5 s for its keys,
  has the secret opened for that very record, asks the provider, and checks the token and its `nonce`; from there on
  it is the exchange of a page's token. All of it from the first wait on is in a task of its own, in places of its own
  (`crates/apiserver/src/auth/exchange/code.rs`: 2 of an organization, 8 in all). Once the code was sent, and when
  the provider's keys did not come, what is not the person's fault is `503 SIGN_IN_NOT_FINISHED` without `Retry-After`: the person begins again.
  What only passes before that (no place, a secret that is not opened now) is a `503` with that header, and the page sends the same request again. A provider with a secret takes no
  token from a page.
  `POST .../identityProviders/{provider}:setWebClientSecret` hands the secret to the controller program, which holds
  the platform key: `Provider.SealSecret` (`torngat_seam::ProviderSecretOperations`, `crates/controller/src/provider_secrets.rs`)
  reads the provider at the revision that the API read, seals the secret and writes its record on the proof of the
  request, and `Provider.OpenSecret` gives it back for one request, by the provider as it is then. The API asks first
  that the provider's document has a token endpoint that takes it, waiting up to 5 s for a document that is not held; not of a disabled
  provider, nor on the listener on loopback, which fetches none. `:removeWebClientSecret` and the delete of a provider
  delete the record. A provider's `status` says `set` or `unusable` (the record is of another `ca` or `web_client_id`), worked out at each read
  and never stored with the provider.
- `crates/fetch`: which addresses may be reached for a tenant or an organization, and one request (a GET, or a form
  posted) to a checked one. The node's image downloads, the fetch of sign-in keys and the exchange of a code go
  through it.
- Workload identity: every workload gets short-lived OIDC tokens; external identities are
  federated through token exchange (RFC 8693).
- Secrets in OpenBao. Volumes encrypted by default with per-project keys.
- Node identity backed by the TPM, mTLS between all components.
- Boot attestation (`crates/attest/src/boot.rs`, `crates/controller/src/boot.rs`): the attestation key a
  node's join proves to live in its TPM is kept by the node (beside its node key) and recorded in
  its identity; the first node's is made and recorded by `init` (or a restore onto a new machine),
  proven by the join's code where its TPM has an endorsement certificate (one it cannot read
  refuses the command; `crates/torngatd/src/own_ak.rs`). With it the node quotes PCR 7 and
  PCR 11 (SHA-256 bank) over the controller's nonce and sends its boot event log; the
  controller checks the quote, replays the log to the quoted PCR 7 (`crates/boottrust`), and judges what PCR 7's events show (Secure
  Boot on; PK, KEK and db holding only accepted certificates; every boot component verified by a
  certificate accepted for boot) against the cluster's setting (`platform/settings/boot`). It is
  done at join (a cluster that requires it refuses a node that cannot prove its boot) and when the
  controller asks (`boot::prove_boot`, over the node's `Requests` stream, carried by a
  `boot::BootRelay` that decides nothing: the boot attestation's code makes the nonce and checks the quote,
  #144 S2-4c). The last check of each
  node is recorded and shown in its status (`status.boot`). A proof asked for the call, never the
  record of an earlier one, is what lets a controller member take the keys (below).
- Every TLS connection offers the hybrid key exchange X25519 + ML-KEM-768 first, then the
  classical ones, so that recorded traffic resists later decryption by a quantum computer;
  signatures and certificates stay classical (ECDSA P-256). A server chooses by rustls' own rank
  (a hybrid, then P-384, then X25519 and P-256), not by that order. One function decides the TLS backend
  (rustls on aws-lc-rs) and that list for every configuration (`crates/pki/src/tls.rs`).
- The members of the store's Raft group are recorded in the store (`crates/members`): a counter of
  Raft ids (`platform/raft/nextid`), and a record per member (`platform/raft/members/<id>`: its node,
  its kind, `controller` or `non_voting`, its state, from `adding` to `removed`, its peer address, the
  key recorded for its node, since when). Ids are never given twice, a node has at most one record
  that is not removed, and a removed record is kept for good, unchanged; the records are written
  by single-key compare-and-swap writes (by choice: the store's transactions are not used here),
  and the crate's documentation says how these hold under concurrent writers. For removing a
  role, two more versioned values are defined: a cleared mark per member record that ended,
  written once (`platform/raft/cleared/<id>`, how and when the cluster stopped waiting for its
  node, and for an administrator's act the fingerprint of the administrator's key, or, in version 2, the person
  who asked it; `crates/members/src/cleared.rs`), and a removal record per node for `compute`, the one role
  without a member record
  (`platform/roleremovals/<node>/compute`, version 2, or 3 when a person asked its force; its
  number, changed by compare-and-swap or with the node record in one transaction; `crates/members/src/removal.rs`, with the time limit,
  the force's due moment and start and the state of a removal computed from them). The API server
  opens a removal of `compute` in the same write as the role is taken away (none for a node still
  `joining`, #167: nothing can have been placed there), cancels one without a
  force in the same write as it is given back (refused while a force waits or after it started),
  and deletes the record with its node (not while a removal is open). A force of it is an
  administrator's request with a wait of 0 to 24 hours (`forceRemoveRole`, `wait_seconds`),
  replaced or cancelled (`cancelForceRemoveRole`) until it starts. Each round, after the member removal
  pass, the leader's compute pass (`removals::compute_once`) opens a removal for a node whose role
  is gone, with none open and something still there (an instance, or a report that is not `off`
  and is not of the removal that ended last;
  in one transaction conditioned on the node record as read) and cancels one without a force
  whose role is back (repairs), takes stopped instances off the node, on the node's `off` for
  that number takes off it the instances being deleted (Q268 a), ends the removal `done` once no
  instance is left and the node reports `off` for that number, else writes `force_started` once
  when the force is due, takes every instance off the node once the node reports `swept` for that
  number (no volume: placed elsewhere; with a volume on the node: `pending`, waiting for it) and
  ends the removal `forced`; each write after a confirmation of its leadership. The API server
  refuses a force on a node that holds `compute`, and an update it undoes changes `compute` with
  its removal record in one write. The node index tells a node `forced` only from the stored start. The leader writes the cleared marks (role removal, RR-3): each
  scheduler round, after the deletes, its removal pass (`crates/controller/src/removals.rs`)
  marks a removed record `reported` once its node's own stored report says that membership is
  cleared in this cluster at its id or above (with no other part held, clearing or unknown), or
  `never_joined` when no peer key was ever pinned for it and the node reports holding nothing; a
  mark, pin or node record it cannot read decides nothing (logged once). The member gate
  (`torngat_members::admit::gate`, in the grant's checks for a new member and again in `create`)
  makes no new member for a node while a removed record of it has no mark, or while the node
  does not report holding nothing (no report, held, clearing, a part this release does not
  know); once an administrator ended a wait of the node (`forced`, `forgotten`), only a report
  stored after the latest such mark is believed (`status.membership_time`, #240 Q116 b, Q118 b);
  a renewal's pre-check and a standby made a controller under its id are not gated. Force and
  forget date their mark just after the node's stored report if the leader's clock is behind it
  (Q119 c), and are refused while that report is stamped more than 5 minutes ahead of the
  leader's clock (Q127 b), unless the administrator asks for that time to be cleared first
  (`drop_report_time`, Q140 c: only a time that far ahead is cleared; the node is then refused
  until it reports again, also when a later refusal or a failed mark follows the clear). A node
  is not deleted while a removal of its member role is not over. The API computes, at each read,
  `status.role_removals` (the removals not over: state, since, limit, what the node reports,
  what its machine may still hold) and lists the removed records whose removal is not over in
  the member list; neither is stored. `GET /v1/platform/roleRemovals` lists them for every node, a node record gone
  included, or with `?state=ended` the ones that ended (how, when, by whom). An administrator ends a wait by hand
  (RR-4, `crates/apiserver/src/platform/removals.rs`): `:remove` on a member, `:forceRemoveRole` on a node, one removed record
  per call, which writes its mark (`forgotten`, `forced`, with the proved client key's fingerprint,
  `torngat_members::cleared::end_wait`) and nothing else: nothing reaches the node. `torngatd init` records its node as member 1, a controller voter, at the peer address
  given with `--peer-address` (required: a controller without one could get no other member), and
  records it as the first controller (`platform/raft/first`, versioned: the
  first controller is read there, never inferred from id 1; since nodes follow the leader nothing
  decides from it). `torngatd restore`
  (`crates/torngatd/src/backup.rs`) keeps the backup's records, ends every current one, of any node
  and any kind, voters included (`removed`, or left `removing`), and makes the restored node a new
  member under an id above every id of the backup: the only voter, the first controller, for its
  key (at `--peer-address` if given, also as the node's `spec.peer_address`, else at the address
  its node had; refused before anything is written when neither gives one). It runs on an empty state directory or in place on a stopped node of the backup's
  cluster (same CA; not a file key where TPMs are required), which keeps its name, key and
  volumes (`--admin-key` is required either way: the restored store holds that key alone, never
  the backup's keys; every record of the backup without a cleared mark gets one, `restore`);
  the node's old `store/` and `member/` move to
  `replaced/<old cluster uid>-<UTC time>/` (`-2`, `-3`, ... within the same second) with its old member section (`section.json`,
  versioned, `crates/torngatd/src/replaced.rs`), never deleted but by `torngatd member reset
  --replaced`; once confirmed, and before that move, it names the other controllers the old store
  holds (opened offline, `torngat_store::applied_rows`), which keep the old cluster's keys until
  reset. The API sends a backup with its SHA-256 (`Repr-Digest`, RFC 9530), which `torngat backup
  save` (`crates/cli/src/backup.rs`) checks before the file takes its name.
  Backups record their cluster uid (contents version 2; version 1 still opens), and
  nodes' renewal tokens are dropped at restore. It makes no standby member: the role stays only
  on the nodes the operator names (`--keep-standby`), every other node loses it, and the running
  leader's reconciler makes a kept one a member again under a new id with the grant's checks,
  which wait for the node to report holding no membership, so once it cleared its old copy
  (`torngatd member reset`, which on a node whose role is the
  controller's asks a typed confirmation, writes the role `agent` with the controller address it
  has or is given with `--controller`, and removes the keys and admin token files). A member's address can be corrected while its record is
  `adding`; a correction that reaches the record too late refuses, and undoes, the whole update. An administrator makes
  a node a non-voting member with the role `standby-controller` (`PATCH
  /v1/platform/nodes/{node}`, `crates/apiserver/src/platform/members.rs`): the API makes its record (`adding`,
  a new id, the peer address given or, by default, the address its control connection comes from,
  which the controller records in the node's status at `Register`), and marks it `removing` when the
  role is taken away. The role `controller` on another node than the first makes a controller record the same way
  (or turns a standby's record, `learner` or `ready`, into one under the same id), under a controller's checks: its
  key held in its TPM, the boot setting's `boot` and `db` lists set (`torngat_members::admit`); taking it away
  from a controller marks its record `removing`, from a voter too under the removal of a voter's checks
  (below), the first controller's as any. Node
  status shows the record (`status.member`). On the leader, the membership
  reconciler (`crates/controller/src/membership.rs`) moves Raft's membership after the records, one
  step per member per pass, each step starting from what the store and Raft say (a record moves by
  compare-and-swap from the state it was planned from; Raft's membership only while no change is in
  progress and only from the membership planned from: `change_membership_if`; Raft's view is never
  older than a change sent to it before, or the pass fails and writes nothing:
  `RaftView::confirmed`), at most one change of
  Raft's membership at a time, so a crash or a leader change anywhere is resumed by the next leader:
  a record `adding` whose node is active, holds the role of the record's kind and is enrolled with the record's key is
  added as a learner, then marked `learner`; a non-voting record then `ready` once caught up (it has matched an entry of the leader's log, and is at most `READY_LAG`, 64, entries behind: a learner that matched nothing is never `ready`, however short the log), a controller's once
  it holds the keys (below); a controller record `ready` is made a voter (below), then marked `voter`; a voter
  whose record is `removing` is taken out of the voters (below) and stays a learner; a record
  `removing` is taken out of Raft (no answer of the member needed), then marked `removed`. Learners that no current record names
  are taken out. The records follow the roles: a node that holds the role and whose records are all
  removed gets a new member under the checks of the role's grant (one function with the API's),
  and a record whose node lost the role is marked `removing`; so `torngat member renew` (the
  record marked `removing`) gives a standby a fresh copy under a new id while everything runs.
  Administrators see the members with
  their health as the leader sees it (`GET /v1/platform/members`, `torngat member list`). A node
  learns of its membership in its `Sync` stream (kind `MEMBER`,
  `torngat_api::node::MemberInstruction`, derived from the records like the node's other objects):
  join, as member `id` of the cluster uid, at its recorded address, with the leader's identity and
  peer address; or leave, once its records are all removed.
- Members of the store's Raft group (controllers and standbys) get member certificates from the
  cluster CA, for 30 days each: a peer certificate `<node>.peer.torngat` (server and client
  authentication, for the member's own key, `member/peer-<id>.key`, a file key the controller side
  makes: `crates/torngatd/src/member_key.rs`), and `<node>.controller.torngat` and
  `platform.torngat` (server authentication only, keys of their own; the operators' API's is issued to a member
  without the controller's services on its peer connection, below). Node certificates stay client
  authentication only. Members speak TLS 1.3 to each other; the dialer checks the exact peer name
  and the key pinned for that member, the listener the peer profile (`crates/pki/src/member.rs`).
  A node asks for them on its control connection (`IssueMemberCertificates`): only with a member
  record that is not removed, recorded for the key of the certificate it authenticated with; the
  peer certificate for the key of its peer CSR, which the leader pins for the member id at the
  first issuance (`platform/raft/peerkeys/<id>`, `crates/members/src/peerkeys.rs`) and requires
  at every later one; and, asked for with a CSR by a controller member that learns (`learner` or
  `ready`), its controller certificate. A member renews its peer certificate on its own peer
  connection to the leader (`Cluster.RenewPeer`, `crates/peer/src/renew.rs`), for the pinned key
  only; once it expired, through the control connection again. A member that does not run the
  controller's services asks the leader on the same connection for its API certificate
  (`Cluster.IssueApiCertificate`, `crates/peer/src/api_cert.rs`, the handler on the listener's
  `Answers`): a `learner` or `ready` record of either kind, enrolled, the caller's key the pin, the
  CSR's key neither the peer key nor the node key, once a minute per member, by the confirmed
  leader (`member_certs::issue_api`); nothing is written to the store. A voter has its own
  pair signed by its own controller program (`Server.Certificate`, from a CSR of the key its
  serving program keeps in `tls/`); its controller program removes the certificates a leader issued
  it into `member/` once the serving program says that it serves (`promotion::remove_leader_issued`).
- The cluster CA's key (`pki/ca.key`) and the platform key (`keys/platform.key`) are on the first controller, and
  on each controller member once it took them. The member asks the leader on its own peer connection
  (`Cluster.TakeControllerKeys`, `crates/peer/src/keys.rs`; the leader's checks in
  `crates/controller/src/controller_keys.rs`, `Desk` on the peer listener while its services run; the member's side in
  `crates/controller/src/key_files.rs` and `crates/torngatd/src/promotion.rs`): the node's agent and its control
  connection are not on their path. Once per member record, given by the confirmed leader to a caller the peer gate
  admitted with its pinned key, whose record is its node's current one, a controller's, a `learner` and caught up
  (the leader's own Raft metrics), whose node key is in its TPM, while the boot setting's `boot` and `db` lists are
  set, after a boot attestation asked of its node (over the node's `Requests` stream) for that call that passed, with the
  node's identity, the record, the pin and the `Requests` stream unchanged after it and the leadership confirmed
  again; the record is marked (`keys_sent`, compare-and-swap) before they are sent. The member
  checks them against its CA certificate and the store's platform key id (read on its replica behind the leader's
  read index), writes them as the first controller does, and reports their ids (`status.controller_keys`); the
  leader's own loop (`housekeeping.rs`) then marks the record `ready`. Leaving its membership, the node removes them.
- Promotion to voter: a controller record `ready` is told, in its instruction, to run the controller's services
  (`run_controller`); the node writes the controller's role in `node.json` (only for its own membership and once
  it holds both keys) and restarts as a controller whose store is a learner. A controller's `run`
  (`crates/torngatd/src/main.rs`, `run_controller`) starts its agent, then its store and peer listener, kept up for
  the whole run, then its services once a leader is known (tried again, the store voting meanwhile: after a read not
  made now, such as the member records not read yet on its replica, a leader that did not answer in time or answered
  that it no longer leads (a leader change), or no leader known within 30 s, 1 s later,
  doubling up to 4 s; after anything else, a refusal by the leader included, 30 s later (#564); each
  start reads its own record behind the leader's read index, and only definitive evidence that its membership
  is over stops the attempts; a controller already serving when it is removed keeps its listeners until told to
  leave or restarted, but its copy cannot catch up with the leader, which refuses it as removed, so within 3 s of its removal's commit its API
  answers every request `503` with `Retry-After`, as a member cut off from the leader does, and it never leads), reads its settings and the
  platform key's record behind the leader's read index, has its own control and API certificates signed by its own controller program (`Server.Certificate`, from a CSR of keys its serving program and those of the API keep; it asks no leader) and signs its peer certificate with the CA it holds (removing the controller certificate a leader issued it), and
  reports `status.runs_controller`.
  The leader's reconciler (`membership::promotion`) then makes it a voter, one voter per change, once its node
  passes the add's checks and the level gate, reports that it runs the services, is caught up (it matched an
  entry of the leader's log and is at most `READY_LAG`, 64, entries behind) and heard from within 5 s, and
  every voter has its record's `ready` write (or, 10 s after it, a majority of them); the record
  becomes `voter` once the committed membership has it. Agents follow the leader; the API answers on every
  voter and sends the administrator to the leader (above); joins are passed on to the leader (below). Any number of voters is allowed; the quorum is a majority (two voters tolerate no
  loss, three or four tolerate one). A node whose role is the controller's acts only on the instructions that
  end its membership (a leave of its own, a join for a later id of its cluster, the first controller as
  any), and only once its list of controllers names another controller: it writes the role of an agent
  first, and its store and keys are wiped at its next start as a plain node, whose agent dials its list
  (a `node.json` without a `controller` address takes the list's first other controller as its
  address).
- A member that was away (#141, `torngat_peer::leader`, `Watch::ask` in `crates/torngatd/src/meeting.rs`): a replica
  that missed the whole addition of a controller refuses that controller (its records do not hold it), so when that
  controller leads, the replica asks, at each 10 s sample without a working leader, every voter of its committed
  membership (the union of both sets of a joint one) it holds as a controller (`Cluster.Leader`, over the dialer's
  kept connection to each) which leader it follows; only a controller that votes in its own committed membership
  names one, from a read behind its leader's read index. A leader the replica's records do not take (its record a
  controller's, pinned with its key, and its id a voter here) is introduced only when more than half of those voters
  (the replica itself counted when it votes, never as an answer) name the same id, node, address and key hash in one
  round, and its key is pinned for no other record here; with no record of its id, its id must also not be below the
  id counter, and with one, that record must be its node's, neither removed nor removing, unpinned or pinned with
  its key (a snapshot or the appends can bring it before its promotion; the bootstrap rule's test for a named
  leader, Q153 a). It is held in memory for 60 s from the last round that agreed on it (a sample without a leader
  takes at most about 31 s), and may send only appends and snapshots, under its own id, until the records take it;
  it ends too when its record is another node's or key's, or ended, and when a round agrees on another leader (one
  the records take, or one dropped). After 60 s without a working leader, and with no agreed leader (a dropped one
  is none) in that time, once its replica has seen its own id in its committed membership (Q280 b: a member still
  joining reports nothing and logs no line, a round started before that is never reported, and its 60 s count from
  then at the earliest, Q283 a), the round of the last sample decides what the member reports, once a minute (Q273
  b; a sample whose read failed for another cause, such as a store error, makes no round and reports nothing): some
  voter named a leader but none a majority named could be taken (one of three voters replaced while it was away, or
  down, or a leader its records refuse), none gave an answer it can use, or none could be asked, and it cannot catch
  up by itself, logged at error (the second line says to check the network first), and the operator takes its role
  away and gives it back (docs/admin/nodes.md, "A controller that was away too long"); every answer `NONE`, whatever
  their number, and the cluster has no leader, logged at warn, with no repair. While it cannot catch up, the
  controller program reports `member_fault: cannot_catch_up` to the agent (`Guard::fault`, at its next report),
  which relays it from a fresh report only in `status.member_fault`; `Register` stamps `status.member_fault_since`
  when it changes, and the member role's health shows `error`, `cannot_catch_up` (#141 PR 2, Q261). The node's word:
  shown, acted on by nothing. The same field says that a controller has no customers' API (#571, owner's decision
  Q797 a: the lead stays): `program::follow_customers` reads what the customers' program says on its socket
  (`Serving.State`, below), and after 30 s without it the report carries `customers_api_not_running`, unless
  `cannot_catch_up` is there, until the program has served for 5 s. Where the user `torngat-tenant`
  alone is missing there is no such socket, which counts as a program that never serves.
- A joining member with no data (#404, Q381 a, Q389 b; `torngat_peer::leader::follow_named`, spawned by
  `Standby::start`): it holds no record and knows no voter, so it cannot make a round, and its listener takes only
  the leader its instruction named. If the lead has moved before its first data, it asks that leader alone
  (`Cluster.Leader`, 10 s after its start and every 10 s, each within 8 s, over a new connection from its own peer
  address) which leader it follows, while its store knows no voter, holds no `platform/raft` row and has not
  applied its own addition. The leader it names (never the asker, never the named leader itself) is held in the
  same slot as a round's introduction, on the same terms (an append or a snapshot under its id, its address taken
  before TLS, 60 s from the last answer that names it); `LEADS` ends it, and so does the member's own addition
  applied, where the named leader's rule ends. Once the member knows a voter, nothing more is taken by name and
  nothing renewed: the one held runs on under #141's terms. A named leader that is down, removed or no longer votes
  names no one; the member then logs at warn, once a minute after 60 s without data, and its listener logs the
  connections it closes for their address at warn too (once a minute) while it joins.
- Removal of a voter: one rule (`torngat_members::voter_removal`), checked by the API when the role is taken
  away (on the leader) and again by the reconciler (`membership::demotion`) at each pass: any voter, the
  first controller included, but never the last voter, nor when the voters that would remain do not have a
  majority heard from within 5 s. The leader being removed hands leadership over first (to a voter in reach and
  caught up, as for a promotion, else to one heard from; within each group a voter not itself `removing` first
  (one being removed would hand leadership over again, a second change of leader), then one whose node reports that it
  runs the controller's services (`status.runs_controller`, the node's word, sent at once when it changes; read only
  while the leader's record is `removing`; a missing or unreadable node record counts as not running: a preference
  only, #564; a staying voter without them starts them within about 1 s of becoming the leader),
  then the lowest id, so a caught-up voter being removed wins over a staying one that is behind; bounded by 10 s); of several voters
  `removing`, the first in id order that passes is taken out; one refused stays `removing` with no time limit; then the voter is taken out of the voters, kept a
  learner, in one entry; then it is removed as any learner and its record marked `removed`; its node then gets the
  leave of its membership. Each step starts from what the store and Raft say, so a crash between two is resumed
  by the next leader. Only a controller's start error that depends on the cluster (no leader known, a read behind
  the leader's read index) is tried again; any other ends the daemon, as before.
- Members speak to each other on their peer port (`crates/peer`, `proto/peer.proto` in
  `crates/proto`): Raft travels in three services, each with its own bound on a message's size
  (`Replication`: appends; `Snapshot`: snapshots in chunks, with their length and SHA-256;
  `Election`: votes, pre-votes, leader hand-over), and the `Cluster` service gives a read index
  to a member that is not the leader and takes `Recovered`, the meeting rule's call (below), from a
  recorded controller voter. A service of its own, `Customers`, takes `PassOn` from a recorded controller
  voter: a call of the customers' API that only the leader can answer (#571, `crates/peer/src/customers.rs`).
  It has its own places, 64 a member, and its sender a connection of its own; the sender sends one again once,
  and only when nothing of it was done. The leader answers it as its own customers' socket does
  (`crates/seam/src/passed_on.rs`). No program sends one yet. Each message has an envelope (peer protocol number, cluster
  uid, sender and receiver Raft ids); bodies are openraft's types in MessagePack. A member
  supports its own protocol number and the previous one, answers in the request's, and sends in
  the cluster's active number, which follows the cluster level (below). Before TLS the listener takes only
  members' addresses, and at most 4 handshakes at once from each current member's (every other
  address it takes, a former member's, a named or an introduced leader's, shares 4 more, 2 at most
  from one), each on a blocking
  thread, so that a slow key does not hold the workers that serve Raft; every call is then authorized from this
  replica's own state, before its body is read: the certificate presented (also on a resumed
  session) is valid on the replica's clock, names a member that is not removed, carries its
  recorded key, and that member is in Raft's membership with the role the call needs (a standby
  never votes nor leads); an append is then checked entry by entry before Raft sees it. A vote's
  term is bounded on both sides (at most 2^20 above the listener's own term, or above the term of
  the request an answer answers; a joining replica takes any term from its named or introduced
  leader, under the key it was named or introduced with), and an append's answer is checked against its request, before
  Raft sees them (`crates/peer/src/trust.rs`). A vote's claim of a leader hand-over, which lets
  it past the voter's leader lease, is kept only when this replica has noted that hand-over of
  that leader to that candidate (`trust::HandOvers`, shared by a replica's dialer, which notes the
  hand-overs it sends, and its listeners, which note those they take from the leader); a claim
  not noted waits up to 150 ms for it, then is dropped and the vote is an ordinary one. A
  connection is closed once no call of it would be taken, and at a maximum age; a dialer replaces
  its own before that. On a listener that takes no former address, a removed member's connection
  is kept until a call on it is refused as removed, then closed about 5 s later (5 to 10 s), or
  60 to 70 s after this replica knew of the removal without such a call (Q461 c): the member could
  not connect again to hear its refusal. The member
  records it reads come through a `Roster`: in a running member `StoredRoster`
  (`crates/peer/src/stored.rs`), the records as this replica applied them, read again at each
  change of them, so a change of kind or a removal counts there only once this replica has applied
  it. In `torngatd` (`crates/torngatd/src/member.rs`, `torngat_peer::Wired`) a member opens its
  store with this transport as its Raft network and its own records as the dialer's and the
  listener's member list, and listens on its recorded peer address. Its
  peer certificate is its member key's (`member/peer-<id>.key`, one per member id, removed with the member directory by every wipe and by `member reset`): a
  controller (the first, or a voter) signs its own with the CA it holds, a member that does not vote asks the
  controller for its first one (`IssueMemberCertificates`); both renew it after two thirds of its life, the one
  that does not vote on its peer connection to the leader (`Cluster.RenewPeer`).
  `node.json` holds a member section (version, Raft id, cluster uid, kind, a non-voting member's
  address and, until its store has applied its own addition to the membership, the leader named
  in its instruction, which a member with no data also asks which leader it follows, #404); `run` refuses a
  store whose cluster uid is not the section's, and a non-voting member whose store knows no voter
  and whose section names no leader (it lost its store: it is renewed, `torngat member renew`, or made a member again through the role).
  A member whose store cannot start runs on as a plain node, still acting on what it is told, and
  tries its store again every 30 s.
  A node told to join gets its certificate, makes an empty store with the cluster uid, writes its
  section last and restarts; told to leave, it writes its section away first, stops its store, then
  wipes it and its member certificate, and restarts as a plain node. A leave counts only for the
  cluster uid of its section.
- Operator access to tenant data requires a time-limited, tenant-visible approval.

## Host OS and lifecycle

- Immutable Debian-based image built with mkosi: read-only `/usr` verified by dm-verity, with the
  platform shipped as signed systemd-sysext layers that update without a reboot.
- Two `/usr` slots: an OS update is written to the one not running, with its signed UKI, and is
  tried once (systemd-boot boot counting). It is kept only if `torngat-boot-check` passes in that
  boot (`systemd-bless-boot`), on a member of the store with its controller, serving and scheduling
  programs up for 30 s without a restart; any failure, or a recovery key prompt the TPM would need, reboots into
  the previous version instead (`image/README.md`, "Trial boots and fallback"). Before an update
  writes anything, `crates/hostupdate` checks it against the running image: signatures by the
  image's own certificate, a newer version, the same PCR policy key and command-line rules, and
  disk layout 1. `torngatd host-update stage <dir>` (`crates/agent/src/stage`) is what calls it: it asks
  the controller for the node's target, checks the files, writes the record
  `/var/lib/torngat/host-update.json`, then the other slot, reads it back (`veritysetup verify`), asks the
  target again and only then labels the slot and installs the UKI with one try. All disk, boot partition
  and record operations go through one trait (`stage::Disk`), so the whole sequence is tested on files.
  It never reboots, and nothing re-seals or touches the TPM.
- Each node reports in its status (`status.host`) the OS and platform versions it runs, what its
  two `/usr` slots hold and which one it booted from, and its last host update (`trial`,
  `confirmed`, `staged`, `failed` after a fallback or an interrupted write, or `unknown` when it cannot tell), read from what the
  image records (os-release, the partitions under `/dev/mapper/usr`, the boot counter's EFI
  variable). The agent and the controller run the same check on it (`torngat_hostupdate::status`),
  and the controller stores it for operators to see (`torngat node list`); nothing decides from it.
  The agent sends it in each session's first `Register` as it last reported it, and again only
  when it changes.
- An administrator can set a target host version per node (`spec.host_version`, `torngat node set-host-version`,
  `PATCH /v1/platform/nodes/{node}`). A node reads its own, and only its own, with the control call `GetHostTarget`
  (authenticated like every control call). `torngatd host-update stage` installs only that exact version, read
  again before the boot entry is installed (issue 87); the controller never compares it with what the node
  reports.
- Versions are `year.release-of-the-year.revision` (`2026.1.0` is the first), and each release has a
  name. The version is the workspace's in `Cargo.toml`, the name is
  `workspace.metadata.torngat.release-name` there; the CLI, `torngatd`, the API
  (`GET /v1/version`) and the image all report them. Two major releases a year (the release of
  the year counts them, the revision is what changes in between), skip-level upgrades.
- Rolling upgrades in waves; workloads are live-migrated or restarted within tenant maintenance
  windows.

## Binary split of the node daemon (plan, issue 144)

**Status: a plan. Nothing in this section has shipped.** Today one root process, `torngatd`,
is both the agent and, on a controller, the controller. The design that follows is built in
the steps below, each in its own pull request. This section changes as the steps land.

### The two programs of a member node (step 1)

One executable, two programs in step 1. A member runs four since step 2: S2-6e took the API and the
services out of the controller program, and S2-8c the scheduling loops (below):

| Program | Command | Runs as | Holds |
|---|---|---|---|
| Agent | `torngatd run` | root, bounded to `CAP_NET_ADMIN`, `CAP_SYS_ADMIN`, `CAP_SYS_RAWIO` and `CAP_IPC_LOCK`, no new privileges, a device list, under AppArmor profiles (below) | the node's identity, the connection to the leader, host status and update, storage, instances |
| Controller | `torngatd controller` | the user `torngat-controller`, no capability | the store, the cluster CA key, the platform key, the member key (the API and the services too until S2-6e, the scheduling loops until S2-8c) |

- The controller program has its own user and its own state directory,
  `/var/lib/torngat-controller`, mode 0700, made by systemd for that user. The running
  agent never creates, fills or wipes it. The node half of set-up and restore makes the empty
  directory once, before any controller unit has run, and never opens it again. The controller
  wipes its data only on its own evidence that its membership ended, or when an operator runs
  `member reset`.
- The agent serves a local socket, `/run/torngat/agent.sock`, for the group of the controller
  user. systemd makes it (`torngatd.socket`) and passes it to the agent, which checks its owner,
  group and mode before it serves. The kernel tells the agent who connected. The protocol is versioned; the controller
  program asks, the agent answers. It carries the membership the node was given, the
  controller's reports, the relays of the peer and controller certificate requests, and the
  node's certificate request and the certificate that answers it. It carries no key and no
  signature request.
- Built, not yet used: `crates/local` holds the socket's protocol, version 1, with its known
  answers, the agent's server and the program's client. Frames have one byte of kind, four of
  length and a JSON body of at most 64 KiB. The user is checked from the kernel's credentials of
  each connection. The relays take PEM certificates and certificate requests only, so a key is
  refused when it is read. The program pins the CA certificate from its first `hello` with a
  current membership. Any change to a message raises the protocol version. The socket is wired
  in since S1-6.
- The controller program does not trust the agent. It pins the cluster CA certificate at its
  first start and refuses an answer that names another cluster. It ends its own membership
  only on the evidence of its store.
- The controller program makes its own member key, a file in its directory. Its peer
  certificate is issued for that key. The leader pins the key's hash for the member once, at
  the first issuance, and serves later requests for that member only for the pinned key.
  Renewals go over the member's own peer connection, not through the agent. Done in S1-3 on
  the single process; since S1-6 the key is in the controller's directory, and since S1-6b one per member id
  (`member/peer-<id>.key`).
- A member that does not run the controller's services serves the operators' API, in its operators' program
  since #571, with a certificate the leader issues it on its peer connection (#144 8c), for a key
  that program makes (`tls/platform-api.key` in its directory): nothing of it crosses the local socket,
  whose version stays 2.
- The cluster keys (CA key and platform key) reach a new controller over its own peer
  connection to the leader, with the conditions of today, two of them
  reworded: the caller is a current controller member presenting its pinned key, and its node's
  key is in its TPM. The boot attestation is still asked of the node through the agent during the
  call, but the agent never sees the keys. Done in S1-4 on the single process: the control call
  that carried them is removed, the call is `Cluster.TakeControllerKeys`, and the code that takes and
  writes them moved out of the agent crate (`crates/controller/src/key_files.rs`); until S1-6 it
  still runs in the node's one process.
- Where S1-6 stands (its first part, S1-6a): the programs are split, and the controller program
  runs as its user with its units (`torngat-controller.service`, and
  `torngat-controller-wipe.service`, which empties its directory as that user). The agent
  (`crates/torngatd/src/agent_side.rs`) never opens that directory; it decides from `node.json`,
  as the single process did, when the program starts, stops and is restarted, and when the wipe
  unit runs (only with the program stopped and no member section). The program
  (`crates/torngatd/src/program.rs`) refuses root, refuses a recovery cut short before it asks the
  agent (since S1-7b with exit status 78, which the agent relays as `status.controller_refusal`,
  a hint, not evidence), takes its membership from `hello` and reports its state; the agent acts on a report only
  for the section's id. The program keeps the membership of its first `hello` and ends with a
  failure when a later one names another (its unit starts it again); the agent switches the node
  to the controller's role on the program's `keys_held`, from a fresh report. A node without the
  controller's user (an older base image) runs its agent alone.
- Where S1-6 stands (S1-6b): the program keeps its own copy of its membership
  (`member/membership.json`, `crates/torngatd/src/kept.rs`: versioned, the CA pinned in it), made
  from its first `hello`; started again while the agent is away it runs on that copy, and checks
  the copy against the agent's next `hello`. Before it tells the agent that its membership may end
  (`leave_allowed`) or answers `left`, it records its evidence in the copy: its replica's records,
  the leader's refusal of it as removed, or its answer `left`; time without a leader is no
  evidence (owner's decision Q6 a). The wipe unit empties the directory only with that record, or
  with no copy and no store (the program never ran there), and removes the copy last. The member
  key is one per member id, removed with the member directory by every wipe.
- Role removal, the node's half (RR-2, #240): every end of a membership writes the mark
  `cleared_member` in `node.json` in the replace that removes the section (the id the leave named,
  the id below a later join's, or the id held on a `left`). The wipe syncs what it removed before
  it exits 0, and exits 77 without the program's evidence, 75 with its directory held, 78 with a
  recovery cut short. The agent reports `status.membership` from `node.json` and the wipes of its
  own run (`agent_side::Clearing`): `held`, `cleared` only after a wipe begun under the mark exited
  0, else `clearing` with the reason its exit status gives, `pending` before one ended, or
  `no_wipe` without the controller's user; the agent's status loop sends a change at once. The
  controller stores the report with the node, validated, with the time the registration that
  carried it arrived (`status.membership_time`: the leader's clock, set by the server, never by
  the agent; kept while the same report comes again, unless a `forced` or `forgotten` mark of
  the node is at or after it, or it is ahead of the leader's clock); the leader's removal pass
  and the member gate read it from there (RR-3, above). A restore drops every report and its
  time: a node reports again to the restored controller before it can be made a member. A
  restore and a recovery drop the compute report (`status.compute`) the same way. At
  `Register`, a compute report that decodes but fails its checks is dropped alone (the rest of
  the status is kept); a status that does not decode at all (a wrong type, for example) still
  refuses the whole `Register` as a malformed node status.
- Where S1-7 stands (S1-7a and S1-7b, `crates/torngatd/src/offline.rs`): `init`, `restore`,
  `new-recovery-code`, `set-admin-key`, `recover-store` and `member reset` run in two halves. The node half, the
  process the operator starts as root, holds the node's directory, `node.json` and the terminal,
  and opens nothing of the controller's. The controller half (`torngatd controller-half`) runs as
  a transient unit (`systemd-run --pipe`) with the controller unit's user, sandbox and
  `StateDirectory=`, and does the command's work in the controller's directory. They talk over
  the half's standard input and output; a recovery code (made by `init` or `new-recovery-code`,
  typed for `restore`) is the one secret that crosses, in a frame of its own. For `init` and
  `restore` the node half makes the node's key (only once the half runs and asked for it, after
  its checks), the join token (only its record crosses) and reads the backup (it crosses sealed);
  the controller half does the CA, the store and the backup's checks and hands back the CA, the
  node's certificate and its member section, which the node half checks before it writes
  `identity/` and `node.json`. No root process opens the controller's directory any more.
- A node learns its roles from the controller. The paths that run guests start only on a node
  with the compute role, or while instances of its own remain (see the node's
  roles under Components).
- The commands that open the store offline (set-up, restore, recovery) run in two halves of one
  command: the half that opens the controller's directory runs as the controller user.
- Last in step 1: the gate of issue 240. A role is given back to a node only once the node has
  finished removing it, including the states where the node is removed and still clearing its
  data. `torngat member remove` and `torngat node force-remove` end a wait by hand.

Limit of the member key: the peer key leaves the TPM and becomes a file. Anyone who reads the
controller's directory gets it. At the first issuance the leader cannot tell the controller
program from the agent, so an agent compromised before its node becomes a member can put its
own key in place. After the pin it cannot. Before the pin, that agent is then sent the store
and, for a controller, the cluster keys. After a certificate expires (30 days), the controller
program asks through the agent again, for the pinned key only. There is no revocation yet.
Binding the keys to the controller program through the TPM is issue 223.

### The later steps

- **Step 2:** the controller program is split into three programs: the store and the keys,
  serving, and the leader's passes over resources (below).
- **Step 3:** storage moves out of the agent. The agent then no longer needs `CAP_SYS_ADMIN`
  for storage. Network namespaces keep the need until step 4.
- **Step 4:** compute and network move out of the agent. The agent then no longer asks PID 1
  to run programs for it, and can stop being root.

### The controller's three programs (step 2)

**Status: the three programs run, and two more: the customers' API (#571, [below](#the-customers-program)) and the
operators' API ([below](#the-operators-program)); the rest of step 2 is being built.** A member node runs
`torngatd controller` (the store and the keys), since S2-6e `torngatd serve` (the control and join endpoints, the node index), and since S2-8c `torngatd schedule` (the leader's
passes). Since S2-2 the serving code (the control service, the
node index and its `Sync` streams, and since S2-3a-2 the join endpoint) reaches the store only
through the serving program's handle, `torngat_seam::Seam` (`crates/seam`), which checks every
call against its caller's lists below, and does the named operations through it: the serving
program `Volume.DestroyKey` (S2-2), the two of S2-3a-1, the join's five of S2-3a-2, a voter's
`Server.Certificate` (Q364 c) and `Volume.Key` (S2-3b); the operators' API, since it is a program
(#571), the two others of S2-2, the six on member records, `AdminKeys.Replace` and `Level.Hold`
(S2-3c). Since S2-3c the handle gives the store to nothing: no method of `Seam`
answers the store or Raft. The seam's contract exists since S2-5a
(`crates/proto/proto/seam.proto`, protocol 25 since a volume's key is asked for with the epoch of its grant (R4; 24 cut the serving program's calls (#571), 19 is #558's client secrets, 18 is #555's pages, 17 is #571's, 12 to 14 are #556 R3-5e's), with this member's peer address in `Describe`; its conversions are in
`torngat_seam::wire`), and since S2-5b a server and a client of its store calls, since S2-5c of
its operations and `Backup.Make`, since S2-5d of the eight of S2-3c (`torngat_seam::server`,
`torngat_seam::client`); since S2-6d the controller program runs the server, and since S2-6e
the serving program connects to it. The handle has two forms since S2-5d: the controller
program's server uses the first (the store in its own process), and the serving program runs on
the second, the seam's client (`Seam::connected`). Since S2-4a the handle
has its second caller, the scheduling program's (`Seam::scheduling`, `Caller::Scheduling`): its
own lists (`SCHEDULING_READS`, `SCHEDULING_WRITES`, no local get), three calls of its own (the
lead token, a barrier and a write pinned to the lead, the last two behind a fence, below), and
one question to the controller program, whether a volume's key was destroyed, answered yes or
no (Q459 a; `SchedulingQuestions`, answered by `torngat_controller::volume_keys`). Every named
operation and the read behind the leader check the caller's list of calls (the one its socket
serves) in both forms, so a scheduling handle is refused each. Since S2-5d-3 (protocol 5) the
scheduling caller has its socket too: its four calls cross it, and only its socket answers them;
since S2-6d the controller program binds it (below), and since S2-8c the scheduling program
connects to it. Since protocol 10 (#571) the handle knows two more callers, for the API's two sides:
the customers' (`Caller::Tenant`) and the operators' (`Caller::Platform`), each with its own lists
of keys to read, to write and to delete only, its own calls (`TENANT_CALLS`, `PLATFORM_CALLS`), its
own bounds and the one server certificate it may ask for. The customers' puts an organization's
state key again as it is and changes it in no other way, and the operators' a project's, beside a
suspension of it (`organization_state.rs`). What the customers' writes of an
instance, a volume, an image or a network is checked too (`customers_write.rs`): each write says the
exact state of its key, a record written again keeps its uid and, but for a short list, its status, one
of which something may be on a node is not removed, and a new one has a uid that the
controller program gave (`Seam::new_uid`, the call `Uid.New`; `issued.rs`: in memory, 4,096 at most,
10 minutes each, 50 a second, forgotten with the lead). What the serving program writes of a node's
record is checked there as well (`node_record.rs`): the record as stored, with the fields of its status
that the node reports; and of what the scheduling program writes of it, whether the leader hears the
node. The customers'
program connects as the first ([below](#the-customers-program)); the operators' program
connects as the second ([below](#the-operators-program)). The API's tests give each side's routes that
side's handle, so a route that needs a key off its side's list fails there; two do and are refused,
an instance's console and its console output, where the API finds the node itself, as it did while it ran beside
the links. Asked for on the local channel (`Consoles::by_channel`), as both programs of the API do,
they read no node and run on that side's handle. Since S2-4b
the scheduling code runs on that handle: its passes are given a context of their own
(`torngat_controller::Sched`: the scheduling handle, the liveness source, the scheduler's run, its
placements in flight and its views), not the controller; it holds no store, no key, no CA and no
link. Since S2-4c it reads liveness through an interface, `Heard` (when each node was last heard,
and since when the source has listened without a break), which since S2-8c the client of the
liveness stream fills (`Streamed`); the table it is sent is the serving program's, counted as open
no earlier than that program's present connection to the controller program
(`serve::HeardThrough`); the boot attestation reaches a node through another, `BootRelay` (`torngat_seam::relay` since
S2-6b), which the serving code's links fill, so that the boot attestation's code names no link; across the
seam it is `RelayOverSeam`, and the boot attestation's code bounds the relay's answer itself
(`PROVE_WITHIN`). Since S2-6a the serving code runs on a value of its own too
(`torngat_controller::Serving`: the serving handle, the liveness table, the links, uploads, the
leader, `Current`, the cluster uid and the control protocol numbers), not the controller: the
control service and the clean-up of uploads are given it (the node index, the `Sync` streams and the
join endpoint already took only a handle). It names no store, no key, no CA and no boot attestation, and
reaches the store only through its handle, as its `Leader` and `Current` do. The `Controller`
converts into it for the controller crate's own tests, which run both in one process. The re-signing of the
node's own certificate with the CA left the server certificates' renewer: it is a task of the
controller program's own (`own_certs::OwnNode::run`, at start and hourly:
`start_services_re_signs_its_node_s_certificate_at_start_and_hourly`).

**The three programs, since S2-8c.** The controller program's part (`start_keys_side`, then
`KeysSide::run`): the store's checks, the platform key, the `Controller`, the serving socket's
handle, `OwnNode` and its first re-signing; then the seam's three servers (`KeysSide::seam`: on the
serving socket the controller's own handle, with its operations that sign, `Volume.Key`, this node
and the backup; on the scheduling socket the scheduling code's handle; on the customers' the first
of these under that caller's lists, without `Volume.Key` and the backup (#571); one run of the program) and
their sockets, so there is none while a start waits on the cluster; then its tasks (`OwnNode::run`,
the protocol's level, the membership reconciler, the controller's own loop), which run whether the
serving program does or not, and `follow_serving`: the desk of the keys a leader needs is open, and
the node's report says that it runs the services, only while the serving program says that it serves
(`Serving.State`, Q521 a). It serves no listener but the peer listener; a controller that stood down
keeps its control endpoint, which refuses every call and names the leader (Q522 a), and binds no
socket. A member without the services binds the operators' socket alone, for its API.

The serving program (`crates/torngatd/src/serve.rs`) waits for the socket and its first `Describe`
with no port and no file of its own open, then, with the services: its server certificate asked on the handle, the control
and join endpoints, the liveness stream's socket (S2-8b, below; bound once the control endpoint listens),
the renewer, the consoles of both programs of the API (the local channel, below), the relay and `Serving.State`. It serves no
side of the API (`only_the_programs_of_the_api_serve_it`). It runs no scheduling loop
(`the_serving_program_runs_no_scheduling_loop`). A member without the services binds no serving socket, so there it waits,
and says so once an hour. It lives as long as one run of its controller program (Q519 a): it ends with
a failure on any `Fault` (another run, release, protocol, store or user, or no server once
connected) and when one of its tasks ends, and its unit starts it again. A connection that breaks and
comes back to the same run goes on. Its end changes no Raft term. It never runs as root, and its
directory holds `tls/` with its pair and nothing else: the pairs of the API and the `uploads/` of a version before #571 are
removed at its start, before it waits (`forget_the_api`).

The scheduling program (`crates/torngatd/src/schedule.rs`, S2-8c) waits for the scheduling socket
and its first `Describe` with nothing else open, then calls the serving program's liveness stream
(`Sched::streamed`) and runs the scheduling code (`Sched::run`: the round and the scheduler). A
member without the services binds no scheduling socket, so there it waits, and says so once an hour.
It too lives as long as one run of its controller program: it ends with a failure on any `Fault` of
its seam client, on a fault of the liveness client, when another program took its liveness call, and
when its loops end. A liveness stream that is away or gives no table does not end it: its passes go
on, and nothing is placed, no image import is given a node and no node is called offline until the
stream opens. Killed and started again it places nothing twice: its first barrier waits for the
former run's writes and fences the later ones out
(`the_scheduling_program_killed_mid_burst_places_nothing_twice`). Its end changes no Raft term and
hands no lead over (Q310 b; `a_leader_without_its_scheduling_program_says_so_and_keeps_the_lead`).
It never runs as root, and has no directory, no key, no listener and no network (its unit:
`PrivateNetwork=yes`, `RestrictAddressFamilies=AF_UNIX`, `IPAddressDeny=any`, and the local sockets that lead to the
network, the name resolver's among them, hidden;
`the_scheduling_unit_has_no_network_no_state_and_no_capability`). On SIGTERM it ends at once.

On a node the sockets are `/run/torngat-controller/serve/seam.sock` and
`/run/torngat-controller/schedule/seam.sock` (and since #571 `/run/torngat-controller/tenant/seam.sock`,
[below](#the-customers-program)), in directories the root steps of the controller
program's unit make (below), for the users `torngat-serving` and `torngat-scheduling`; in the test form (`--seam-dir`, which
the agent's child form passes) in directories the program makes itself, for its own user. The seam
stops before the peer listener and the store (`the_seam_stops_before_the_peer_listener_and_the_store`).
The end of a membership empties the serving program's directory too (S2-6f): once
`torngat-controller-wipe.service` exited 0, the agent starts `torngat-controller-serve-wipe.service`
(`torngatd serve-wipe`, `crates/torngatd/src/serve_wipe.rs`, as `torngat-serving`), which stops the
serving program if it runs, refuses while the controller program's `member/` is there, and removes
`tls/` (and `uploads/`, where a version before #571 left it); the membership is `cleared` only once both exited 0, and either directory
found without a member section at the agent's start has both run again. `torngatd member reset`
starts the same unit once its controller half wiped. The controller's wipe also removes the
`uploads/` a release before the serving program left in the controller program's directory. The test
`crates/torngatd/tests/store_sides.rs` (below) maps the code onto this description. The rest is built
in the pull requests of #144 step 2, each of which updates this section. Decided by the owner on #144: Q284
to Q292, Q289 e (the names), Q309 to Q313, Q320 to Q325, Q330 to Q332, Q363, Q368, Q398 (where
S2-3c's operations are: plain functions in `crates/seam`) and Q399 (what the removal's mark checks).

"Controller" stays the node role. The three programs are one executable:

| | Controller program | Serving program | Scheduling program |
|---|---|---|---|
| Command | `torngatd controller` (unchanged) | `torngatd serve` | `torngatd schedule` |
| Unit | `torngat-controller.service` (unchanged) | `torngat-controller-serve.service` | `torngat-controller-schedule.service` |
| User | `torngat-controller` (unchanged) | `torngat-serving` | `torngat-scheduling` |
| State directory | `/var/lib/torngat-controller` (unchanged): the store, the CA key, the platform key, the member key, the recovery state | `/var/lib/torngat-controller-serve`: its server key and certificate (`tls/`) | none |
| Network | the peer port only | the control endpoint, the join endpoint (the API's listeners: the two programs of the API, below) | none |
| Holds | Raft, the state machine, both keys, the member roster | the node index, the links to nodes, the per-address limits | the leader's passes (scheduler, deletes, disks, storage, interfaces, images, operations, the removal of compute, reachability) and the liveness table |
| Never | a listener a client or a node can reach | a store file, a Raft vote, the CA key, the platform key | any key, any store file, any listener, any network socket |
| Started by | the agent | the controller program's unit | the controller program's unit |

- **The seam.** The serving and scheduling programs reach the store only through the controller
  program, over gRPC on a Unix socket of their own, the version of the three matched exactly
  (Q288 a). The controller program binds each socket itself, in a directory a root step of its
  unit makes with that client's group (directory 2750, socket 0660; Q410 b), knows its caller by
  the socket and checks the kernel's credentials. Since S2-6d the unit's root steps
  (`ExecStartPre=+/usr/bin/install -d`) make `/run/torngat-controller` (root, 0755), then in it
  `serve` (`torngat-controller`, group `torngat-serving`, 2750) and `schedule` (the same with the
  group `torngat-scheduling` since S2-8c), and since #571 `platform` (group `torngat-platform`), `tenant` (group `torngat-tenant`), and the
  directories of the two API programs' own sockets, `uploads-platform` and `uploads-tenant`
  (`torngat-platform` and `torngat-tenant`, group `torngat-serving`; the two steps for the customers'
  program alone may fail); with the parent root's, a link put
  where a step works (GNU `install -d` follows it and changes its target) can only be root's.
  `/run` is read-only to the program (`ReadOnlyPaths=/run`) but for its own four, not the `uploads-` two
  (`ReadWritePaths=`, each marked `-`: systemd sets up the namespace for the root steps too, before
  they made them). The program checks each directory's group against that of its client's user
  in `/etc/passwd`, and admits that user only. The users are in the base image's `sysusers.d`
  (`the_seam_s_directories_are_made_by_root_in_a_directory_of_root_s`).
  The controller's unit wants the other programs' units (`Wants=`, not `Requires=`: one that
  cannot start does not keep the store from starting), and nothing else starts them
  (`only_the_controller_program_s_unit_starts_the_serving_program`,
  `only_the_controller_program_s_unit_starts_the_scheduling_program`,
  `only_the_controller_program_s_unit_starts_the_operators_program`,
  `only_the_controller_program_s_unit_starts_the_customers_program`). The scheduling program's unit
  is the serving program's line by line but for its network and its directory, which it lacks, and
  the host's shared memory and message queues, which it does not see (`PrivateIPC=yes`); it
  is ordered after the serving program's, so that it stops first. The serving program's unit
  (S2-6e) has no `[Install]`, names the controller program's under `After=` and `PartOf=` only, so
  that a stop or a restart of that unit takes it along and stops it first; its three root steps make
  the socket directories of the liveness stream (S2-8b, below) and of the consoles (#571, the local
  channel below: `console-platform` for the operators' program, `console` for the customers'); its sandbox is the controller program's, with `/run` read-only but for those three
  directories and that program's directory hidden
  (`the_serving_unit_runs_it_as_its_own_user_without_the_controller_s_state`,
  `the_liveness_directory_is_made_by_root`). Since S2-8d no unit of the three programs, of the
  wipes or of the offline commands' controller half sees the host's IPC namespace, `/dev/shm` or
  `/dev/mqueue`, which `PrivateDevices=yes` leaves writable; `image/test/hardening.sh` scenario
  `unit` checks the three running programs on a node.
  It offers reads and watches, writes under the caller's list of key prefixes, and, to the serving
  program only, named operations. The scheduling program has no operation that uses a key or signs:
  it may ask one question, whether a volume's key was destroyed, and is answered yes or no (Q459 a);
  its own calls are the lead token, the barrier and the write pinned to the lead (S2-4a; on its
  socket since S2-5d-3, protocol 5, with the question). The contract (`seam.proto`, S2-5a):
  two services, `Store` and `Operations`, each answer `ok` or the error it had in one process
  inside the message; one protocol number, raised by every change of the file and refused before
  the body when another (`FAILED_PRECONDITION`, with the server's number); a bound per message,
  checked before decoding, the largest within tonic's default limit; at most 64 prefixes in a
  read or a watch; nothing unset or unknown taken as a default. Which caller may make which call
  is enforced by the server per call, before the body: an allow-list of calls per socket, any
  other refused `PERMISSION_DENIED`. Every call but `Describe` names the store its client was
  described (the cluster's uid and the replica's id, S2-5d); the server refuses another, or none,
  before the body (`FAILED_PRECONDITION`), and the client's program ends on it, as on another
  protocol number, so that a client never goes on against a controller program that came back
  restored or joined again under it. `Describe` also says whether the controller program has the
  operations that sign. Since S2-6b (protocol 6, owner's decision Q519 a) `Describe` also gives
  the controller program's mode (with the services or without), its release and its run (a
  random id made once per program start, `server::Program`): a client of another release ends
  its program at its connection, and every call names the run it connected to
  (`torngat-seam-run`), refused before the body when it names another or none, after the
  store's check, so that a serving program never goes on against a controller program started
  again (`Fault::OtherRun`), while one that reconnects to the same run goes on. Two services are
  asked the other way, on the serving socket (the scheduling socket refuses both by name):
  `Relay.ProveBoot`, the boot attestation's relay, whose requests the controller program sends and the
  serving program answers with its links (`torngat_seam::relay`: `RelayOverSeam` on the
  controller program's side, `Client::serve_relay` on the other; one call at a time, a newer one
  replacing the older, which ends `ABORTED`, 64 requests in flight, a proof bound to the call
  and the stream of the node's last proof it carried, by a stream number of the controller
  program's own; the controller program makes the relay and gives it to its server,
  `Server::with_relay`, and to its boot attestation); and `Serving.State`, a stream on which the
  serving program says whether it serves, `false` once it ends in any way (`Server::serving`). Since protocol 17
  (#571) the customers' program says the same on its own socket, once its listeners are open
  (`Client::report_customers`).
  Since protocol 16 (#571) the scheduling socket has one of the kind too, and the serving socket
  not: on `Scheduling.State` the scheduling program says its scheduler's state, the controller
  program keeps the last in memory (`SchedulerSays`, one given to the handles of its sockets with
  `Seam::with_scheduler_says`), and `Seam::scheduler_state` answers it to the operators'
  program, or that no scheduling program has run for 5 s, since when: `status.scheduler`.
  The scheduling program opens its call again 50 ms after it ended, and ends itself once another
  program's replaced it. A call whose program is gone ends at once, whatever states it left unread.
  None of these calls is bound by the 30 s of a call (the server answers the head at once and a task
  holds the call), and the server sends HTTP/2 keepalives, so a program that hangs ends its
  calls. A member without the CA answers `Server.Certificate`'s
  role `platform` by asking its leader (`torngat_seam::FromLeader`) and refuses the others; across the
  socket the client always asks the server. `Server::new` refuses a handle of the second form.
  Zero counts and times mean what they mean to the store in
  one process, and every call is answered within 30 s. For a write or an
  operation, any status in place of the answer, and a write's `unavailable`, `closed`, `raft` or
  `io`, is an unknown outcome to the client, never a refusal; the client checks sizes before it
  encodes, so that a refusal of one process stays that refusal. A write or an operation the
  server began runs to its end when its caller goes away (Q413 a). A watch takes progress
  requests: a mark i says every group of the watch up to entry i was sent (a lower bound, never
  going down, in the log's numbering), so that the scheduler can know its view caught up
  (Q403 a). The server also marks each write of a connection on that connection's watches, and
  the client returns a write only once its watches have its mark: a write's own change is in
  each of its client's watches when it returns, as in one process. An operation sends no mark:
  what it wrote may reach a watch after its answer, and a caller that must see it reads (none of
  the serving program's callers reads its watch after an operation; the node index asks a mark for the
  read index it takes itself as current at, a read index of the leader or its own confirmation's). A watch's server takes a
  group from the store's watch only once its client's queue has room, so a slow reader lags
  where a watch in one process lags. A lost connection, or a server that stops, ends a watch
  with `WatchLagged` (list again); without a connection the client's view knows no leader, and
  HTTP/2's keepalive (a ping every second, three to answer) notices a server that hangs. Bounds
  per caller (`torngat_seam::bounds`; S2-7 sets the values from load runs): 2 connections, 1,024
  calls in flight and 16 watches and 2 views per connection, 4 full readings per socket, 64
  progress requests waiting per watch, and 2,048 writes and operations running per socket, every
  connection together, also those of a connection that was cut (so a client that reconnects
  gets no room past them); one over is refused at once (`RESOURCE_EXHAUSTED`), and the client
  waits on its side. A call holds its place until HTTP/2 has taken the last chunk of its answer, not only
  until it is made (that chunk can then still wait for the client; the connection's streams bound such answers);
  the client's write holds its own until the write ends, also when its caller goes away, so that
  a write of a client of this version is not refused while both sides give their places back
  together; an operation likewise (S2-5c), each refusal inside its answer, never a status (no
  operation answers `FAILED_PRECONDITION`, the refusal of the protocol number or of the store, on
  which the client's program ends). They do not always: a read its caller cancels gives the
  client's place back before the server has seen the stream reset; a call the server's 30 s cuts
  gives the client's place back while the server's task holds its own until the call ends; and
  the calls of a cut connection run on while the client sends on a new one. A call sent then can
  be refused (`RESOURCE_EXHAUSTED`, `Unavailable` to its caller). A lost answer of an operation is
  `OpError::Store(Unavailable)`, `Volume.Key`'s counted 2 writes, also when the call never left
  (the client cannot tell). A request over its message's bound is refused by the client unsent
  (`OpError::Invalid`): the join endpoint's bounds are below it, but the control service's CSR
  or certificate DER over 64 KiB is refused with the client's text, not the operation's.
  `Store.ReadSet` (protocol 7, #556 R3-5b; not the scheduling caller's, `Seam::read_set`) reads up to
  16 keys and every key under up to 8 prefixes from one view, behind a read index of the leader
  asked after the call, on any replica: every key and prefix checked against the caller's read list
  before anything is asked, at most 256 rows under each prefix and 2.25 MiB of keys and values in
  all, one message, whole or an error that names the bound passed. It is a call among the calls in
  flight, not a full reading. The API's gate reads with it what a decision needs.
  `Backup.Make` is a stream: its length, then chunks of at most 1 MiB that must add up to it; one
  at a time on the server, a second answered `conflict` with the API's text, and one of the 4
  full readings until its last part has left the server's queue for the transport. Its head is
  sent at once and its parts as the backup is made (2 queued and 1 being sent at most), so the
  call's 30 s does not cut a backup, and the server holds the sealed backup once, not a second
  copy in parts. The places are the backup's task's alone: a part not queued within 30 s, or the
  last parts not taken within 30 s more (each part has its own 30 s, the whole backup no bound;
  a caller that does not read, also of a small backup), a caller gone or
  a backup that panics ends the task, which drops the parts queued, ends the answer (at once if
  it is being read) and gives the places back; the answer itself holds only a place among its
  connection's calls until it is dropped. The server's HTTP/2 limits are the
  peer listener's (`torngat_proto::http2`). When the server stops it lets calls end and waits
  for the writes and operations still running (also those whose caller went away), 30 s in all,
  then cuts the connections and removes its socket's file; one still running past that is
  logged and ends on its own, so the store must outlive the server (the controller program stops
  its servers before its peer listener and its store, S2-6d; the process's exit cuts it as a crash
  would). Its scheduler needs two
  calls of the store beyond reads, watches and conditional writes (#157 PR B1): a barrier
  (`Store::barrier`) and a write pinned to the lead it confirmed (`Store::lead_token`,
  `Store::transact_in`). Since S2-4a the scheduling caller's handle has both
  (`Seam::lead_token`, `Seam::barrier`, `Seam::transact_in`; refused to the serving caller),
  the last two with a fence (`torngat_seam::Fence`: the scheduling program's run id and the
  number of the view a placement was decided from; Q402 a). The fence's table
  (`crates/seam/src/fence.rs`, shared by the clones of one scheduling handle) refuses a barrier
  of a run it saw replaced (the last 16 remembered) or of an older view of the current run;
  otherwise the barrier's pair becomes the current one, every pinned write of another pair is
  refused from then on, and the barrier waits until those let in before have ended before the
  store's barrier; a barrier replaced while it waits is refused and sends nothing, and the wait
  and the store's barrier together take at most the store's write timeout (`Unavailable` after).
  A barrier replaced after the store's barrier was sent is refused too, when the store answers
  (the store's barrier was sent); only the last barrier asked makes its pair ready, also when an
  earlier one of the same pair is still pending. A pinned write is refused unless its pair is the
  current one and that pair's barrier answered, before anything is sent. The order is the
  table's own, not the lead token's. Since S2-4b there is one table per store in a process: every
  scheduling handle on a store, its clones and a second `Seam::scheduling` alike, shares it
  (`fence::Table::of`, which knows a store by its Raft's settings and drops a table once no
  handle holds it). The handle's watch has `Watch::reached(index, by)` (Q403 a): at once
  in the first form, where the store queues a change before Raft records it applied.
  **Across the socket (S2-5d-3, protocol 5).** The scheduling caller's four calls are on its
  socket's list (`SCHEDULING_CALLS`) and only there: the serving socket refuses them by name, and
  a handle of either form refuses a call its caller's list does not hold before sending it. A
  client is made for one caller (`client::Config::caller`): `Describe` names it, the server
  answers its own, and a client that finds another caller's socket does not connect
  (`Fault::OtherCaller`); its bounds are its caller's (`bounds::Bounds::of`: the scheduling
  caller's are 192 calls in flight on a connection, the scheduler's two windows of 64 and 64 more
  for the round's passes, and 8 watches; the operators' API's 256 calls and 2 full readings;
  the serving caller's (#571) and
  the customers' API's no backup; the rest as the serving caller's). The fence's pair and
  the lead cross with each barrier and pinned write (`Fence`, a run's 16 bytes and the view's
  number; `Lead`, the token's two parts, `LeadToken::parts`, which is the whole of it); the
  fence stays behind the server's handle of the first form, so its rules are the same in one
  process and across the socket. A lead made up from parts is no capability: a write pinned to
  it is refused (`NotLeader`) unless it is the replica's committed leader id, that is, the real
  lead: a lead from parts is never more than `LeadToken` gives. A barrier or a
  pinned write whose answer is lost is an unknown outcome to the client, never sent again by it;
  on the controller program it runs to its end (Q413 a), and the next barrier waits for it or it
  was refused. A watch's request stream stays open while the watch lives: `reached` sends
  `progress(index)` on it and waits for a mark of at least `index`, which the server sends on
  the watch's own stream only after its replica applied the index and every change of the
  watch up to it was sent, and which the client's one reader takes only after it queued the
  changes before it (the order etcd's progress notifications came to). The seam must also carry
  the scheduler's state (#157 PR B2), told by the scheduling program and read by the operators' API
  for `status.scheduler`: since #571 AS-3 it does (`Scheduling.State`, `Scheduler.State`, above).
  Since S2-5d the client is the second form of `Seam`, one type with the first: the serving code
  compiles against it unchanged and runs over either. The second form holds no store, checks no
  list of keys and takes no operation of its own (`with_operations` and the two others leave it
  as it is): the server's handle, of the first form, does both; it checks only its caller's list
  of calls before it sends one. `watch_any` and `local_get` are
  asynchronous in both forms (the first makes its blocking local read off the async threads), and
  give one `Watch` and one `LocalRead` of the seam's crate; the view and its changes come from
  what `Describe` and the last view said, and fail closed without a connection. Over the second
  form the node index treats a watch it cannot open as a read that failed and tries again; only a
  refusal for its read list, or a store that closed, ends its task. A `Members.MakeController`
  whose answer is lost is read again and asked once more in the same request (Q450 b), and a
  refusal then keeps the roles (Q456 a: the first write may still land); the other operations
  answer `503` at their first unknown outcome. After a fault (another protocol number, another
  store, another user; a client that finds another caller's socket does not connect), met by
  the view's stream or by a call, the client no longer follows the view, and the fault can be
  awaited (`Client::faulted`); the program it is of ends on it. The operators' handle alone carries
  `Backup.Make` (`Backup::through`).
- **Named operations** (the only way to the keys): `Join.*` (`Join.FileKey`, `Join.Begin`,
  `Join.Finish`, `Join.Resume`, `Join.RenewWithToken`), `Node.RenewCertificate`, `Member.FirstCertificates`, `Volume.Key`, `Server.Certificate`,
  `Backup.Make`, `Members.*` (`Members.Create`, `Members.MarkRemoving`, `Members.Renew`,
  `Members.SetAddress`, `Members.MakeController`, `Members.EndWait`: one per write of a member
  record), `AdminKeys.Replace`,
  `Level.Hold`, `Provider.SealSecret` and `Provider.OpenSecret` (#558, the client secret of an organization's identity
  provider, asked by the customers' API), and `Node.ProveBoot` asked the other way, by the controller program of the
  serving program, which relays it to the node. The controller program checks each one's
  evidence itself. `Backup.Make` (Q383 c, S2-5c) is a trait of the seam, `BackupOperations`,
  implemented by `torngatd`'s `Backups` (it confirms its own leadership and seals for the
  recovery code) and given to the API's handle. On the seam's wire since S2-5c: the S2-2 three,
  the signing two, the join's five, `Server.Certificate`, `Volume.Key` and `Backup.Make`; the
  S2-3c eight since S2-5d, `Node.ProveBoot` since S2-6b in a service of its own, `Relay`, and
  `Project.End` since #555 R3-3c (pinned by
  `the_list_of_operations_is_pinned`). It takes its caller's word for the rest (Q286 a): a taken-over
  operators' program can do what the administrator can. A serving program no longer can since its lists were cut to
  what it does (#571): what one that is taken over can still do is in docs/SECURITY-NOTES.md, call by call.
- **The operations of S2-2** (no key involved; owner's decisions Q320 a, Q322 a, Q323 a,
  Q332 a; built, in `crates/seam/src/operations/`): `Volume.DestroyKey` (the last step of a
  volume's deletion: refused unless the uid's key record, when there is one, names the volume
  asked for, and that volume is of that uid and being deleted, or, with a key record, gone; then
  its key record is emptied, or a tombstone written so that no key is ever made for the uid),
  `Node.RenewalToken` (puts a renewal token's record, the hash of its secret and its times, in
  a node's identity: refused for the controller's own node, a node with no record, one being
  removed, one with no identity, and a record the API does not make) and `Node.Remove` (the last step of a node's removal:
  refused for the controller's own node, a node not decommissioned and a node anything is still
  on, checked again on its own reads; then the identity, the boot record, the record and the
  removal record of `compute` go in one write). Limit (Q330 a): the program that asks writes
  records these checks read, so one that is taken over can write them first: the serving program a
  volume's phase, and so have a volume's key destroyed; the operators' program a node's phase, and
  so have a node removed (#571: `Node.Remove` and `Node.RenewalToken` are that program's alone).
  What neither can do is write a key record or an identity itself.
- **The end of a project** (#555 R3-3c; built, `crates/seam/src/operations/project.rs`):
  `Project.End` takes a project, its uid and the revision its state key got when it was marked
  `deleting`, and on its own reads checks the state key, that no suspension is on the project, that no
  volume object is in it,
  and that no volume key record that still holds a key names the project's key or its path (all
  of `keys/volumes/` is read, in pages; a record that does not decode refuses the end, unless it
  is damaged in today's form and says that it is of another project and under another key). Then one
  transaction, on the state key and the project's key record as read and still no suspension, puts a tombstone in the key
  record's place and deletes the project's record and its state key. A volume's key record is made
  only on the revision of an *active* state key, so none can appear while the end reads. A key
  record made for another path stays, and only the asked path ends (Q665 b); so it is when there is
  no key record yet and the uid is that of a project of `system` (#553). The serving program
  may ask it, one at a time on a socket, and each side of the API for the projects it serves (#553: the
  operators' for those of `system`, the customers' for the rest). Limits: docs/SECURITY-NOTES.md, **storage**.
- **The operations of S2-3c** (owner's decisions Q363 a, Q368 a, Q398 b, Q399 a; built,
  in `crates/seam/src/operations/`, plain functions like those of S2-2, asked through methods of
  `Seam` that take and answer plain data): the six on member records (`members.rs`),
  `AdminKeys.Replace` with the administrator keys' stored format (`admin_keys.rs`, re-exported
  by the API under its old names) and `Level.Hold` (`level.rs`). The API keeps its loop over a
  node's roles, its undo and its checks and messages, which answer first; each operation checks
  again on its own reads, and what changed since the API read it is `Conflict`, which the loop
  reads again (the re-check narrows the window and does not close it: the node is read again,
  but the write has no condition on the node record's revision). `Members.Create` runs the
  grant's checks and the member gate itself and takes the record's key from the node's
  identity; `Members.MakeController` runs a controller's checks again, and a refusal once the
  roles are stored undoes the update as an address not applied does (the node keeps
  `standby-controller` and its record); `Members.MarkRemoving` checks only that the node no
  longer holds the record's role (the voter rule stays the reconciler's, on its own Raft view);
  `AdminKeys.Replace` writes only over the revision read. Limit (S2-N7): the controller
  program takes the word of the program that asks for who asked (since #571 the operators' API, and
  no other may ask these) and reads node records that this program writes, so a taken-over one can
  have a member made or marked by writing a node's roles first, have any reachable peer address set on
  a member still `adding` by writing the node's `spec.peer_address` first (its pinned peer key still
  decides who may answer there), replace the administrator keys, end a wait under any fingerprint
  and set the hold. The serving program writes node records too, but only what a node reports, no
  role and no `spec.peer_address` (`crates/seam/src/node_record.rs`).
- **The operations that sign** (S2-3a-1, owner's decisions Q363 a, Q365 c, Q366 a; built, in
  one process): `Node.RenewCertificate` and `Member.FirstCertificates`. `crates/seam` defines
  them (`torngat_seam::Operations`); `torngat_controller::signing::Signing` implements them with
  the store and the CA, and `Controller::with_ca` gives that implementation to the controller's
  handle. The control service asks them on the handle and names no CA
  (`the_serving_control_code_names_no_ca`); a handle without them refuses both as a controller
  without the CA did (`UNIMPLEMENTED`). The control service still authenticates the caller,
  checks the version and counts the attempt (one a minute per node); the operation does the
  rest on its own reads. `Node.RenewCertificate` takes the node's name, the id of the caller's
  enrollment and the CSR: it reads the identity and the node record itself, refuses a node
  being removed, an identity of another enrollment and a CSR of another key, and writes the
  new expiry on the condition of the identity it read. `Member.FirstCertificates` takes the
  node's name, the certificate it authenticated with and its CSRs, and is
  `member_certs::issue` (the pin first, then the signature). An answer is a chain and its
  expiry, never a private key. Every code and message a node gets is the one it got before.
  Limit (S2-N7): the controller program does not see the TLS session, so it takes the serving
  program's word for the caller's name, enrollment id and certificate: a taken-over serving
  program can have a certificate signed for a node's recorded key from a CSR it has seen
  (useless without that key), and its own peer key pinned for a member not pinned yet.
- **The join's operations** (S2-3a-2, owner's decisions Q371 a, Q372 a; built, in one process):
  one for each RPC of the join endpoint, `Join.FileKey` (`Join`, a key in a file), `Join.Begin`
  (`BeginTpmJoin`), `Join.Finish` (`FinishTpmJoin`), `Join.Resume` (`ResumeJoin`) and
  `Join.RenewWithToken` (`RenewWithToken`), on the same trait and the same `Signing` as the
  operations that sign (`crates/controller/src/join.rs` is the operations' half). The join
  service (`crates/controller/src/join_service.rs`, the serving program's) keeps the endpoint:
  TLS without a client certificate and the pass to the leader, its bounds (handshakes, calls at
  once, message sizes, 30 s a call), the version check, the node name's parse, and the attempt
  limit of `RenewWithToken` (one a minute per address). It moves the secrets a node sends (a join
  token's secret, a renewal token, the TPM's activated secret) into erasing values
  (`torngat_seam::Secret`), gives the operation the request and the caller's address, and
  answers its refusal with the code and the message of before. It names no CA, no store, no
  vendor root and no record. Each operation does everything else, in the order the endpoint did:
  the CSR, both policies, the join token against its record, the root disk's value (sent as the
  node's number), the vendor roots and the TPM's proof, the boot attestation, the token's expiry at the
  finish, the leadership before the signature, the one write; a resume reads the identity
  itself; a renewal token is parsed and redeemed there. The table of open TPM challenges is the
  controller program's memory: one per controller, whatever endpoint began a challenge. The
  operation writes the join's log lines, with the caller's address as the serving program says
  it (for the log only, it decides nothing). Limit (S2-N7): the serving program ends the join's
  TLS (Q290 a), so the tokens pass through it before the operation checks them; a taken-over
  serving program can use a token it sees for a key of its own, and the attempt limit and the
  endpoint's bounds are its own: the operations have none.
- **The server certificates' operation** (Q364 c; built, asked by the serving program over the seam): `Server.Certificate`,
  on the same trait and the same `Signing`, for a voter's own three server certificates
  (`controller.torngat`, the control and join endpoints'; `api.torngat`, the customers' API's
  listeners'; `platform.torngat`, the operators' API's, #571); a caller is given its own role's
  only.
  It takes a role (one of three, by type) and a CSR of the caller's key, and answers a chain and
  its expiry: `torngat_controller::signing::server_certificate` signs with
  `Ca::sign_server_csr`, from its own clock, the certificate the CA made from the key itself
  before (same profile, held to the same bytes by a known answer). The serving half,
  `crates/torngatd/src/certs.rs`, names no CA: it makes and keeps the keys, asks on its
  program's handle when a pair is missing at start or a certificate is due (two
  thirds of its life, or expired; at start and hourly), checks the answer's leaf (the key asked
  for, the cluster CA, exactly one subject-alternative-name entry that is a DNS name equal to the
  role's, valid now), then writes and presents it as before. A controller that stood down
  (`run_void`) has no store and so no handle: it calls the same function with the CA it loads.
  What the controller program still signs outside the handle is in
  `crates/torngatd/src/own_certs.rs`: its own node's certificate. No leader guard, by design: every voter serves both roles, a
  controller promoted makes its first pair while still a learner, and a leader just deposed
  must still renew. Limit (S2-N7): the operation checks the CSR and nothing else and has no
  bound, so a taken-over program can have its own names signed for a key of its own, as
  often as it asks: the operators' program `platform.torngat`, the customers' `api.torngat`, the serving program
  `controller.torngat`. The member's form (a member without the CA,
  which asks the leader on its peer connection) is on the seam since S2-6b
  (`torngat_seam::FromLeader`), and its operators' program uses it since #571.
- **The operation that uses the platform key** (S2-3b, owner's decisions Q363 a, Q365 c,
  Q367 a; built): `Volume.Key`, defined in `crates/seam` (`torngat_seam::PlatformKeyOperations`),
  implemented in `crates/controller/src/volume_keys.rs` (`VolumeKeys`, with the store and the
  platform key) and given to every controller's handle by `Controller::new` (a controller without
  the CA too: not a method of the operations that sign). The control service's `GetVolumeKey`
  authenticates the node, takes a place of its writing calls, parses the request, asks the
  operation with the node's name, the id of its enrollment and the volume, charges the writes the
  answer counts to the node's budget, and answers the key or the refusal; it names no platform
  key and not the release rule. The operation checks on its own reads, in the order the endpoint
  did (the volume on the caller's pool by its id, the node in service, the volume in use and
  attached or being imported or filled, a formatted volume without a key record, a tombstone),
  finds the project's key by the project's uid (below), makes its record and the volume's with
  `Absent` (a tombstone written meanwhile wins), confirms its leadership, unwraps the key, logs
  it given or refused, and answers the key (erased when dropped, never shown) or the refusal, with
  the number of writes it proposed (0 to 2, a lost race and a refused call included). Every code
  and message a node gets is the one it got before (but for a project's key since #555, below).
  Limit (S2-N7): the controller program takes the serving program's word for the caller, and every
  fact it checks is in a record the serving program writes; a taken-over serving program can obtain
  the key of any volume whose key record is not a tombstone, one call at a time, each logged, by
  rewriting first the volume's record (its phase, deletion, attachment and pool) and its pool's
  `node` and `node_uid`, and can have a key made for a volume whose key record is missing by
  clearing `formatted` and `format_started` in the volume's record; it cannot write a key record or
  a tombstone. The operation has no limit of its own on calls.
  *Project keys go by uid* (#555): the record is at `keys/projects/<project uid>`
  (`ProjectKeyRecord`, `crates/seam/src/project_key.rs`, format version 1: live, with the scope it
  was made for, or a tombstone), and the uid is part of what the wrapped key is bound to.
  `Volume.Key` reads the uid in the project's state key (`tenancy/state/...`, which the serving
  program writes), uses a key only for the scope in its record and for a volume whose key record
  names it, and makes a record, the project's or the volume's, only while the project is active, in
  one transaction on the state key as read. A key that is there is given in a project being deleted
  too. A write that lost its race is tried again after new reads, two writes a call at most. The key
  of the platform's own volumes stays at `keys/projects/platform`, by name. Nothing reads a record
  made under a project's name before. `Project.End` (above) destroys a project's key: its record is
  a tombstone from then on, and no key is made under its uid again.
- **Liveness** lives in the scheduling program; the serving program streams which nodes it
  heard, every 500 ms, on a socket of its own (Q311 a). The contract is built (S2-8a), and the
  serving program serves it (S2-8b) to the scheduling program (S2-8c), whose passes read nothing
  else: `heard.proto` (package `torngat.heard.v1`, its own protocol
  number 2, `heard.proto.hashes`, known answers), one call that streams down, `Heard.Listen`. The
  serving program binds `heard.sock` with the seam's own socket code (`Socket::bind_named`, the
  accept loop `Socket::admit`: the directory's owner, group and mode checked, the scheduling
  user alone admitted by the kernel's credentials before a byte is read) and serves its table
  (`torngat_seam::heard::Server`, `Liveness` as a `heard::Table`: the nodes counted after a
  mark): `opening`, the whole table, `opened`, then a batch every 500 ms, also an empty one. Its
  times are stamps of the host's monotonic clock (`CLOCK_MONOTONIC`, which `Instant` reads on
  Linux), so an instant means the same to both programs. The protocol number and the release
  are matched before the body (`FAILED_PRECONDITION`, and the client's program ends); a newer
  call replaces the older (`ABORTED`, its client ends); a message the transport does not take in
  5 s ends the call (the client's windows are 64 KiB). Up the call goes one empty message: the
  scheduler's state went with it until protocol 2 (#571 AS-3), which goes to the controller program.
  The client (`torngat_seam::heard::Listener`, the `Streamed` source of `Heard` in the
  controller crate) cannot tell (`since` `None`, no node heard) without a call or before its
  `opened`; at `opened` it takes the table whole and its opening is that moment on its own
  clock, later after every gap; a batch sent more than 2 s before it is read, a batch sent or a
  node heard more than 100 ms ahead of its clock, a table of more than 65,536 nodes, or 2 s
  without a message, breaks the call, and it calls again (100 ms to 2 s apart). Once its last
  message is more than 2 s old it cannot tell, also before its reader runs. The reachability
  pass counts from the later of its caller's time and the source's opening when it starts, reads
  each node's time before the source's opening, and ends once that opening is later.
  Since S2-8b the serving program serves it in mode services only, on
  `/run/torngat-controller/heard/heard.sock`: the directory (`torngat-serving`, group
  `torngat-scheduling`, 2750) is made by a root step of its unit, the program binds the
  socket in it once the control endpoint listens (`seam_sockets::bind_heard`; in the test form in
  `heard` of the `--seam-dir`, made by itself) and removes it at its stop. It is one of the
  program's tasks: a start that cannot bind it fails, and the program ends once it is not served.
  The whole table is read, for a call's opening, at most once each
  100 ms, however many calls there are (`Timing::open_every`,
  `the_whole_table_is_read_at_a_bounded_rate`). The stream
  says nothing of a time that may lack heartbeats (`Table::since`): a call is ended
  (`UNAVAILABLE`), or not opened, while the serving program has no connection to its controller
  program, once that connection is a later one, or, on a controller that takes itself for the
  leader, while no confirmation over the serving socket started in the last 10 s
  (`CONFIRM_GRACE`) and was answered within 3 s (`CONFIRMED_FOR`), and once the run of such
  confirmations is a later one (`Current::unbroken_since`): that socket's calls fail or wait then,
  the scheduling socket's may not. The client calls again, so its opening is after the gap.
- **The local channel for consoles and finished uploads** (#571 AS-4): on a controller the serving
  program and each of the two programs of the API serve one socket to the other and ask on the other's: the only way between
  them. Its contract is `console.proto` (its own
  protocol number 2, the release matched), its code `torngat_seam::channel`, over two sockets for each side of the API,
  bound with the seam's code:
  - *Consoles*, served by the node-facing program (`/run/torngat-controller/console/console.sock`, the
    directory made by a root step of its unit) to the customers' program, and in `console-platform/` beside it to the
    operators':
    `Output` and `Session`. The caller names an instance; the server reads the instance and its
    node's record itself and asks the link of the node that holds the instance's `node_uid`
    (`crates/controller/src/local_channel.rs`), once, when it opens; a caller that knows the
    instance's id says it, and another of the same names is not found. A socket serves one side of the
    API: an instance of a project of `system` is not found on the customers', and no other is on the operators'. Each program asks
    on its own (`Consoles::by_channel`, `crates/apiserver/src/console.rs`), and its API answers a refusal as where
    an API finds the node itself. At most 64 sessions and 16
    outputs at once on each, one more refused; pieces of 4 KiB, each taken within 60 s; a session ends on
    both sides when either ends or stops, and its client can tell the node's end (close code 1000)
    from the loss of the node-facing program or of its link to the node (1012). A socket that cannot be bound, or whose server ended,
    is bound again every 30 s (`keep_consoles`), and the program goes on without it meanwhile.
  - *The instances on a node*, served beside the consoles on the operators' socket only (`InstancesOn`, on the
    same connection): what the serving program's node index holds of at most 1,024 nodes, so that the operators'
    program, which has no index, reads nothing of every instance to show what holds a removal of `compute`. An
    answer is whole or none, and with none that program reads the store.
  - *Finished uploads*, served by each API program (the customers' program:
    `/run/torngat-controller/uploads-tenant/uploads.sock`, the operators' `uploads-platform/uploads.sock`) to the node-facing one:
    `Finished(image, offset)`. The server opens the file without following a link and sends whole
    chunks of 1 MiB, 8 files at once; a ninth waits at most 12 minutes, its answer's head sent at
    once. A chunk not taken in 30 s ends the call, so a node that takes none holds no place; one
    that takes each just in time does, so a node has at most two images read at once from each
    program (a third waits, however long) and one read of each (a newer one ends the older). The
    reader has 64 reads at once, those that wait for their turn not among them; one more waits.
    The reader hides breaks from the
    node: it asks again at its offset every second, for at most 60 s without a new byte (30 s of
    the server's silence is a break; the wait for a place and a slow node's time are not counted).
    It refuses a file of another size than the image's record, stops at that size, and withholds
    the last chunk of a file that has not the record's checksum. A platform image, or one
    of a project of `system`, is asked of the operators' program and never of the customers', and any other the other way
    (`FinishedUploads`). `ReadUpload` answers at once and waits for a turn inside its stream, since the endpoint cuts a
    call not answered in 30 s.
- **Leadership.** The leader's controller program hands leadership to a caught-up voter after
  10 s without its serving program, at most once a minute (Q287 a). It does not for its
  scheduling program: systemd restarts it, and the node's status and the log show the fault
  (Q310 b).

**The lists, today and planned.** `every_store_call_site_has_a_side` gives every function
outside `crates/store` that calls the store or names a store key a side: the controller
program, one of its named operations, the serving program, the API's two programs or the scheduling program. Sides are
given by path prefix, then by function. What fails until it is given a side: such a function in
a new file that no path prefix covers, or a new function in a file without a path entry (those
listed function by function). A path prefix covers a whole directory for the API
(`crates/apiserver/src/`) and the peer transport (`crates/peer/src/`), and files whose names
begin `node_index` or `sync_` in the controller: a new file there, like a new function in a file
with a path entry, takes that side without failing. The daemon (`crates/torngatd/src/`) and the
other controller modules have one entry per file, so a new file there fails (`serve.rs` is the serving program's;
`schedule.rs`, S2-8c, makes no store call and is listed for the scans of names). `the_key_prefixes_of_each_side_are_pinned` pins
the key prefixes that the serving side, the API and the scheduling side read and write today, so a new key on
one of them fails whichever file it is in. It also fails on a store call of one of them that
touches keys and names none (a key from a parameter, a dump, a `read_prefixes` of a prefix
given), unless the call is listed with where its keys come from (`KEYLESS`). Both are scans of
the source, not of types; the file says what they miss. They are a review aid, not a boundary.
Since S2-4b the scheduling side is held the same way as the serving side (below): its boundary
is its handle's lists, and the scan checks that no scheduling function reaches the store but
through it (`the_scheduling_side_calls_no_store_but_through_the_seam`), that its keys are on the
lists, and that the two rounds have one side each (`each_round_has_one_side`).

Since S2-2 the serving side's boundary is the handle: `Seam` checks each call against
its caller's lists (`torngat_seam::SERVING_READS` and `SERVING_WRITES`; since #571 `TENANT_READS`,
`TENANT_WRITES`, `PLATFORM_READS` and `PLATFORM_WRITES` for the API) when it is made, and
refuses one off them (`StoreError::Refused`) before the store sees it: a key or a prefix to read
that the read list does not hold, a read of a prefix wider than a listed one (`platform/raft`,
`platform/`), a write off the write list, and a transaction with any condition off the read list
or any write off the write list (nothing of it written). `LocalGet` reads the administrator keys
only, for the API's two programs only (`API_LOCAL_GETS`). Three more scans of `store_sides.rs` hold the source to it:
`the_serving_side_calls_no_store_but_through_the_seam` (a serving function names no `Store` and
calls the store only through the handle),
`the_serving_side_s_keys_are_on_the_seam_s_lists` (each key a serving function reads is on the
handle's read list, and each it writes on its write list; and since the API is no part of it, #571, each
place of the lists is one that the code touches), and
`each_unbuilt_operation_is_listed_with_the_pr_that_builds_it` (each use of the accessor the
operations not built yet had, with the pull request that removes it: none since S2-3c, which
removed the accessor), and `the_serving_program_names_no_key_and_no_store_file` (since S2-3c:
no serving function reaches the store itself, the accessor is named nowhere, no method of `Seam`
answers the store or Raft, and the serving files name no key, key holder, CA or store file, with
nothing excepted since S2-6e). The handle has no `raft()`: the node index and the `Sync`
streams read Raft's view through `Seam::view` (this replica's id, the leader it knows, whether
it votes, its group and progress, a wait for an applied index, and the changes). The lists of
the planned seam are the step 2 spec's; the scan shows where the code differs from them:

| Prefix | Serving, planned (with the API) | Serving, today | The API's two programs, today (#571) | Scheduling, planned | Scheduling, today |
|---|---|---|---|---|---|
| `compute/`, `storage/`, `images/` | read, write | read, write | read, write | read, write | read, write |
| `network/` | read, write | read, its `orgs/` and `allocations/` | read, write | read, write | read, write |
| `ops/` | read, write | read and write, its `operations/` alone | read, write | read, write | read, write |
| `platform/nodes/`, `platform/storagepools/` | read, write | read, write | read, write | read, write | read, write |
| `platform/roleremovals/` | read, write | read | read, write | read, write | read, write |
| `tenancy/` | read, write | no | read, write (#555) | no | no |
| `holds/orgs/` (the operator's suspensions, #552) | read, write | read | read, write | read | read |
| `holds/ended/`, `platform/holdnotes/` (suspensions resumed, the operator's notes) | read, write | no | read, write | no | no |
| `quotas/` (#145) | not in the spec's lists | no | read, write | no | no |
| `iam/orgs/`, `iam/gone/orgs/` | read, write | no | read, write (#557) | no | no |
| `iam/emergency/orgs/` (the codes of super admin accounts, #557; the customers' API reads it and never writes it) | read, write | no | read; write by the operators' API alone | no | no |
| `iam/platform/`, `iam/gone/platform/` | read, write | no | read, for the gate's decisions (#556); write of its `providers`, `providerchange` and `state`, for the platform's identity providers (#557) | no | no |
| `platform/providernetworks/` | read, write | read | read, write | read | read (since S2-4n an address is given in the network's allocation record, under `network/`; the network's key is only in the transaction's condition) |
| `platform/volumetypes/` | read, write | read | read, write | read | read (the scan also counts it written) |
| `platform/hostnetworks/` | read, write | read | read, write | read | no |
| `platform/noderegistrations/`, `platform/jointokens/` | read, write | no | read, write | no | no |
| `platform/synchistory` | read, write | read, write | no | no | no |
| `platform/settings/` but `adminkeys`, `level`, `tpmroots` and `admintoken` | read, write | read `images`, `nodestreams` and `nodewrites` | read, write | no | no |
| `platform/settings/tpmroots` (the TPM vendor roots a join checks EK chains against), `platform/settings/admintoken` (a former version's admin token) | no | no (the roots are read by the join operation; the token is only deleted by `set-admin-key` and left out by `restore`) | no | no | no |
| `platform/settings/adminkeys`, `platform/settings/level` | read | no | read (written by operations) | no | no |
| `platform/nodeidentities/` | read | read | read (written by `Node.RenewalToken`, `Node.Remove` and the join; named in the conditions of a join token bound to a name and of a registration) | no | no |
| `platform/bootchecks/` | not in the spec's lists | no | read (deleted by `Node.Remove`) | no | no |
| `platform/raft/` members, the id counter, the first controller, cleared marks | read | read, those four prefixes only (`torngat_members::read_view`, Q324 a; written by operations) | read, the same | no | no |
| `platform/raft/recovery` (the recovery record) | read | no (the controller program reads it; Q324 a) | no | no | no |
| `platform/raft/peerkeys/` | no | read, for two things only: the node index tells a joining member the leader's pin (a digest of its public peer key, not a secret), and `Register` reads a member's own pin to choose its removal step (`takes_a_removal_step`) | no | no | no |
| `keys/volumes/` | no | no (a volume's deletion ends with `Volume.DestroyKey`) | no | no | no (since S2-4b a volume's placement asks the controller program whether its key was destroyed) |
| `keys/` otherwise | no | no | no | no | no |

The API's column is both programs' together: each has a part of it, pinned whole by
`the_callers_lists_known_answer` (`crates/seam/tests/callers.rs`), as the serving program's is by
`the_serving_caller_s_lists_known_answer`.

The differences the scan found were settled by the pull requests that moved the calls, by an
operation or a change of the list; none is left since S2-4b. S2-2 settled the serving program's: its writes of identities, boot
records and volume keys are now the three operations above, and of `platform/raft/` it reads
the member view and the peer key pins, the latter only so that `Register` can choose a member's
removal step from its pin and the node index can tell a joining
member which key its leader holds (a public key's digest, not a secret). The scheduling
program's are for S2-4: since S2-4a its handle's lists are final (the "Scheduling, planned"
column, but `platform/hostnetworks/`, which no pass reads and is not on them; `network/` holds
the provider networks' allocation records of S2-4n), and `keys/volumes/` is replaced by the
question to the controller program; since S2-4b the code reads no `keys/` (the placement of a
volume asks the question) and, with S2-4n, writes no `platform/providernetworks/`
(`the_scheduling_side_s_keys_are_on_the_seam_s_lists`). Two more findings of the same reading:
no pass module names the platform key, the CA, `torngat_pki`, `torngat_attest`,
`torngat_boottrust` or the links to nodes (since S2-4b a test,
`the_scheduling_side_names_no_key_no_ca_and_no_link`); and `crates/controller/src/node_refs.rs` is called
by passes only, so it is the scheduling program's alone (the spec had it shared).

#### The formula program

`torngat-formulas` (`formulas/`, #561), unit `torngat-formulas.service`, user `torngat-formulas`, no directory but its
socket's. It parses what customers write, so it has nothing: no key, no store, no network, no file of the node.
This unit serves the custom constraints. A second one, `torngat-formulas-conditions.service`, serves the conditions of access
(#559) with the same program.

- *Two units*, so that formulas in custom constraints neither hold up nor end the answers that access rests on. Beside a
  program of limits that was kept busy, a condition took 13 ms in the same process and 0.3 ms in one of its own. Each has
  its own user, socket, memory, four requests at once with their turns, and 2,048 kept formulas, and each refuses the
  other's view. The second unit is the first line by line, but for its name, user and directory
  (`torngat-formulas-conditions` for all three) and the word `conditions` after its socket; a test compares them. What
  follows holds for both.
- *Its socket* is `/run/torngat-formulas/s`. A root step of the controller program's unit makes the directory
  (`torngat-formulas`, group `torngat-tenant`, 2750): one in its own unit would fail again and again on a host image
  without this user. The program binds nothing in a directory with another owner or mode, or in a link. Only the
  customers' program's user can reach it.
- *No network* takes a `/run` of its own too, empty but for that directory (`TemporaryFileSystem=/run:ro`): a socket at
  a path, such as the name resolver's, is reached from any network namespace.
- *Its life*: only the controller program's unit starts it (`Wants=`), and it stops and restarts with it. It starts
  before the customers' program and stops after it. Whenever it ends it is started again after 200 ms, without a limit
  on the number, but not when its user is missing (217/USER).
- *Its limits*: 256 MiB of memory from the kernel, no swap, 64 tasks, a `CPUWeight=` of 50, and killed as early as the
  customers' program when memory is short. `GOMAXPROCS=8` is in the unit: Go starts threads by the number of
  processors before the program's first line, so a number that the program set would come too late.
- *The boot check* asks that both are active on a member, where the extension has them (an older one may not). Its restarts do not count, unlike those
  of the other programs: a customer's formula can end it, and none may keep a good image from being marked good.
  A look between two runs does not start the 30 seconds over, but the last look must find both active. Each one's socket
  must be there too: a program that ends at each start is active for its unit, and makes none.
- *No extension without it*: `image/build.sh --formulas PATH` puts it there with the licences of its modules, and the
  build takes a static program only, and stops without one. The release workflow builds the program in a job of its own
  (docs/RELEASING.md).
- *What looks at it*: `image/test/formulas-unit.sh` runs it under each unit as root, in CI (workflow `formulas`),
  and for conditions prints how long the largest requests take; `image/test/hardening.sh` looks at both on a node.

#### The program of the web interface's pages

`torngatd web` (`crates/torngatd/src/web.rs`, #558), unit `torngat-web.service`, user `torngat-web`, no directory. It gives
browsers the files of the sign-in's pages and of the application's on port 443, each under its own name, and nothing else: no store,
no socket to another program, no call outward, nothing of a person. A browser takes the API itself from the customers' program.

- *A command of `torngatd`*, as its rights are the unit's. It moves into the API's microVM later as it is.
- *What it gives* is made at its start (`web/files.rs`): `/usr/share/torngat/web/sites.json` lists the pages of each name and every
  header, and each name has its own `assets/`, whose files have a hash in their names. Each path is looked up in that list; none
  reaches the file system. A page is asked for again each time, an asset is kept for a year. `web/sites.json` is the source of
  that list, for the pages' build and their tests too. `__SIGN_IN__`, `__APPLICATION__` and `__API__` in it and in a page are the names
  in `/etc/torngat/names`.
- *Which name* is asked comes from `Host`, exactly; for any other the answer is `421`. `GET` and `HEAD` alone.
- *Its listener* has the bounds of the API's (`serve_pages_until`) but for a smaller head, with small buffers in the kernel
  (`tls::listen_for_browsers`, the API's listener for browsers too), and a connection ends after two minutes, or
  30 s in which its client reads nothing, so that nobody holds a
  place by not reading. There is no bound for one address.
- *Its certificate* is the operator's (`sites.rs`), of the two names and not good for the API's. Until there is one no port is open, and
  it is looked for each minute.
- *Its unit* lets it take port 443 and no other (`SocketBindAllow=`), make no connection (`connect` and `io_uring` end it, and the image has TCP Fast Open off) and no local socket. Two
  conditions keep it inactive: the operator's names, and pages in the extension, which a development build can lack.
- *Its pages in a release*: the job `pages` of the release workflow builds them (`scripts/release/build-pages.sh`), one archive with the same
  bytes each time, and `image/sysext/build.sh --pages` takes the files that the program reads and no other, with their licences.
- *Its life* is as the formula program's: only the controller program's unit starts it, and it stops and restarts with it. Every
  controller runs it, a standby too. The boot check does not wait for it, as a mistake of the operator's in the names, or a certificate that
  is over, says nothing about an image.
- *What looks at it*: `image/test/web-unit.sh`, as root in CI (workflow `web-unit`); `image/test/hardening.sh` on a node; `image/test/web-unit-vm.sh` on the
  systemd and the kernel of a built image, by hand when either changes.

#### The web interface's pages

`web/` (#558), two builds of one source, as each name has pages of its own and shares no file with the other.

- *Sign-in* (`src/sign-in/`): where a person's organization signs in, the super admin's sign-in, its first passkey with a code, one more with one that it has. One page,
  whose steps are not in the address: `/#acme` fills in the organization. `/#acme/program/<port>/<hash>` is for a program that waits for a passkey of
  the super admin (`src/sign-in/program.ts`): the page then does that alone. Nothing else is taken from there. It asks the API by
  `passkeys:*`, gets the session's cookie from it and goes to the application's page of that organization.
- *The way to an identity provider and back* (`src/sso/`, at `/sso/<org>/<provider>`): a page of its own, as it alone may ask other
  sites (`connect-src https:`) and it may use no passkeys: a mistake in one page then does little in the other. It is no boundary, as
  both are of one origin.
  1. On the first page the person presses for a company account; the page asks `GET /v1/orgs/<org>/signIn` and shows the providers. The press
     on one leaves word of it in the tab's `sessionStorage` (`src/shared/journey.ts`) and goes to that provider's page here.
  2. That page takes the word away, reads the provider's description, leaves the state, the nonce and the PKCE verifier in the same place, and
     sends the person to the provider. An address alone does nothing: without the word there is no request.
  3. The provider sends the person back to the same address, which is that provider's alone. The page takes away what was left, holds the answer
     against it, turns the code into a token at the provider, and the token into the session's cookie at the API.
- *Application* (`src/application/`): `/orgs/<org>`, who is signed in and until when, by `whoami` and `sessions/current`. The end is
  counted from the seconds that were left, not from the computer's clock.
- *A session tied to its browser* ("Device Bound Session Credentials", a W3C draft that Chrome has): the pages do nothing for
  it. The answer that has a session's cookie has an offer (`Secure-Session-Registration`): of a person's sign-in, of a switch, and of
  the super admin's passkey (`browser::offered`, for each). A browser that
  knows it makes a key and asks `POST …/sessions/current:register` by itself, of the API's own origin; the answer
  (`BrowserSession` in `api/src/session.rs`) names the second cookie that it is to have, the *pass*, good for ten minutes, and which
  requests need it. Before one of those goes out without a pass that is good, the browser signs a challenge at
  `POST …/sessions/current:refresh` for the next.
  - *Where*: `crates/accounts/src/browser.rs` has the offer, the check of the browser's token, and the challenges and passes, which
    are a time and its HMAC, so none is stored; `crates/iam/src/bound.rs` the three steps in the session's record (`bound_key`: offered,
    registered, bound); `crates/apiserver/src/auth/browser.rs` the two routes and `Beside::admits`, the rule at the gate.
  - *Two steps to the bind*: the answer to a registration can be lost, so the cookie does alone until the first request that shows a pass,
    which writes the last step. The page's requests that were overtaken get `503` with `Retry-After` for a minute, and `request.ts`
    sends them again.
  - *A switch's two writes* (`browser::replace`) read what the two organizations say of each other, and are on the condition of both
    records: the revision of a switch's record says that it was made after they agreed, and a write gives it a newer one.
  - *Refusals*: a browser ends its session at a `4xx`, so those two routes answer `403` with a challenge, `503`, or `200` with
    `"continue": false` for a session that is over.
- *Failures* (`src/shared/request.ts`, `problem.ts`, `src/strings.ts`): each by the answer's status and reason, with a sentence of the
  page's own. Sent again by itself only with `Retry-After`, which says that nothing was done, and never with a passkey's answer in it: its
  challenge can be spent before the API says that it is busy. A browser itself can repeat a `POST` that was cut, so after the last step
  the page says that the passkey may be ready all the same. A request is given up after 15 s, a device once its challenge is over.
- *The limit of today*: the super admin can sign in, see that it is, and add a passkey. It can change nothing here: these pages
  have no action. With `torngat login --super-admin` it does everything.
- *Tests*: the built files as `torngatd web` serves them, an API that the test plays and holds to `api/openapi/customer.json`, and
  Chromium's made-up security key. `scripts/sign-in-check.sh` (workflow `sign-in`) does the whole way with the real programs: a code, two
  passkeys, in and out, with the sign-in and the last step sent twice, one after the other. And a service
  account's switch to another organization, from the command line.
- *While controllers are updated one by one* a page of one can ask another for a file that only the first has. The page's own text
  then says to load it again. The files of the version before are not given too: that would help the other way round.
  Two cases do not show that text: where only the stylesheet changed, the page works without its looks; and a page of the new version works, but
  a leader of the old one may not know what it asks, and the page says that something went wrong. Both end with the update.

#### The operators' program

`torngatd platform` (`crates/torngatd/src/platform.rs`, #571), unit `torngat-controller-platform.service`, user
`torngat-platform`, directory `/var/lib/torngat-controller-platform`. It is the operators' API on every member of the store, so that what does an
administrator's operations holds no link to a node and no volume key, and what nodes reach does none of them
(`the_operators_program_names_no_link_and_no_endpoint`, `only_the_programs_of_the_api_serve_it`). Its state is made by
`AppState::operators`. What it shares with the customers' program is in `api_program.rs`.

- *Its listeners*, under `platform.torngat`, with a key of its own (`tls/platform-api.key`): `standby_api::serve` keeps the two up
  apart from all else: on loopback at 8081, and at port 8444 of this member's peer address, its record's
  (`known_members.rs`) or, before a leader answered, the one `Describe` gives. One that cannot open, or ends, is tried again every 30 s, the
  address asked again, and only the log says so. The serving program refuses their flags and names their new place.
- *Its socket* is `/run/torngat-controller/platform/seam.sock`, bound by the controller program under the operators' lists
  (`Seam::for_operators`: `Caller::Platform`, with the backup and the scheduler's state, without `Volume.Key`). On a member without the services it is
  the one socket there, and the program answers its version and sends the rest to the leader (`Runs::NoServices`), under a
  certificate that the leader issued through the controller program.
- *Its consoles* it asks of the serving program, as the customers' program does, with the socket's whole bounds: it is for one
  organization, `system` (`Consoles::of_operators`).
- *Its uploads*, of platform images and those of `system`'s projects, it takes, serves to the serving program and cleans up
  (`uploads::run`) as the customers' program does its own.
- *The platform's own organization* it makes on a leader that finds none (`ensure_while_leading`).
- *Its life* is one run of the controller program, as the serving program's: it opens nothing but its directory's lock before
  the first `Describe`, and ends with a failure on a fault of its client, or when one of its tasks or its uploads' socket ends. Only the controller program's unit starts it, and
  nothing waits for it: killed, customers and nodes are served on.
- *Its user* must be there: the root step that makes its socket's directory may not fail, unlike the customers' program's.
  Every host image with the user `torngat-tenant` has it, and none without: a controller whose extension is newer than such
  a host image is down until it has this release's.
- *Its end*: the agent and `member reset` empty its directory after the serving program's and before the customers'
  program's, by `torngat-controller-platform-wipe.service` (`torngatd platform-wipe`), if it is there or cannot be looked at: a former
  controller on an older host image has neither the directory nor the user that empties it.
- *Its limits*: `OOMScoreAdjust=-500`, as the serving program, a `CPUWeight=` of 100 and 1,024 tasks. Its memory has no limit of its
  own yet.

#### The customers' program

`torngatd tenant` (`crates/torngatd/src/tenant.rs`, #571), unit `torngat-controller-tenant.service`, user
`torngat-tenant`, directory `/var/lib/torngat-controller-tenant`. It is the customers' API, so that what reads
customers' requests holds no link to a node, no administrator's operation and no key but its own server's
(`the_customers_program_names_no_link_and_no_endpoint`). Its state is made by `AppState::customers`: without the backup and
the scheduler's state, which are the operators'.

- *Its listener* is the customers', under `api.torngat`: 8443 on the network (`--api-tls`, by default on every IPv4
  address). It has none on loopback, which was for administrators' keys (Q839). The key is its own (`tls/api.key`), made, checked and renewed by the code of the
  other programs' pairs. It opens it last, once it has its certificate, its uploads' socket and its state; one that
  cannot be opened ends it, and its unit starts it again. The serving program refuses the flag and names its
  new place. As the operators' program does, it follows the leader (`follow_leader`) to say where to send a request.
  On the leader it asks a confirmation of the lead each second itself (`torngat_members::leader::confirm_lead`), which in the
  serving program the node index does (the operators' program asks as this one): a console of a leader cut off from its quorum ends by it.
- *Its listener for browsers* (`tenant/browsers.rs`, #558), 8446 by default (`--api-browsers`), is there only where the operator wrote
  the names of a web interface (`sites.rs`: `/etc/torngat/names`), and presents the certificate that they put beside them, not
  the cluster's. It asks for no client certificate and is open only while this controller leads (`is_open`), since a browser goes on to
  another address of a name after a refused connection and not after an answer. The lead lost, it closes with every
  connection within `STOP_GRACE`. A certificate or an address that cannot be used is said and tried again, and ends nothing.
- *Its consoles* it asks of the serving program (`Consoles::by_channel`, the local channel, above). It counts them by
  organization (`crates/apiserver/src/shares.rs`: 16 sessions, 4 outputs), as that program is not told for whom it asks.

- *Its socket* is `/run/torngat-controller/tenant/seam.sock`, bound by the controller program with the others
  once the controller's services run, under the customers' lists (`Seam::for_customers`: `Caller::Tenant`, without the
  backup and `Volume.Key`). A member without the services has none, and the program waits for good.
- *The calls that another controller passes on* (`Customers.PassOn`, #571) the controller program answers under the same
  lists, by the same functions (`torngat_seam::passed_on::Answers`), while its services run (`Desk`): seven calls, the
  writes and those that only the leader can answer, each other controller with a set of uids of its own. A member that does not
  lead answers that it does not, and passes nothing on. Nothing sends such a call yet.
- *Its finished uploads*, those of projects' images, it serves to the serving program (the local channel, above), and it removes from
  its own `uploads/` those that no project's image takes any more, as the operators' program does from its own
  (`uploads::run_for_projects` reads `images/orgs` alone: its list holds no platform image). The socket's directory
  (`torngat-tenant`, group `torngat-serving`, 2750) is made by a root step of the controller program's unit. Its own
  unit has no root step.
- *Its life* is one run of the controller program, as the scheduling program's: it opens nothing before the first
  `Describe`, ends with a failure on a fault of its client, or once a listener or its uploads' socket is not served, and its unit starts it again. Only the controller
  program's unit starts it, and nothing waits for it.
- *Without the user `torngat-tenant` alone* everything else runs (an older host image also lacks `torngat-platform`, and the
  controller is down): the root step that makes its
  socket directory may fail (`ExecStartPre=-+`), the controller program then binds no such socket and logs what to do,
  and the customers' unit alone is not started: its condition is that directory (`ConditionPathExists=`), so a missing
  user is no failure and no loop, and every failure is started again. That controller has no customers' API then. A look-up
  of the user that *failed* ends the controller program's start instead, and its unit tries again after 2 s. The user
  comes with the host image: `systemd-sysusers` adds it at the next boot to the node's own `/etc`, which an update keeps
  (its drop-in in the image has it run at every boot, whatever the time of `/usr`).
- *Its end*: the agent and `member reset` empty its directory last, by `torngat-controller-tenant-wipe.service`
  (`torngatd tenant-wipe`); the membership is `cleared` only once all wipes exited 0. Where the directory was never made,
  that wipe is not run.
- *Its limits*: the first of the programs to be killed when memory is short (`OOMScoreAdjust=300`; the
  scheduling program -500, the controller program -900, the serving program -500), a
  `CPUWeight=` of 100, as the scheduling program (200 for the serving, 400 for the controller program), and 1,024 tasks. Its memory has no limit of its own yet.

### The requirement and the threats

The rows closed by the capability bound, Yama and lockdown apply from the first of the parts
after the first lab run (below); the rows closed by the AppArmor profiles, from the second.

The requirement: no other process on the node, the root agent included, can read the
controller's data or memory.

| Path | After step 1 | Closed by |
|---|---|---|
| Read the controller's files | closed for the agent and the tools it starts | no `CAP_DAC_OVERRIDE`, no `CAP_DAC_READ_SEARCH`; no fanotify, no new mount calls, no user namespace (no idmapped mount); a directory owned by another user at 0700; the agent's AppArmor profiles deny the controller's directory in every profile |
| Read its memory (`ptrace`, `/proc/<pid>/mem`, `process_vm_readv`, core dumps, BPF) | no other process can read it with `ptrace`, `/proc/<pid>/mem` or `process_vm_readv`, root included; a root login, PID 1 and the agent keep another way (a drop-in for its unit and a restart, through the system manager), a stated limit | Yama `ptrace_scope=3` set in the initrd; the process is not dumpable; core dumps off; for the agent `SystemCallFilter=~@debug bpf process_vm_readv process_vm_writev` (`EPERM`) |
| Read kernel memory | closed, if the image still works with it | `lockdown=confidentiality`; a closed device list |
| Change a root-owned file that privileged code trusts | closed for the agent while its profile holds | the AppArmor profiles: path and mount rules |
| Be handed the keys, or a signature in the controller's name | closed, except before the pin | the member key; the cluster keys on the peer connection |
| Swap | closed | no swap; the boot check refuses a node with swap |
| Read the root device | closed for the agent on a root sealed to the TPM, while its profile is loaded; open on an unsealed root (a key file on the boot partition), and said so | the profile's rule for the root's device, written at each boot; the root's key in the kernel's keyring, not in its table; the TPM refuses the key after boot |
| Ask PID 1 to run a command as the controller user | **open until step 4** | the agent starts instances, DHCP, metadata and image imports as transient units it describes; whoever controls the agent can ask PID 1 to run any command as any user |

What step 1 does not guarantee:

1. **PID 1** and anything it is asked to run.
2. **A kernel exploit**, from any process. Lockdown narrows the kernel's interfaces. It does not
   fix kernel bugs.
3. **A root login** (SSH, console). A root shell has every capability and no profile. It can
   read the controller's files and ask PID 1. `ptrace`, `/proc/<pid>/mem`, `process_vm_readv`
   and the kernel's memory are closed to it, but it keeps another way to the controller's
   memory, as PID 1 and the agent do: a drop-in for the controller's unit and a restart (a stated
   limit; BPF as root is unverified).
4. **The base image's other root services**, such as the journal, udev, SSH and the Open
   vSwitch daemons, until each is inventoried and bounded. A test of the capability inventory
   lists each exception.
5. **Whoever holds the machine:** the firmware, a hypervisor under a virtual machine, a
   cold-boot or bus attack on memory. The sealed root covers the disk at rest only.
6. **A compromised agent before the pin**, as above.
7. **Availability.** The agent can stop, starve or cut off the controller program. The
   requirement is about reading.
8. **What the controller program gives away itself:** backups through the API, its service
   endpoints, its logs, and copies of keys in memory that are not zeroed.

The agent keeps `CAP_SYS_ADMIN` in step 1 because it drives LVM, LUKS, ZFS and network
namespaces. With it a unit's read-only views can be undone. Its AppArmor profile is what holds
it. Step 3 removes the need for storage. Network namespaces keep it until step 4.

The agent enters a router's, the egress's or the metadata service's network namespace itself to
load its rules (`nft`), set its links, addresses and routes (`ip` without `-n`) and write its
sysctls: a thread of its own joins `/run/netns/<name>` (`setns`, network only), starts the
program or writes `/proc/sys/net`, and ends (`crates/agent/src/netns.rs`). It uses neither
`ip netns exec` nor `ip -n`, which both unshare a mount namespace and mount a new, writable
sysfs (Q72 a, Q157 a). The profiles allow the agent no mount but those of `ip netns add` and
`del`. The unit keeps kernel tunables read-only (`ProtectKernelTunables=yes`) but for
`/proc/sys/net` (`ReadWritePaths=/proc/sys/net`, Q160 a), where these writes go; that they
succeed in a router's namespace under the real unit is a lab check. That exception is wide: the
agent can write any key under `/proc/sys/net` in the host's namespace too (`route_localnet`,
`rp_filter`, `ip_forward`, `bridge/*`, `netfilter/*`, ...), while its code writes there only
`ipv6/conf/<tap>/disable_ipv6`. Its own path checks do not bind a compromised agent; its profile
does, to `disable_ipv6` of `all`, `default`, the DHCP port and the taps, `ipv4/ip_forward` and
`ipv4/ip_unprivileged_port_start` (Q170 a). A path rule does not see the namespace: the last two
stay writable on the host too.

### What comes after the first lab run

Two parts of step 1 wait for the first long lab run of the cluster release, because their only
real test is an image booted on a machine:

- **Capabilities and kernel locks** (built; its defaults are confirmed by the lab run before it
  merges): the agent's capability bound (`torngatd.service`), no new privileges, the device
  list, Yama and the other sysctls set in the initrd (`99-torngat-hardening.conf`),
  `lockdown=confidentiality`, the controller program not dumpable, and the inventory test of
  root services (`image/test/hardening.sh`). Without `CAP_CHOWN` or `CAP_DAC_OVERRIDE`, the agent's
  local socket is made by systemd (`torngatd.socket`), the metadata files get their group from a
  set-group-id directory, and an instance's state directory is 0711 with its console log 0606, so
  that the agent reaches the log as "other" and a short unit as the instance's own user empties a
  deleted instance's state.
- **AppArmor:** one profile for the agent and the programs it runs as its own processes, and
  five more stacked on it for `lvm`, `cryptsetup`, `zfs`, `ip` and `nft`; shipped in the platform
  extension, loaded by the base image after the extension is merged and before the agent; the
  units the agent asks the system manager for are not under them. The agent does not start
  without its profile. A trial boot is marked good only with the six loaded in enforce mode and
  the agent under its profile. SELinux can state the requirement for every
  process, root logins included. It is a later option, not part of step 1.

Until those land, the table above describes the goal, not the state of the image.

## Edge

An edge site is a small region (one Raft voter or more) that keeps working while disconnected,
attached to a parent region for management. Sites can be installed from an ISO or pre-provisioned
and onboarded with TPM attestation.

## Milestones

| Milestone or release | Delivers |
|---|---|
| M0 | Raft controller, apiserver, CLI, node join with mTLS, immutable image, one node |
| M1 | VMs on one node, local storage, cloud-init metadata, console |
| R1 Single node | M1 made releasable on one node: node certificate renewal, separate release signing keys, release process with build attestations, CLI image and network commands, extension trust (in-place image update moved to R2) |
| R2 Cluster | Three controllers, API on the network, node roles, witness, node placement states, lost-node removal, beginning of the binary split, TPM policy review |
| R3 Tenancy | Organizations, folders and projects, users from an external OIDC provider, access control, organization policies, audit log, API description |
| R4 Storage | Storage release, before network: disk uses and storage profiles, image uploads kept on storage every controller can reach, Ceph RBD run by the storage role (hyperconverged or dedicated nodes), encryption on every backend, live moves of volumes |
| R4-v2 Storage | Second storage release: snapshots, clones as full copies, storage QoS, object storage, file storage, external storage, standby replica |
| R5 Network | VPCs, security groups, NAT, floating IPs, IPv6, L4 load balancer, DNS, VPN; first web UI |
| R6 Resilience | Live migration, HA, automatic balancing, maintenance mode (disk uses, profiles and Ceph RBD moved to R4 Storage; snapshots in R4-v2 Storage) |
| R7 Operate | Rolling upgrades, observability, local snapshots and backups, backup role with lockdown, site recovery, metering and billing interface, status page, platform restore |
| R8 Compute | Guest install media and Windows guests, further guest and VM features (to be detailed; order among the releases may change) |
| R9 Production 1.0 | Tenant backup policies, quotas, audit, hardening, recovery-key procedure, Windows guests supported, VM import |
| Security | Upgrades worked on beside the feature releases: key rotation, kernel and firmware trust, boot partition hardening, version floor, real firmware checks, trust levels for third-party plug-ins |
| After 1.0 | Light VMs, containers, functions, WASM, Kubernetes, L7 load balancer, power management, organization firewall policy, flow logs, private endpoints, edge, multi-region, managed databases, arm64 and riscv64 (object storage in R4-v2 Storage) |

M0, M1 and R1 are done. The sections above describe the target design; this table says when each
part is delivered. The scope of each release is detailed in its tracking issue before work on it
starts.
