# The command-line client

`torngat` is a small client for the API. It does the main operations on nodes, organizations, projects, pools,
volume types, volumes, instances, images, networks and the catalog. Anything else is one `torngat api` call away.

## Install

It is built with the workspace:

```sh
cargo build --release -p torngat-cli
install -m 0755 target/release/torngat /usr/local/bin/torngat
```

## Connect

The API is served with TLS only ([the API](install.md#the-api)). For what runs the platform, the client proves the administrator's key in the
handshake, from its key file (`~/.config/torngat/admin.pem` by default, made by `torngat admin-key new`, see
[Administrator keys](#administrator-keys)). No node holds that key: use the client on the machine that has the file.
It uses the controller's network listeners: port 8443 for the customers' API and, for what runs the platform (nodes,
members, settings, organizations and so on), port 8444 for the operators' API. Give the first; the client finds the second:

```sh
# Once: take the cluster's CA certificate, checked against the CA: sha256:... line that torngatd init printed.
torngat ca download --api https://<controller>:8443 --ca-fingerprint sha256:...
export TORNGAT_API=https://<controller>:8443
torngat node list
```

`torngat ca download` connects, takes from the certificates the server presents the one whose SHA-256 is the fingerprint
given, writes it to `~/.config/torngat/ca.pem` (or `--out FILE`, mode 0600), and uses nothing else from that
connection: it sends no request. A standby has no customers' API: to take the CA from one, name its port 8444
(`torngat ca download --api https://<standby>:8444 ...`, or add `--platform-api https://<standby>:8444`).
If no certificate has that fingerprint, it writes nothing; check the address and the line you kept.
If the file already holds another CA certificate (a cluster set up again has a new CA), or anything
that is not one CA certificate, it is refused and the file is left as it is: check that the new fingerprint is the
one you expect, then run it again with `--force`. Instead, you can copy the CA certificate from the controller and
check it yourself:

```sh
scp root@<controller>:/var/lib/torngat/identity/ca.pem ~/.config/torngat/ca.pem
openssl x509 -in ~/.config/torngat/ca.pem -outform DER | sha256sum
# Compare: it must be the CA: sha256:... line that torngatd init printed. If it differs, stop.
```

An SSH tunnel to the controller's loopback listener of the operators' API
(`ssh -N -L 8081:127.0.0.1:8081 root@<controller>`) works too, with the default `--api` and the same CA file. With several controllers,
a tunnel works to the controller that leads only: any other one sends the client on to the leader's network address, port 8444, which
the tunnel does not carry. `torngat member list` shows which one leads (`leader` in the `RAFT` column); after a change of leader, open
the tunnel again to the new one. `torngat` run on a controller that does not lead, with the default `--api`, follows that redirect
itself, so it works when that machine reaches the leader's port 8444. The customers' API has no loopback listener.

The SHA-256 that the command prints must equal the `CA: sha256:...` line that `torngatd init` printed, which you
kept when you set the cluster up. If it differs, stop: do not use the file, and find out why. Take the reference
value from that kept output, not from a second command run over the same connection you copied the file through:
whoever could change the file on the way could change that answer too. The file must hold that one certificate and nothing else
(the client refuses a file with two). The client trusts it and nothing else: no system certificate, and there is
no option to skip the check.

- `--api URL` (`TORNGAT_API`): the customers' API, `https://HOST:PORT`, default `https://127.0.0.1:8443` (a
  controller itself, where its listener is on every address). An administrator's key does nothing there: see `--key-file`. Any address: the server must present the API's certificate from the cluster's CA (issued for the name
  `api.torngat`, whatever address you use); the certificate of a node or of the controller's other endpoints is
  refused. `http://` is refused: the API has no plain HTTP. With several controllers, give each one's address,
  comma-separated or with `--api` again (`TORNGAT_API=https://10.0.0.1:8443,https://10.0.0.2:8443`): the client
  tries them in order, and goes on to the next one only when nothing was done at one: it cannot be reached (within 10
  seconds) or its certificate does not check, the leader it sent the client to cannot be reached, it answers `503`
  with `Retry-After` (no controller leads at that moment, it cannot check your key at that moment, or it cannot
  reach the leader), `429` (your address is held back after too many refused requests, or has too many requests
  being authenticated at once there; or your key, or all callers together, have too many requests being served at
  once there: nothing was done, see [too many requests at once](install.md#too-many-requests-at-once)), `503` to a
  read, or 3 redirects in a row (below). When every address failed in one of these ways and a `503` or a `429` said
  `Retry-After`, the client waits that long (at most 2 seconds) and tries the list once more; then the command fails
  with the server's message: run it again a little later. The `429` of an address held back after refused requests
  has no `Retry-After`: the client does not wait for it. Any other
  answer is the answer, a `503` to a change included: that change may have been made (see below).
  With an administrator's key, any controller sends the request on to the one that leads; the client follows at most 3 such redirects, only to
  `https://` at an IP address (never to a name) where the API's certificate checks as above, proves your key there
  again, and sends the request there (its body too). Your machine must reach ports 8443 and 8444 of every controller: if the
  one that leads cannot be reached, the error names its address. After 3 redirects, when no address is left, the
  error says that the cluster has no leader: try again a moment later. `torngat ca download` uses the first address that presents the CA.
- `--platform-api URL` (`TORNGAT_PLATFORM_API`): the operators' API, for what is under `/v1/platform/` and for
  [your own organization](organizations.md#your-own-workloads), `system`. Without it, the
  client uses each host of `--api` at port 8444, or at 8081 for a loopback address, whatever the port given to `--api`.
  Give it when the operators' API is at another address or port, for example behind another name or another tunnel. It takes
  several addresses as `--api` does, and all of the above holds for it, with the name `platform.torngat` in place of
  `api.torngat`. `torngat api METHOD PATH` chooses by the path. The error `cannot connect` names the address it made and
  this option.
- `--ca-file PATH` (`TORNGAT_CA_FILE`): the cluster's CA certificate. Default: with a session, the one kept in it; else `~/.config/torngat/ca.pem` if that
  file exists (`torngat ca download` writes it there), else `/var/lib/torngat/identity/ca.pem` (on a node of the cluster,
  readable by root only). If it cannot be read, or the server cannot be verified against it,
  the client stops before it sends any request.
- `--key-file PATH` (`TORNGAT_KEY_FILE`): the key file (its certificate, then its key, PEM) of an administrator or of a
  [service account](../user/service-accounts.md), default `~/.config/torngat/admin.pem`. The file at the default place is for the operators' API
  alone: for what is in a customer's organization the client takes the one session there is, or stops before it sends anything. A file
  that you name is used on both, and an administrator's key is refused by the customers' API (`403`,
  [what you cannot do there](organizations.md#what-you-cannot-do-in-a-customers-organization)). The key is never taken on the command line, never printed, and never sent: the
  client proves it in the TLS handshake. See [Administrator keys](#administrator-keys).
- `--session NAME` (`TORNGAT_SESSION`): act with a [session](../user/sign-in.md), a person's sign-in or a service account's impersonation in another
  organization, not with a key file alone. Without it, the key file that you name is used; else the [current session](#the-current-session), if there is one;
  else, for the operators' API, the key file at its default place, if it is there; else the one session there is. Of a session and a key file both given, an option goes before a variable; both as options, or both as
  variables, are refused. `torngat login` makes one, `torngat login --user` one of a [local user](../user/sign-in.md#sign-in-with-a-passkey), and `torngat login --super-admin` one of the organization's [super admin](../user/sign-in.md#the-super-admin), which is used
  without `--session` only when there is no other. A session keeps the API's addresses and the CA certificate it was made with: they are used when neither
  `--api` nor `TORNGAT_API`, or neither `--ca-file` nor `TORNGAT_CA_FILE`, is given. `torngat whoami` says who the API takes you for (with a key, give
  `--organization`), and `torngat logout` ends a session and removes it. `torngat org switch ORG` makes one at another organization
  of the session you have ([external organizations](../user/external-organizations.md#switch-to-another-organization)), and the current one.
  `torngat service-account impersonate` makes one of a service account's key ([service accounts](../user/service-accounts.md#use-it-in-your-program)): that session is used
  beside the key, whose file it names, and only with the key it was made with: another key in the file makes a new one.
- `--project ORG/PROJECT` (`TORNGAT_PROJECT`): for volumes, instances, and the images and networks of a project. A delete
  (`access revoke` and `tag detach` too) in the project of the variable first prints on standard error what goes, whole:
  `deleting orgs/acme/projects/web/networks/lan (project of TORNGAT_PROJECT)`. A delete that loses data wants the
  project typed: `volume delete`, `instance delete` and `image delete` do not take the variable, give `--project`.
- `-o table|json`: lists are tables by default. `get` (also `show`) always prints JSON. With `-o json`, a list is a JSON array.

Errors go to standard error as `error: <status>: <message>`, with exit code 1. Failures with no HTTP status (the API is
not reachable, the answer is not JSON, a timeout) also print `error: ...` and exit with 1. A change (create,
update, delete) answered `503` without `Retry-After`, or with no answer at all, may have been made: the error says
so. Read before you send it again; a `409` (`ALREADY_EXISTS`, or a changed object) or a `404` right after you run a
create or a delete again may mean that the first one was done. When the constraints of an organization cannot be read, the
`503` says that nothing was made; so it does for its custom constraints. A wrong command line
exits with 2. Hidden characters in what the server says (control, bidi and zero-width characters) are shown as
`^X` or `\u{XXXX}` in tables, errors and console output, and as JSON escapes in JSON.

A change in a customer's organization says first, on standard error, where it is made and with what:
`organization: acme (session acme)`, or `organization: acme (key in the file given to --key-file or TORNGAT_KEY_FILE)`. It is said once in
a command, before the first change is sent, also by `torngat api`. A read, a sign-in and what is of the platform say nothing. Standard output stays
as it is.

### The current session

`torngat org switch ORG` makes a session the current one: later commands act with it when they name no other session and no key file, in
every terminal of this user, until the next switch. If you never switch, there is none, and commands choose as they always did.

| To | Run |
|---|---|
| Switch to an organization, or back to your own | `torngat org switch ORG` |
| Say which of several sessions there | `torngat --session NAME org switch ORG` |
| Keep one terminal at another organization | `export TORNGAT_SESSION=NAME` in that terminal |
| Have no current session again | `torngat org switch --none` |

- Where you have a session of your own at ORG, that one is current, and nothing is asked of the API. Else one is made of your session at your own
  organization ([external organizations](../user/external-organizations.md#switch-to-another-organization)).
- **Nothing takes its place by itself.** When the current session is over, or signed out, or another one has its name, commands fail and
  say what to run: no other session and no key file is used.
- From a current session that cannot be used, `org switch ORG` goes only to a session that is there, of the same person at the same
  cluster. To go to another one, or to have one made, name it: `torngat --session NAME org switch ORG`.
- A session of another person at ORG is never taken unasked either: name it. The command says as whom you act.
- The administrator's key at `~/.config/torngat/admin.pem` is not used by itself while a session is current: a command of the platform fails,
  sends nothing, and says to give `--key-file ~/.config/torngat/admin.pem`.
- `--org` can be left out of `list` commands, of `catalog` and of `custom-constraint test`: they ask in the organization of the current session.
  (`provider list`, `role list`, `suspension list` and `access` want it.) A delete always wants the organization typed.
- A command that names another organization acts there, for that command alone, with a session that was made of the same sign-in. If there is
  none, it sends nothing.
- `TORNGAT_PROJECT` with a project of another organization than the current session's is refused: unset it, or type `--project`.
- When there is a current session, a new `torngat login` is the current one from then on. One with `TORNGAT_SESSION` set is not, nor the
  super admin's, nor what `torngat service-account impersonate` makes: these are used with `--session`.
- `torngat logout` signs out of the current session. Switch, or run `torngat org switch --none`, before the next command.
- `org switch` is refused while `TORNGAT_SESSION` or `TORNGAT_KEY_FILE` is set, as later commands there would not follow it.

Which session is current is in `~/.config/torngat/current`, with its organization, its cluster and who signed in
(a local user's uid, or a hash). It holds no secret.

## Nodes

```sh
torngat node list
torngat node get n2
torngat node delete n2
torngat node renewal-token n2 --out n2.renewal-token [--ttl-seconds 3600]
torngat node set-roles n2 compute        # or controller,compute; none removes all roles
torngat node set-roles n2 compute,standby-controller [--peer-address 10.0.0.2[:7445]]
torngat node set-roles n3 compute,controller [--peer-address 10.0.0.3[:7445]]
torngat node set-host-version n2 2026.2.0   # none clears it
torngat node ineligible n2 [--role compute]  # no new work on the node, or no new instance only
torngat node eligible n2 [--role compute]
torngat node removals [n2] [--ended]
torngat node force-remove n2 standby-controller [--confirm n2] [--drop-report-time]   # or controller
```

`node get` (or `node show`) prints the node's record as JSON. Its `status.controller_refusal`, when there, says why
the node's controller program refuses to start (`recovery_cut_short`: a `torngatd recover-store` cut short): what the
node reports, a hint to check on the node ([A recovery cut short](backup.md#a-recovery-cut-short)). Its
`status.member_fault`, when there, says what the node reports is wrong with it as a controller: `cannot_catch_up`, its
copy of the store ([A controller that was away too long](nodes.md#a-controller-that-was-away-too-long)), or
`customers_api_not_running`, the customers' API does not run on it
([A controller without the customers' API](nodes.md#a-controller-without-the-customers-api)). It shows one at a time,
the first of these; the role's health shows it too.
On the node of the controller that leads, and only in that controller's answer, its `status.scheduler` says whether
its scheduler places (`placing`) or not (`paused`, with a `reason` and `since`): see
[A paused scheduler](nodes.md#a-paused-scheduler).
Its `status.membership` says whether the node holds a membership of the store (`held`), has cleared one that ended
(`cleared`), or not yet (`clearing`, with a reason): see
[Clear a standby's copy](nodes.md#clear-a-standbys-copy).
`node list` shows each node's roles (`ROLES`, `-` for none). `node set-roles` replaces a node's roles: a node that joined
has none and gets no instance until it has `compute` (see [Roles](nodes.md#roles)). Unknown role names are refused, and so is removing `compute` while an instance is assigned to the node (see
[Roles](nodes.md#roles)).
`node set-roles` keeps a node's target host version; `node set-host-version <node> none` clears it.
`node ineligible` stops placing new instances and new image imports on a node; with `--role compute`, new instances
only. `node eligible` opens it again. Each reads the node and sends the change with its etag (again after a `409`).
`node list` shows the node's own placement (`PLACEMENT`); `set-roles`, `set-labels` and `set-host-version` keep it, and
taking `compute` away drops the role's own (see
[Stop placing work on a node or on compute](nodes.md#stop-placing-work-on-a-node-or-on-compute)).
`set-roles`, `eligible` and `ineligible` then print each role's placement and health on standard error, for example
`node n2: compute: ineligible (starting); starting: the node has not taken the role yet` (see
[What a node's states mean](nodes.md#what-a-nodes-states-mean)).
`node list` shows in `REACHABLE` whether the controller that leads hears the node: `online`, `offline` after a minute
without a heartbeat, `-` before its first connection to this release (see
[A node that is offline](nodes.md#a-node-that-is-offline)).
`standby-controller` makes the node a member of the controllers' store; `--peer-address` is where the other members
reach it (see [Standby controllers](nodes.md#standby-controllers)); without it, `set-roles` prints the address it took.
A standby answers the operators' API too, on port 8444, and sends every request but the version to the controller that
leads: it can be one of the addresses of `--platform-api`. It has no customers' API: at port 8443 nothing answers, and the
client goes on to the next address.
`controller` makes another node a controller that takes the keys and then votes, with stricter checks (its key in its TPM,
the boot setting's `boot` and `db` lists set; see [More controllers](nodes.md#more-controllers)). Taking `controller`
away from a voter, the first controller included, ends its membership; refused for the last voter and while the other
voters would not keep a majority that answers. Update every node first (see
[Removing a controller](nodes.md#removing-a-controller)).
`node get` shows the membership in `status.member`.
`node set-host-version` records the host image version a node is meant to run, beside the version it reports (`TARGET`, `-`
for none; see [Target host version](nodes.md#target-host-version)). It is what `torngatd host-update stage` on the node
writes, and only that exact version ([Updating a node's operating system](changes.md#updating-a-nodes-operating-system)).
A version that is not `year.release.revision` is refused.
`node list` also shows when each node's certificate expires, with `WARNING` when its renewal has not succeeded and
expiry is near; `node get` shows it in `status.certificate` (see [Certificates](nodes.md#certificates)).
It also shows the operating system and platform versions each node runs (`OS`, `PLATFORM`) and its last update of
the operating system (`HOST UPDATE`: `staged <version>` when a new version waits for the next start, `FAILED <version>` when one was tried and not kept or its write did not finish); `node get` shows
them in `status.host` (see [A node's host image and last update](changes.md#a-nodes-host-image-and-last-update)).
`node renewal-token` makes a one-time token that gives a node whose certificate has expired a new one (`torngatd
renew` on that node, see [A node whose certificate has expired](nodes.md#a-node-whose-certificate-has-expired)). It
writes the token to `--out`, a file it makes with mode 0600 (it refuses one that exists), and never prints it. It is
refused for the controller's own node, whose certificate its controller program renews when it starts.
`node set-roles` that takes `controller` or `standby-controller` away prints a line for the removal it starts, and
`node removals` shows where each removal of a role stands (see
[A removal waits for its node](nodes.md#a-removal-waits-for-its-node)): of every node, or of the one named, its node,
role, member number, state (`requested`, `in progress`, or `failed` past its time limit), since when, its time limit
and what the node reports, with a line under the table in words. With `--ended` it shows the removals that ended
instead: how (`reported`, `never joined`, `restore`: the node or a restore ended it; `forced`, `forgotten`: an
administrator did), when, the administrator's key that did it, and for a forced or forgotten one a line saying what
its machine may still hold, until the node reports that membership cleared (`since reported cleared` then).
`node force-remove <node> <role>` stops the cluster's wait for the node to clear a `controller` or
`standby-controller` membership that was taken away (see
[End a removal's wait from the controller](nodes.md#end-a-removals-wait-from-the-controller)): it does exactly what
`member remove` does (below), for that role only, `--drop-report-time` included. `compute` has no removal to force
in this release.

## Administrator keys

The cluster takes as its administrator whoever proves one of the keys it keeps: 1 to 4 keys, each with a name. It
keeps only their fingerprints (the SHA-256 of the public key, `torngatk1-sha256:...`), which are not secrets. Each key
stays in its file, on the machine that made it.

```sh
torngat admin-key new [--label TEXT]      # a new key in --key-file (never over a file there); prints its fingerprint
torngat admin-key fingerprint             # the fingerprint of the key in --key-file
torngat admin-key list                    # the keys the cluster keeps
torngat admin-key add NAME FINGERPRINT    # at most 4 keys
torngat admin-key remove NAME [--fingerprint FINGERPRINT]   # never the key of --key-file
torngat --key-file ~/.config/torngat/admin.pem admin-key replace \
  --new-key-file ~/.config/torngat/laptop-2027.pem --name laptop-2027
```

- `new` makes an ECDSA P-256 key and a certificate for it signed by itself, in a new file only you can read. Nothing
  is sent anywhere. Give its fingerprint to `torngatd init --admin-key`, or add it with another key. The label (at
  most 64 characters) is written in the certificate, which `torngat` presents to the API in every connection: put
  nothing secret in it.
- A certificate made again for the same key (other dates, another label) is the same key. Any other certificate (one
  of another key, a node's) is refused like none: `401 UNAUTHENTICATED`.
- Each request is checked against the keys the cluster keeps: a removed key is refused from its next request, also on
  a connection already open. A console session already open is checked again about once a minute, and closes with code
  1008 once its key is removed. While that cannot be checked it stays open, for 2 minutes at most, and then closes with
  code 1013: open it again later. It also closes when the controller that
  holds it stops leading or loses its connection to the node, and when the node's agent stops or restarts (close code
  1012: open it again). A key just added is taken at
  once through the controller that added it, and within a second through the others.
- `remove` never removes the key the call is made with (so never the last key either): remove it with another key.
  With `--fingerprint`, the key is removed only if the key under that name is that one (`409 ABORTED` otherwise: it
  was replaced meanwhile).
- Two changes made at once: one is taken, the other is answered `409 ABORTED`; list the keys again and retry.
- `replace` adds the new key with the old one (under `--name`, here `laptop-2027`), makes one call with the new one,
  then removes the old one, only if the key under its name is still the old one. If the new key is refused, it tries
  once more after a second. If a step fails, it stops with an error that says which keys are kept, and exits with 1.
  If it is cut off (a lost connection, a power cut, a change of leader), run it again: it goes on from what the
  cluster keeps, and never leaves it without a key.
- `torngat` never prints a file path you gave (`--key-file`, `--ca-file`, `--out`, `--new-key-file`, `--cert`,
  `--ssh-key-file`, `--data`, or `TORNGAT_KEY_FILE` and `TORNGAT_CA_FILE`): its messages say "the file given to
  `--key-file`", and so on. A default path, such as `~/.config/torngat/admin.pem`, is shown. An API address is shown
  when its host is an IP address or a DNS name in lowercase; any other is called "an address given to --api" (or to
  `--platform-api`).
- If a key file, or a line of one, is pasted by mistake into an option, no error or other message of `torngat` repeats
  any part of it. PEM armour (`-----`, the dashes around `BEGIN PRIVATE KEY`) in any argument, or in
  `TORNGAT_API`, `TORNGAT_PLATFORM_API`, `TORNGAT_PROJECT`, `TORNGAT_SESSION`, `TORNGAT_KEY_FILE` or `TORNGAT_CA_FILE`, is refused before anything else, with
  a message that shows none of it, and nothing is sent (exit code 2). Where a
  path or `--label` goes, text that is clearly a key is refused with `this looks like key text, not a file path`: a
  line break or other control character, a space at either end, or more than 1024 bytes. A single line of a
  key without these is taken as a file name: reading it fails, but an option that writes (`--out`, `--new-key-file`,
  `admin-key new --key-file`) makes a file named after that line in the current folder, readable only by you. Delete
  it. Where a fingerprint, a name, roles, an address or a network goes, the value is refused and the error names the
  option, never what was typed (an option given no value at all says that a value is required). An unknown option
  that is a short lowercase word, such as `--nope`, is still shown, to say what was wrong. A SHA-256 that may be a
  key in hex (`boot remove-signer --sha256`, `trust
  --ca-fingerprint`) is not repeated when it is refused. Free text such as `--description` is otherwise not checked for
  key text: a single line of a key there is sent to the cluster. `torngat api --data` refuses a body, from a file or
  from standard input, that holds a private key (its `-----BEGIN ... PRIVATE KEY-----` line, also inside JSON),
  with a message that shows none of it, and sends nothing (exit code 2); a certificate is sent as usual. A single
  line of a key in the body, without that line, is sent. A value the cluster takes and keeps (an image's
  checksum, URL or description, a pool's source) is shown in its answer, like any value it stores. A body the API
  cannot read (not JSON, or not of the form the request takes) is refused with one fixed message that repeats none
  of it: `invalid request body: it is not the JSON this request takes (what was sent is not repeated)`.
- `torngatd` also refuses PEM armour (`-----`) in any of its own arguments, before anything else, with a message that
  shows none of it and nothing done (exit code 2).
- A lost key while another is kept: add a new key with the other one, and remove the lost one. Every key lost: on a
  controller that is the only voter, stop `torngatd` and set one ([Set the administrator's key on the
  node](changes.md#set-the-administrators-key-on-the-node)); with several voters, only a [restore](backup.md#restore) with `--admin-key` brings one back.

## Cluster level

```sh
torngat level show
torngat level hold
torngat level unhold
```

`level show` prints the cluster level, the release `year.release` that every controller and standby controller runs,
and whether it is held: `{"level": "2026.1", "hold": false}`. `level hold` keeps it from rising, for example to be able
to go back to the previous release, and `level unhold` lets it rise again once every member runs a higher release. Both
print the level as stored afterwards. The level itself cannot be set: the controller that leads raises it, and never
lowers it (see [The cluster level](changes.md#the-cluster-level)). Only an administrator can use these commands.

## Where nodes take their stream

```sh
torngat streams show
torngat streams voters
torngat streams leader
```

Each node gets the changes meant for it over one stream. `streams show` prints where nodes take it:
`{"streams": "leader", "etag": "..."}`. With `leader`, the default, every stream comes from the controller that
leads. `streams voters` lets each node take its stream from one voting controller chosen from its name, which
spreads that load over the controllers; the node still registers, reports and asks for keys at the leader, and its
stream goes back to the leader by itself whenever the chosen controller cannot serve it. `streams leader` brings
every stream back to the leader: each node compares once more with the leader. Both print the setting as stored
afterwards. Turn `voters` on only once every controller and every node runs a release that has this command; the
setting is not checked against the [cluster level](#cluster-level). Only an administrator can use these commands.
The API takes the same setting at `/v1/platform/settings/nodestreams`; send back the `etag` that `GET` gave to make
the change only if nobody changed it since.

## Roles of new nodes

```sh
torngat default-node-roles show
torngat default-node-roles set compute     # or compute,storage; none: no role
```

`default-node-roles show` prints the roles every node receives when it joins: `{"roles": ["compute"], "etag": "..."}`; by
default none. `default-node-roles set` replaces them, among `compute`, `storage` and `gateway` (`controller` and
`standby-controller` are refused), and prints the setting as stored afterwards. Only nodes that join afterwards
receive them: a node already listed keeps its roles. While it holds `compute`, a join token is worth that role (see
[Give roles to new nodes automatically](nodes.md#give-roles-to-new-nodes-automatically)). Only an administrator can
use these commands. The API takes the same setting at `/v1/platform/settings/defaultnoderoles`; send back the `etag` that `GET`
gave to make the change only if nobody changed it since.

## Node write budget

```sh
torngat node-writes show
torngat node-writes set --mode count                     # stores the mode only; the rest is kept
torngat node-writes set --writes-per-second 10 --burst 400
torngat node-writes set --default-burst                  # the burst back to the release's default
```

Each node may cause a number of writes to the cluster's store at once (`burst`), then a number each second
(`writes_per_second`); the reports and registrations a node sends are what writes. With `mode` `count`, a node over
its budget is served and counted in the controller's log; with `enforce`, its write is refused and the node is told
when to come back. `writes_per_second` is 1 to 50 and `burst` 50 to 5000; a value out of these bounds is refused.

`node-writes show` prints the values in effect and, in `defaults`, those that are the release's default:
`{"writes_per_second": 5, "burst": 200, "mode": "enforce", "defaults": ["writes_per_second", "burst", "mode"],
"etag": "..."}` on a cluster that never set it. A value that is a default is not stored: it follows the default of the
release the controllers run, so a later release that changes a default changes it on this cluster too. A value you set
is stored and kept until you change it or return it to the default.

`node-writes set` stores what you give and keeps the other values as they were, stored or default: `--mode count`
stores the mode alone. `--default-writes-per-second`, `--default-burst` and `--default-mode` return a value to the
default. It reads the setting and writes it back; it is refused if someone else changed the setting meanwhile: run it
again. It prints the setting afterwards. Only an administrator can use these commands.

The API takes the same setting at `/v1/platform/settings/nodewrites`. `GET` answers as `node-writes show` prints.
`PUT` takes the values to store, `writes_per_second`, `burst` and `mode`, each optional, and replaces what is stored:
a value left out is the default (`{}` returns every value to the default), and `null` is refused. Send the `etag` that
`GET` gave to make the change only if nobody changed it since. Do not send back `defaults`: it is refused.

The controllers follow a change within a second or so, with no restart. A lower burst takes effect at once: a node
with more writes left than the new burst keeps only the new burst. A higher burst or rate does not refill anyone at
once: each node's budget fills at the new rate from the change. A new controller that takes over (or a restart) gives
every node a full burst. While a controller starts, it counts on the defaults until it has read the setting (a moment
after it starts); then, if the setting differs from the defaults, every node starts again with a full burst of the
setting's.

While a node waits after a refusal, it sends nothing that costs a write, its status included: a step of removing its
controller role that it reports in its status reaches the controller up to that wait later (about a second in this
release, as the controller's hint is 1 s; at most 75 s if a controller asks for more), and the removal waits as long.

When to raise it: a well-behaved node stays far below the default. Raise the burst if the controller's log names
nodes as over their budget when many instances start or stop together on them (for example, after a node restarts
with many instances), and those nodes behave otherwise. Raise the rate only if such nodes stay over it. To stop
refusing while you find out, set `--mode count`: nothing is refused, and the log still names who would have been.

If the stored setting cannot be read (for example, written by a later release), the controllers use the defaults
(200, 5 a second, `enforce`) and each controller logs the error once for each value stored; `node-writes show` and `node-writes set` fail: the API answers
`500` to `GET`. To replace it, send a `PUT` to `/v1/platform/settings/nodewrites` with the values to store and no
`etag`, as an administrator; it is taken whatever is stored.

## Nodes registered in advance, labels

```sh
torngat node register n5 --roles compute --label rack=r12   # roles: none by default
torngat node registrations
torngat node unregister n5
torngat node set-labels n2 rack=r12 zone=a                 # none: no label
```

`node register` registers a node before it joins, with the roles (`compute`, `storage`, `gateway`, or `none`, the
default) and labels it receives at its join; only a join token made for that name joins it, and the join uses the
registration up. It is refused for a node that exists. `node registrations` lists those not used yet (`-o json` for
JSON), `node unregister` deletes one. `node set-labels` replaces a node's labels with the etag it read (`none` removes
them). See [Register a node in advance](nodes.md#register-a-node-in-advance) and [Labels](nodes.md#labels).

## Members of the store

```sh
torngat member list
torngat member list -o json
torngat member list --removed
torngat member renew n2
torngat member remove n2 [--confirm n2] [--drop-report-time]
```

`member list` shows every member of the controllers' store that is not removed, then each removed one whose removal
still waits for its node (see [A removal waits for its node](nodes.md#a-removal-waits-for-its-node)): its number,
node, kind, state and peer address, and, from the controller that leads the store, its place there (`RAFT`), how many changes it is behind
(`BEHIND`) and when it last answered (`LAST CONTACT`): whichever controller you give the client, the command is
answered by the one that leads. Member certificates' expiry is not shown. Under the table, a line says how many
voters there are and how many of them may be down (two voters tolerate none, three or four tolerate one; with
exactly two, a warning that losing one for good means a [restore](backup.md#restore)), and a line
for each controller member that does not vote yet says what it waits for: to be added, the keys a leader needs, or
(once it holds them) to be made a voter. A line for each removal that waits says its state (`in progress`, or
`failed` past its time limit), since when, what the node reports (`no report (earlier release, or see the node's
log)`, a membership held, still clearing and why, `reports cleared (cluster not checked)`: the list does not compare
the cluster the node names with this one, the controller does before it records the removal as over) and what its
machine may still hold; a current member
whose node reports it cleared gets a line too (`cleared on the node: renew it or take its role away`). See
[See the members](nodes.md#see-the-members) and
[More controllers](nodes.md#more-controllers).

`member renew <node>` gives a standby controller a fresh copy of the store, from the controller, while everything
runs: its membership ends and it becomes a member again under a new number (see
[Give a standby a fresh copy](nodes.md#give-a-standby-a-fresh-copy)). It is refused for a node without the role
`standby-controller`, for a controller, while the membership is already being removed, and for a node that does not
report its membership (`runs a release that does not report its membership: update it first`) or runs a newer release
than the controllers (`update the controllers first`), since it could not be made a member again.

`member list --removed` lists the memberships whose removal ended, as `node removals --ended` does.

`--drop-report-time` is for one case only: the command was refused because the node's last report "is stamped ...,
more than 5 minutes ahead of this controller's clock" (a controller's clock was wrong when it received that report),
and the node cannot report again (it is off). Correct the clock first. The flag clears that time, then ends the wait;
the node is made a member again only once it has reported again. If the command is still refused after the clear, or
fails, the time stays cleared, with the same effect; run the command again. A time not more than 5 minutes ahead is
kept: the flag then changes nothing. The API refuses it with `compute` in a `forceRemoveRole` body. Without the flag, wait until the controller's clock
is within 5 minutes of the time the error shows, or restart `torngatd` on the node so that it reports again.

`member remove <node>` stops the cluster's wait for a node whose `controller` or `standby-controller` role was taken
away and that never reported that membership cleared (see
[End a removal's wait from the controller](nodes.md#end-a-removals-wait-from-the-controller)). Nothing is erased on
the node. It first shows each membership of the node that waits, what the node reports of it, and what its machine
may still hold:

```text
The cluster stops waiting for n2 (member 7). Nothing is erased on it. It may still hold a copy of the store and its
member keys. Run `torngatd member reset` on that machine, or wipe it.
```

(for a former controller: `a copy of the store, its member keys, the cluster CA's key and the platform key. They
are not revoked.`), then asks you to type the node's name. Without a terminal (a script) it does nothing unless
`--confirm <node>` gives the same name. It ends each waiting membership of the node it showed, one at a time, and
prints the same lines again with the answer (one that ended meanwhile is said and skipped, and listed as
`already_ended` with `-o json`; if another is refused, the ones already ended are still printed, with `-o json`
too). A membership still being removed by the controller (`requested`) and one whose mark cannot be read are named
and left as they are; if nothing else waits, the command is refused (for a controller whose removal waits for a
majority that answers, see
[A cluster that lost most of its controllers](backup.md#a-cluster-that-lost-most-of-its-controllers)). It is also
refused before anything is asked while the node holds a current membership, and when nothing waits. It works for a
node whose record was deleted under an earlier release; `node force-remove` needs the node, and says so first.
`torngat api` can make the same calls (`POST /v1/platform/members/<node>:remove` with `{"member": 7}`,
`POST /v1/platform/nodes/<node>:forceRemoveRole` with `{"role": "standby-controller", "member": 7}`) without the
confirmation. A controller of a release without these commands answers `the controller runs a release without this
command: update the controllers first`.

On a standby controller itself, with `torngatd` stopped, `torngatd member reset` clears a copy of another cluster
(after a restore) or of a cluster that is gone; on a former controller it asks for `yes` and makes it a plain node
(`--controller <host:port>` on the first controller), and `--replaced` deletes the copies a restore in place set
aside (see [Clear a standby's copy](nodes.md#clear-a-standbys-copy)).

On any node, with `torngatd` stopped, `torngatd set-controller <host>:7443` makes that controller the address the node
dials and forgets its list of controllers: for a node that can reach no controller of its list any more (see
[More controllers](nodes.md#more-controllers)).

A `torngatd` command refused because another process holds the state directory it takes itself (for example
`torngatd member reset` while `torngatd` runs) exits with 75; most other failures exit with 1. An offline command refused
in `/var/lib/torngat-controller` (its controller half) still exits with 1.

## Boot attestation

```sh
torngat boot show
torngat boot add-signer <pk|kek|db|boot> --cert <file>      # a PEM or DER certificate
torngat boot remove-signer <pk|kek|db|boot> --cert <file>
torngat boot remove-signer <pk|kek|db|boot> --sha256 <hex>  # or the SHA-256 that boot show lists
torngat boot set-required <true|false>
```

`boot show` prints the boot attestation setting: whether nodes must prove what they booted when they join, and the Secure
Boot certificates accepted in each list (see [Boot attestation](nodes.md#boot-attestation)). `add-signer` takes the
certificate file only: it computes the SHA-256 of the certificate's DER encoding itself, the value the setting lists.
`add-signer` and `remove-signer` read the setting, change one list and write it back whole; the other lists and `required` are kept. `set-required`
changes `required` only. Each writes only if the setting has not changed since it was read; otherwise it is refused and
changes nothing: run it again. Adding a certificate already in the list, or removing one that is not, is refused and
changes nothing. A file that is not one certificate is refused. While boot attestation is required, a change that would refuse
every join is refused; `boot show` prints a note on standard error when the setting refuses every join. `node get`
shows a node's last check in `status.boot`.

## Storage

```sh
torngat pool create n1-data --node n1 --driver lvm --source data
torngat pool list
torngat volume-type create fast --pool n1-data --pool n2-data --description "local disks"
torngat volume-type list
torngat pool delete n1-data
torngat volume-type delete fast
```

`--driver` is `lvm` or `zfs`. The pool list shows its capacity; reservations are in `torngat pool get`.
See [storage](storage.md).

## Organizations and projects

```sh
torngat org create acme --display-name "Acme Inc." [--description TEXT] [--request-id UUID]
torngat org list
torngat org show acme
torngat org update acme --display-name "Acme Group" [--description TEXT] [--web-session SECONDS|unset] [--cli-session SECONDS|unset]
torngat org quota get acme
torngat org super-admin-status acme
torngat org super-admin acme
torngat org super-admin-code acme --out FILE [--ttl-seconds N] [--recover [--confirm acme]]
torngat org remove-super-admin-passkey acme "safe, head office"
torngat org delete acme [--confirm acme]
torngat org constraints show acme
torngat org constraints set acme [--max-vcpus N] [--max-memory-mib N] [--max-volume-gib N]
                                 [--project-images any|uploads_only|none] [--external-networks true|false] [--replace]

torngat folder create acme/team [--parent eng] [--display-name TEXT] [--description TEXT]
torngat folder list --org acme [--parent eng]
torngat folder show acme/team
torngat folder update acme/team --description "the team's own"
torngat folder move acme/team --parent ops|--no-parent [--confirm team]
torngat folder delete acme/team [--uid UID]

torngat project create acme/web [--parent team] [--display-name TEXT] [--description TEXT]
torngat project list --org acme [--parent team]
torngat project show acme/web
torngat project quota get acme/web
torngat project quota set acme/web [--instances N] [--vcpus N] [--memory-mib N] [--volumes N] [--storage-gib N] [--images N] [--networks N]
torngat project quota reset acme/web
torngat project update acme/web --description "public site"
torngat project move acme/web --parent ops|--no-parent [--confirm web]
torngat project delete acme/web [--uid UID]
```

- A project is written `ORG/PROJECT`, a folder `ORG/FOLDER`. These commands do not use `--project`.
- `--parent` is the name of a folder of the same organization. `folder list` and `project list` without it show
  every folder and project with the folder it is in: see [folders](../user/folders.md).
- `folder move` and `project move` print on standard error which roles end and which begin to count in what is moved. Without a
  terminal they need `--confirm` with its name.
- `torngat project quota set` limits one project within what its organization may have: `N` is a number, or `none`. See
  [limits of one project](../user/projects.md#quota-of-a-project).
- `torngat service-account` works on the service accounts of an organization and their keys: see
  [service accounts](../user/service-accounts.md).
- `torngat external-org` works on what an organization says of others: see
  [external organizations](../user/external-organizations.md).
- A delete is refused while something is in the object. Without `--uid`, the delete of a project or a folder is of the one that has the
  name now; give it in a script that may send the delete again.
- `org delete` asks you to type the organization's name before it sends anything, because that name can never be used
  again. `--confirm <name>` gives the same name; without a terminal it is needed. With another name nothing is sent.
- `org super-admin-code` writes a code for the [super admin](organizations.md#its-super-admin) of an organization to a new
  file, with mode `0600`, and never to the terminal. This comes first in a new organization. With `--recover` it works in one that
  is in use too, and every passkey the account has stops at once: it asks for the organization's name, or takes it from `--confirm`,
  and needs an administrator's key. That is the way in to an organization
  [that nobody administers any more](organizations.md#when-nobody-administers-it-any-more). `org super-admin-status` says whether the account opens, by how many passkeys, and whether a code
  waits; it is for the platform's operators. `org super-admin` shows the account to the organization's own `admin` and `auditor`, with
  the passkeys' names, and `org remove-super-admin-passkey` takes one of them away, by name, but not the last.
- `--request-id` takes a UUID that you make: the same command sent again with it makes nothing twice, and prints the
  organization the first one made. With another name or other texts, the same id is refused.
- `update` changes the texts given and keeps the other. An empty text (`--description ""`) clears it.
- `org constraints` shows and changes the [constraints](../user/projects.md#constraints-of-the-organization) on what may be made in an
  organization. `set` changes the limits given and keeps the others; with `--replace` those not given are taken away.
  `none` in the place of a number is no limit.
- The customer can read and change the description and labels of its organization and its projects, once there are
  accounts for customers: write nothing there that it should not see.

See [organizations and projects](organizations.md).

## Suspensions

```sh
torngat org suspend acme --reason TEXT [--note TEXT] [--level changes] [--deletes allowed] [--confirm acme]
torngat project suspend acme/web --reason TEXT [--note TEXT] [--level changes] [--deletes allowed] [--confirm web]
torngat suspension list [--org acme] [--resumed]
torngat suspension show ID|ORG|ORG/PROJECT
torngat suspension change ID|ORG|ORG/PROJECT [--level stopped|changes] [--deletes allowed|refused] --reason TEXT [--confirm NAME]
torngat suspension resume ID|ORG|ORG/PROJECT --reason TEXT
```

- A suspension refuses the customer's changes until it is resumed. It deletes nothing. At its usual level, `stopped`, it also stops
  the instances of the organization or the project, and none starts.
- With `--level changes` the instances run. That keeps no evidence: what is inside them
  can still change.
- `suspension change` takes `--level`, `--deletes` or both. `--level stopped` asks for the name again; `--level changes` starts
  everything that should run, at once.
- With `--deletes allowed`, what is in the organization or project can be deleted while it is suspended, by its people too,
  unless another suspension on it refuses. A deleted disk is erased for good, with any evidence on it.
- The customer reads the `--reason` of a suspension. It never reads the `--note`, nor the reason of a change or a resume.
- `org suspend` and `project suspend` ask you to type the name again before they send anything; `--confirm` gives it, and
  is needed without a terminal.
- After a suspension, and with `show`, the last line counts the instances that their nodes have not reported stopped, and
  names the nodes. Those may still run.
- `resume` with a name finds the suspension's id and prints it. If no answer comes, send the resume again with that id: by the
  name, it would resume a later suspension.
- `resume` says when what was suspended stays suspended by another suspension, of the organization or of a project.
- Every change by the customer's people is refused; they can still read, and disable an identity provider.

See [Suspend a customer](organizations.md#suspend-a-customer).

## Access for support

```sh
torngat support request ORG|ORG/PROJECT --reason TEXT [--role viewer|editor] [--for 2h] [--reference TEXT]
torngat support list ORG
torngat support show ORG ID
torngat support cancel ORG ID
torngat support revoke ORG ID
```

- `request` gives nothing until the organization approves. The customer reads the `--reason` and the `--reference`.
- `list` shows what was asked for, and once it is approved what was given, which can be less.
- `cancel` is for a request that is pending or `unreadable`, `revoke` for an access that is active.
- With the access, work on the customers' API with `--key-file ~/.config/torngat/admin.pem`.

See [access for support](organizations.md#access-for-support).

## Quotas

```sh
torngat quota list
torngat quota get ORG [--recount]
torngat quota set ORG [--instances N] [--vcpus N] [--memory-mib N] [--volumes N] [--storage-gib N] [--images N] [--networks N] [--projects N]
torngat quota reset ORG
torngat quota defaults get
torngat quota defaults set [the same options]
```

- What each organization holds and the most that it may, as `used/limit`. For the operator: reading takes `platform.viewer`,
  `platform.admin` or an administrator's key; `defaults get` and whatever changes something take `platform.admin` or that key.
- `N` is a number, `unlimited`, or `default` for no limit of its own. `set` keeps the limits that you do not name.
- A limit below what is held deletes and stops nothing.
- `?` in the list: that limit cannot be read, and nothing more of it can be made. A warning before the table says whose it is.
- `-` in the list: what that organization holds is not known now. List again, and look in the controller's log if it stays.
- `--recount` counts from all the records again.

See [Quotas](organizations.md#quotas).

## Identity providers

```sh
torngat provider create acme/corp --issuer https://login.example.com/realms/acme --client-id torngat-acme
torngat provider list --org acme
torngat provider show acme/corp
torngat provider update acme/corp --max-token-age 1800
torngat provider disable acme/corp
torngat provider enable acme/corp
torngat provider delete acme/corp
```

- A provider is written `ORG/PROVIDER`. `update` replaces what is given and keeps the rest.
- `--platform PROVIDER` in place of `ORG/PROVIDER` names one of the platform's own, for operators, and
  `provider list --platform` lists those.
- `--web-client-id ID` is the client id that the web interface signs people in with; it is added to those accepted.
  `login-file` leaves it out when one other is left, and says which one the file has.
- `torngat provider web-secret set ORG/PROVIDER [--secret-file PATH] [--etag ETAG]` gives that client's secret, on standard input or in a file, and
  `web-secret remove ORG/PROVIDER` takes it away ([the secret of a web client](identity-providers.md#the-secret-of-a-web-client)).
- `--provider-ca FILE` is the certificate of the provider; `--ca-file` is always that of the cluster.
- `disable` never has to wait; a [deny rule](identity-providers.md#when-something-is-wrong) can refuse it to an `admin` of the organization, never to its [super admin](organizations.md#its-super-admin). `enable`, `create`, `delete`, and `update` with `--new-keys`, `--provider-ca` or
  `--no-provider-ca`, can answer that it is too soon, with the seconds to wait (after about 2 seconds: the
  client tries once more first, as for any `429` with `Retry-After`).
- `disable --acknowledge-lock-out` disables the provider that you signed in with, which locks you out. Without it you are refused that;
  the super admin is not asked.
- When `disable` fails, its message says whether the provider **is NOT stopped** or is not known to be. See
  [when something is wrong](identity-providers.md#when-something-is-wrong).
- `enable` is refused when someone else changed the provider at the same moment: look at it, then run it again.
- `delete` needs a provider that is disabled and whose users and groups have no role any more, and its name is never free again. `--etag` deletes it only as that etag
  names it.

For the options and what each provider needs, see [identity providers](identity-providers.md).

## Roles and access

```sh
torngat role list
torngat role show editor
torngat role list --org acme
torngat role create acme/ops --permission compute.instances.get,compute.instances.list --title "Operations"
torngat role update acme/ops --add compute.instances.update
torngat access grant ops user:corp/00u1ab2cd --role-owner organization --project acme/web
torngat access list --role ops --role-owner organization --project acme/web --inherited
torngat access revoke 5b1d7c34-2f0a-4c0e-9c59-7a4a0b8d2e61 --project acme/web
torngat role delete acme/ops
torngat access grant admin user:corp/00u1ab2cd --org acme
torngat access list --org acme
torngat access grant viewer user:corp/00u1ab2cd --folder acme/team
torngat access list --project acme/web --inherited
torngat access troubleshoot --principal user:corp/00u1ab2cd --permission compute.instances.create --project acme/web
torngat access revoke 0f8c2f0e-6c1d-4a55-8a53-0d8f0c7f9b11 --org acme
```

- `--org` is the organization itself, `--folder` a folder with all below it, `--project` (or `TORNGAT_PROJECT`) one project.
  Give one of them: two on the command line are refused. With `--org` or `--folder`, `TORNGAT_PROJECT` is not used.
- Whom a role is for is written `user:PROVIDER/ID` or `group:PROVIDER/ID`, with the identifier as the provider gives it, or
  `orgs/ORG/serviceAccounts/ACCOUNT` for a service account of the organization. A [local user](../user/users.md#name-a-user) is
  `user:local/NAME`, and a [group](../user/users.md#groups) of them `group:local/NAME`. Of another organization, once both agreed, it is
  `user:ORG:PROVIDER/ID` or `group:ORG:PROVIDER/ID`; lists show it so too. In a deny rule `external:ORG` is everybody who comes from it.
- `grant` to a group of a provider marked with `--groups-are-names true` asks for the provider's name; `--confirm` gives it
  without a terminal.
- After a `grant` or a `revoke` with `--org`, a warning says when fewer than two users or groups have `admin` there. A group
  counts as one, also when nobody is in it. Nothing is said when it is not known which count. The warning says who can help:
  the organization's [super admin](organizations.md#its-super-admin) while it opens, or else the platform's operator alone. It names
  both when you may not see the account.
- `revoke` of the last `admin` of an organization asks for the organization's name when the role is your own, or of a group that you
  are or may be in; `--confirm` gives it without a terminal.
- `role create`, `update` and `delete` are for the roles that an organization makes for itself, written `ORG/ROLE`.
  `--permission` can be repeated, or take several with commas. In an `update` it is the whole list; `--add` and `--remove`
  change the one there is, and read it again if somebody else changed it meanwhile.
- `grant --condition FORMULA` gives the role only while the formula is true; `--condition-title TITLE` names it. `deny-rule create` takes the
  same two. See [conditions](../user/access.md#conditions-when-a-role-or-a-deny-rule-counts).
- `grant` gives the predefined role of a name. For one of the organization's own, add `--role-owner organization`.
- `access list --role ROLE` shows only the grants of that role: the predefined one of the name, or with
  `--role-owner organization` the organization's own; a note says so when there is none. With `--project` alone they are
  those given on the project. Add `--inherited` for everyone who has the role in the project, also from a folder above or the organization.
  A grant that cannot be read is in no such list, only in the whole one. One that gives nothing is shown, with `no` under
  COUNTS.
- `role delete` is refused while somebody has the role: revoke its grants first.
- `role list --org ORG --permission PERMISSION` shows only the roles
  that hold that permission.
- `list --inherited` with `-o json` prints the API's whole answer, not only the list; with `--role`, only the grants of
  that role are in it.
- An answer `PERMISSION_DENIED` also names the roles that would do, those of the organization's own apart.
- `access troubleshoot --principal WHO --permission PERMISSION`, with `--org`, `--folder` or `--project`, says why a user or a service account
  has a permission there or does not. It is for an administrator or an auditor of the organization. `--group ID`, repeated,
  says the user's groups, and `--no-groups` that `torngat whoami` shows them an empty list; where it shows `null`, leave out both. See [why somebody may do something, or may not](../user/access.md#why-somebody-may-do-something-or-may-not).

See [who may do what](../user/access.md) for the roles and the rules.

## Deny rules

```sh
torngat deny-rule create acme/no-prod-deletes --project acme/prod --for all \
  --except group:corp/3f0c9a4e-6d1b-4c55-9f1e-2f6a1b7c8d90 --permission storage.volumes.delete
torngat deny-rule create acme/no-changes --whole-org --for all --changes
torngat deny-rule list --org acme
torngat deny-rule show acme/no-changes
torngat deny-rule delete acme/no-changes
```

- A rule is written `ORG/RULE`, one on a project too. `list` shows them all, in **ON** where each counts.
- `create` needs one of `--project ORG/PROJECT` and `--whole-org`, the organization with all of its projects. `TORNGAT_PROJECT` is never
  used here.
- `--for` and `--except` take `all` (`--for` only), `users`, `service_accounts`, or one of them written as for `access grant`: a user, a
  group or a service account.
- The rule `no-changes` stops everybody of the organization, whoever made it too: they can still delete it. `create` prints the command that takes
  the rule back.
- `create` warns when an exception is a group of a provider marked with `--groups-are-names true`.
- `list` warns when a rule is `unreadable`, with the commands that delete the first five, and when there are more than 32.
- No rule holds the organization's [super admin](organizations.md#its-super-admin) back.

See [deny rules](../user/access.md#deny-rules-what-nobody-may-do-whatever-their-roles).

## Custom constraints

```sh
torngat custom-constraint create acme/size --kind instance|volume|image|network [--on create,update]
                            --expression FORMULA | --expression-file FILE --message TEXT
torngat custom-constraint list --org acme
torngat custom-constraint show acme/size
torngat custom-constraint update acme/size [--on create,update] [--expression FORMULA | --expression-file FILE] [--message TEXT]
torngat custom-constraint test --org acme --kind instance|volume|image|network --expression FORMULA | --expression-file FILE
                          --object-file FILE --in-project NAME [--tag KEY=VALUE ...] | --existing PROJECT/NAME [--object-file FILE]
torngat custom-constraint delete acme/size
torngat custom-constraint delete-all acme [--confirm acme]
```

- A constraint is written `ORG/CONSTRAINT` and is for all the projects of the organization: `--project` is refused.
- `test` tries a formula on an object in a file, or on one that exists, and stores nothing
  ([an example](../user/projects.md#try-a-formula)). It succeeds whatever the formula says: look at `result`.
- `--on` says when the constraint counts; without it, `create` and `update` both. `update` replaces what is given in one step and
  keeps the rest.
- Everybody with a role on the organization can read a formula and its message. A file that holds a private key is not sent.
- A create or a change that a constraint refuses (`CONSTRAINT_VIOLATED`), or that has no answer (`CONSTRAINT_FAILED`), prints
  the command that shows each of these constraints. `503` "a formula cannot be checked now" was tried twice already: see
  [troubleshooting](troubleshooting.md).
- `delete-all` works only when the constraints cannot be read, and asks you to type the organization's name. After an update of the
  platform, or a return to the version before, look first whether the other version reads them.
- The constraints hold for the organization's super admin too.

See [custom constraints](../user/projects.md#custom-constraints).

## Tags

```sh
torngat tag key create acme/env --value prod,dev
torngat tag key show acme/env
torngat tag value create acme/env test --description "for a day"
torngat tag attach env=prod --project acme/web
torngat tag list --project acme/web
torngat tag detach env --project acme/web
torngat tag detach --all --project acme/web
```

- A key is written `ORG/KEY`, a tag `KEY=VALUE`. `--org` and `--project` are as for roles, above.
- `attach` replaces the value that the key has there. In the project of `TORNGAT_PROJECT` it first prints on standard error
  what it does and where: `attaching env=prod to orgs/acme/projects/web (project of TORNGAT_PROJECT)`.
- `list` shows what counts there, the organization's tags on a project too, and where each is attached. In place of a key
  that is gone or cannot be read it shows its UID: take that tag off with `detach --key-uid UID`.
- A key that cannot be read is not deleted while something has its tag, or may have it. In this order: `tag list` in the
  places that the refusal names, `tag detach --key-uid UID` there, `tag key delete`.
- `detach --all` takes all the tags of the organization or the project off, also when they cannot be read. With `--org` it
  takes the organization's own, not those of its projects. It needs the organization's super
  admin (in `system`, an administrator's key), and asks for the name of the
  organization or the project; `--confirm` gives it without a terminal. Give `--org` or `--project` on the command line: the
  project of `TORNGAT_PROJECT` is not taken for it. Attach the tags again after.

See [tags](../user/tags.md).

## Volumes

```sh
export TORNGAT_PROJECT=acme/web
torngat volume create data-1 --type fast --size-gib 50
torngat volume list
torngat volume resize data-1 --size-gib 100
torngat volume delete data-1 --project acme/web
```

`volume delete` needs `--project` on the command line, as the data is gone with the volume. With `TORNGAT_PROJECT` alone it
is refused before anything is sent (exit code 2).

It prints the [operation](#operations) and how to wait for it: `volume data-1 is being deleted (operation ID: waiting for its
storage to be freed); follow it with: torngat operation wait ID --project acme/web`. The volume stays, with the phase
`deleting`, until its node has freed its storage. One that was never used is removed at once. With `-o json` the operation is
printed.

`volume resize` sets the new size. The API refuses a size below what the volume was already given, so it
cannot shrink a volume that was grown.

## Instances

```sh
torngat instance create vm-1 --vcpus 2 --memory-mib 2048 \
  --boot-type fast --boot-size-gib 20 --image debian --platform-image \
  --disk data-1 --ssh-key-file ~/.ssh/id_ed25519.pub
torngat instance list
torngat instance stop vm-1 [--wait [--timeout 10m]]
torngat instance start vm-1 [--wait [--timeout 10m]]
torngat instance console vm-1 --bytes 65536
torngat instance delete vm-1 --project acme/web
```

- `--boot-type` and `--boot-size-gib` make a boot disk. `--image` copies it from an image of the project; add
  `--platform-image` for the platform's. `--disk` attaches an existing volume and may be repeated, as may
  `--ssh-key-file` (one key per line).
- `--stopped` creates the instance stopped.
- `instance delete` needs `--project` on the command line, also when the boot disk stays (`keep`). With `TORNGAT_PROJECT`
  alone it is refused before anything is sent (exit code 2).
- `instance delete` does not remove an instance that is on a node at once: it prints `instance vm-1 is being deleted
  (operation ID: waiting for the instance's node to stop it)` and the command that [waits for the
  operation](#operations) (`torngat operation wait ID --project ORG/PROJECT`). The instance stays, with
  the phase `deleting` in `instance list` and `instance get`, until its node has stopped it. An instance that was on no node
  is removed at once: `instance vm-1 removed at once (operation ID, done)`. With `-o json` the operation is printed.
  If the node is down, the instance stays `deleting` until it is back: see [troubleshooting](troubleshooting.md).
- `instance start` and `instance stop` print the [operation](#operations) that they began; `--wait` waits until it is done. A start
  that cannot be is an operation that failed: the command that waits for it says why and exits with 1. A stop takes the
  place of a start that is not done.
- `vcpus` and `memory_mib` change only while the instance is stopped: `instance stop vm-1 --wait`, then `torngat api PATCH` with
  the new size, then `instance start` (see [Changing the size of an instance](../user/README.md#changing-the-size-of-an-instance)).
- `volume resize` sends the one field it changes and reads nothing first: what
  someone else changes at the same moment stays, and of the same field the last change holds.
- `console` prints the end of the serial console log. Control characters are shown as `^X`, so that a guest cannot
  drive your terminal.

## Operations

A create or a delete of an instance or an image, and the delete of a volume, answer with an operation: what it began, and whether it is over.

```sh
torngat operation list --project acme/web
torngat operation get ID --project acme/web
torngat operation wait ID --project acme/web --timeout 30m
```

- `list` has the project's operations, the oldest first. `MESSAGE` is of the error, or what an operation that is not done
  waits for.
- `get` prints the operation as JSON, as the API has it.
- `wait` asks again after 1 second, then 2, then every 5, until the operation is done or `--timeout` is over (10 minutes
  by default; `90s`, `30m`, `2h`; at most 24 hours; `0` asks once). It prints how the operation ended, or with `-o json`
  the operation. What it waits for is said on standard error. Its exit code:

  | Code | Meaning |
  |---|---|
  | 0 | done: what was asked is done |
  | 1 | it failed or was cancelled (`error: operation ID failed: CODE: ...`), or it cannot be read (any other error) |
  | 2 | the command line is wrong; nothing was asked |
  | 3 | not known to be done when the time was over |
  | 130 | you pressed Ctrl-C |

- The wait only looks. The operation goes on after the time is over and after Ctrl-C; run the command again to go on waiting.
- No connection, a controller that does not lead or a busy API does not end the wait: it says so once and asks again until
  the time is over. A controller that does not answer at that moment can make it last a little longer than `--timeout`.
- With a session of `torngat login` the wait renews it when needed. An API or an identity provider that is away then, or
  another command that is renewing the session, does not end the wait either, but can make it last up to about 2 minutes longer
  than `--timeout`: it tries again after a pause that grows to a minute. A session that has ended for good, as at the end of the
  [time from the sign-in](organizations.md#how-long-a-session-lasts), ends the wait: sign
  in again, then run the command again. Ctrl-C at the very moment of a renewal can cost the session: then sign in again.
- With `-o json` standard output holds the operation as it was read last, also when the command exits with 1 or 3, if it was
  read at all. It holds nothing after Ctrl-C. Without `-o json` it holds one line, `operation ID is done: ...`, only with
  exit code 0. Everything else is on standard error.
- `NOT_FOUND` ends it: the project never had an operation with this id, it is another project's, or it was removed: it ended more
  than 30 days ago, or its project was deleted.

**`--wait`** makes the command that begins an operation wait for it: `instance create`, `instance delete`, `volume delete`,
`image import`, `image upload` and `image delete`, also of the platform's images.

```sh
torngat instance delete vm-1 --project acme/web --wait --timeout 30m
```

- It is the wait of `operation wait`: the same `--timeout` (10 minutes by default), exit codes, output and `-o json`. In place
  of what the command prints without `--wait`, standard output has what `operation wait` prints.
- Standard error first names the operation and the command that waits for it again: `note: operation ID began; to wait for it
  again: ...`. Keep it: it is what you need if the connection to your own machine breaks. What is over at once (the delete of
  an instance that is on no node) is not waited for, and has no such line. For a platform's image it is `to read it again:
  torngat api GET ...`, as no command waits for that operation again: it reads once, and exits with 0 also while `done` is
  `false`.
- With exit code 1, that line says which of two it is. With it, the operation began and then failed, or could not be followed
  to its end (the session ended, for example) and goes on. Without it, the change was refused and nothing began, and nothing
  is on standard output; or it was not answered at all: then look whether it was made, as without `--wait`.
- `--timeout` without `--wait` is refused (exit code 2), and so is `--wait` for a command that begins no operation. The
  `--wait` of `node force-remove` is another one: how long the cluster waits before it forces.

The [user guide](../user/README.md#following-an-operation) has a script that waits.

## What the platform offers

```sh
torngat catalog images --org acme
torngat catalog images debian-13 --org acme
torngat catalog volume-types --org acme
torngat catalog networks --org acme
```

`catalog` lists what every project can use, as its users read it: the platform's images that are ready, the volume types,
and the provider networks open to projects. With a name it prints that one whole. It is the same in every organization; a
user names one that they have a role on: a role on the organization itself, not on one of its projects only. What only you
read (an image's import, a type's pools, a network's VLAN and addresses) is in `image --platform`, `volume-type` and
`network --kind provider`. See the [user guide](../user/README.md#what-the-platform-offers).

## Where instances, volumes and images are

```sh
torngat placement instances
torngat placement instances --node n1
torngat placement volumes --pool n1-data
torngat --project acme/web placement volumes
torngat placement images -o json
```

`instance list`, `volume list` and `image list` show what a project's users may read, which says nothing of a node or a
storage pool. `placement` shows it, for every project and the platform, or for the project of `--project` (or
`TORNGAT_PROJECT`) alone.

- `--node` shows only what is on that node, and `--pool` only the volumes of that storage pool. A volume is on the node of
  its pool. A name that does not exist gives an empty list. What was on an earlier node of the same name, since removed,
  is not on this one: it is in the list without `--node` only. If the node is removed while the list is being read, the
  list ends early.
- `-o json` prints for each object its `kind`, `organization`, `project`, `name`, `uid`, `generation`, `cell` and
  `phase`; for an instance or an image `node` and `node_uid`; for an instance `runtime`, `vcpus`,
  `memory_mib` and `parked` (stopped, and holding none of its node's memory); for a volume `pool`,
  `granted_bytes`, `formatted`, `open` (its node has it open), `attached_to` and `grants` (the node that may open it: `node_uid`, `mode`
  `writer` or `reader`, `epoch`, `for` which instance or image, `open`, `ending`); for a volume or an image `size_bytes`.
  What a customer wrote is not there but for the names and an instance's size: no user data, SSH keys, labels, descriptions
  or image URLs.
- Only the platform's administrator reads it (`platform.admin`), not its viewer.
- The API: `GET /v1/platform/placement/instances`, `.../volumes` and `.../images`, with `org`, `project` (with its `org`),
  `name`, `uid`, `node`, `pool` (volumes only), `page_size` and `page_token` in the query. A page can hold fewer than
  `page_size`, or none, and still not be the last: read on until an answer has no `next_page_token`.

## Images

```sh
torngat image --platform import debian-13 --url https://cloud.example/debian-13-genericcloud-amd64.qcow2 \
  --sha512 <128 hex digits> --type fast --description "Debian 13"
torngat image --platform list
torngat image --platform show debian-13
torngat image --platform delete debian-13

torngat --project acme/web image import mine --url https://cloud.example/mine.raw --sha256 <64 hex digits> --type fast
torngat --project acme/web image list
torngat --project acme/web image delete mine
```

- `image` works on the images of the project (`--project`), or on the platform's with `--platform`. With `--platform` the project (the flag or `TORNGAT_PROJECT`) is not used.
- `image delete` of a project's image needs `--project` on the command line: an uploaded image is gone unless you still have the
  file. With `TORNGAT_PROJECT` alone it is refused before anything is sent (exit code 2). With `--platform` it needs none.
- `import` (also `create`) takes the `https://` URL, the checksum (`--sha256` or `--sha512`, lowercase hex) and the
  volume type that keeps the image. The command checks them as the API does before it sends anything. It prints the
  [operation](#operations) of the import, which is done once the image is ready: `torngat operation wait ID --project acme/web`
  waits for it, or `--wait` with the import. That of a platform image is read with `torngat api GET /v1/platform/operations/ID`.
- `delete` prints its operation and the command that follows it; with `-o json` the operation. An image that was never placed
  on a node is removed at once.
- `list` shows the phase (`pending`, `importing`, `ready`, `failed`, `deleting`), the format and the size of the disk.
  `show` prints the whole image, including `status.message`.
- `upload NAME FILE --type TYPE` makes an image from a local file (qcow2 or raw), with `--description` if you like:
  `torngat --project acme/web image upload mine ./debian.qcow2 --type fast`, or `torngat image --platform upload
  debian-13 ./debian.qcow2 --type fast`.
  - It reads the file once to take its checksum, which the image is created with. With `--sha256` or `--sha512` (the
    publisher's, lowercase hex, as `import` takes them) it compares first, and sends nothing when they differ. The image
    is created with the one you give, else with the SHA-256.
  - It refuses a folder, a device, an empty file and a file larger than an upload can be (625 GiB; with `--platform`,
    also the operator's image size limit if you may read it) before it creates anything. A project's limit is
    checked by the API only when the upload is finished: an image over it is refused then, after all of it was sent, and
    is yours to delete.
  - It sends the file in parts of 16 MiB (larger ones for a file over 156 GiB), one at a time, and shows progress
    when standard error is a terminal.
  - A part, or the finish, that fails or does not reach the API is sent again for up to 2 minutes. While the API is busy, a
    part is sent again for up to 5 minutes and the finish for up to an hour, as it may wait for other images that are being
    finished. The addresses are tried once more within 2 seconds, as for every request; then it waits as long as the
    API says. A try that began is not cut by this: the API has 15 minutes to answer a part, and an hour for the finish,
    which reads the whole image.
  - If parts are missing at the finish (the service moved to another machine meanwhile), it sends them again, up to twice.
  - After the upload it says `the API's check matched` and shows the checksum, on standard error. Then it prints the
    operation, as `import` does, or waits with `--wait` and `--timeout`, with the same exit codes.
  - If the file changes while it is sent, the command says so and exits with 1. No image comes of it: delete what is
    there with the command shown. The client never deletes an image by itself.
  - A run that was cut, or failed, is taken up by running the same command again, with the same file, `--type` and
    `--description`. Parts the API already has, by number and size, are not sent again; what is in them is checked only
    at the finish. The message of a failure says what is left. An upload in which nothing changed for a day is removed
    by the service, and the next run sends all of it.
  - Run again for an image that was uploaded already, it says so and exits with 0. It prints the operation, or the image
    itself once that is `ready`. For one that `failed` it says why.
  - If the API's check does not match, delete the image with the command shown and upload the file again.
  - Do not delete the image and make another of its name while an upload of it runs: parts are sent by the image's name, so
    some can reach the new one. The command notices it before it says that anything matched, and the new image's own
    checksum refuses what is not its file.

See the [user guide](../user/README.md#images) for the upload's API.

See [storage](storage.md#images).

## Networks

`network` works on the networks of the project (`--project`) by default. `--kind host` and `--kind provider` work on
the platform's host networks and provider networks. With either, the project (the flag or `TORNGAT_PROJECT`) is not used.

```sh
torngat network --kind host create n1-provider --node n1 --uplink eno2 --vlan 100 \
  --role provider --physnet physnet1
torngat network --kind provider create public --physnet physnet1 --vlan 200 \
  --cidr 203.0.113.0/24 --gateway 203.0.113.1 --first 203.0.113.10 --last 203.0.113.200 \
  --pool-scope external --tenants --egress --dns 203.0.113.53
torngat network --kind provider list

torngat --project acme/web network create lan --cidr 192.0.2.0/24
torngat --project acme/web network create wan --provider-network public
torngat --project acme/web network list
torngat --project acme/web network show lan
torngat --project acme/web network delete lan
```

- Host network: `--node`, `--uplink` and at least one `--role` (`platform`, `storage`, `provider`, `tenant`; repeatable)
  are needed; `--vlan`, `--mtu` (default 1500) and `--physnet` (for the provider role, and only then) are optional.
- Provider network: `--physnet`, `--cidr`, `--gateway`, `--first`, `--last` and `--pool-scope` (`external` or
  `internal`) are needed; `--vlan`, `--tenants`, `--egress` and `--dns` (up to 3, repeatable) are optional.
- Network of a project: `--cidr` for a private network, or `--provider-network` for one that is open to projects.
- An option that does not belong to the kind is refused, and the specs are checked as the API checks them.
  Changing a network is not in the client: a `PATCH` through `torngat api` (see below).

See [networks](networks.md) for what each kind means.

## Backup

`torngat backup save FILE` saves the cluster's encrypted backup in a new file only you can read, checks it, and prints
its SHA-256 (alone on standard output). The command to use, which keeps the SHA-256 too, is in
[Back up](backup.md#back-up).

## Version

```sh
torngat --version          # torngat 2026.1.0 (unnamed)
torngat version            # the client's, and the server's if it answers
torngat -o json version    # {"client": {...}, "server": {...} or null}
```

`torngat version` works without a key file and when the server cannot be reached: it then prints the client's version
only, with a note on standard error (and `"server": null` with `-o json`). With several addresses, the server's
version is that of the first controller that answers (every controller answers it itself, without sending the client
to the leader, unless it cannot reach the leader or knows no leader, as during an election: it then answers `503`
and the client tries the next address): give one address to see the version of a given controller. The server's version comes from
`GET /v1/version` (`{"version": "...", "name": "..."}`) of the operators' API, which needs an administrator's key like every other route
there: to see the server's version, `torngat version` needs a key file (`--key-file`, or the default one) that the cluster takes.
See [Which version runs](changes.md#which-version-runs).

## Anything else

```sh
torngat api GET /v1/platform/nodes
torngat api POST '/v1/platform/joinTokens' --data token.json
```

The method is `GET`, `HEAD`, `POST`, `PATCH`, `PUT` or `DELETE`, in any case; any other is refused, not sent and not
repeated. `--data` is a file, or `-` for standard input. A JSON answer is printed as JSON (pretty, hidden characters
escaped); any other text as text, hidden characters shown as `^X` or `\u{...}`.

A `PATCH` holds only what changes; the rest of the object stays (see
[Changing an object](../user/README.md#changing-an-object)):

```sh
echo '{"spec": {"unschedulable": true}}' \
  | torngat api PATCH /v1/platform/storagePools/n1-data --data -
```

To change it only if it is still as you read it, send its `metadata.etag` (`torngat pool get n1-data`) beside the spec,
quotes included: `{"etag": "\"AREREREREREREREREREREREAAAAAAAAABw\"", "spec": ...}`.

An answer that is not text (by its content type, or its bytes) is refused: nothing is printed, and the command fails.
Use [`torngat backup save`](#backup) for a backup and `torngat instance console` for console output.

## After a timeout

A `create` is not safe to repeat blindly: if the request timed out or the connection broke, the object may have
been made. Check with `get` (or `list`) before creating it again.
