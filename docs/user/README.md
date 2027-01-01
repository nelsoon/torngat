# User guide

Pre-alpha: there is an API and a [command-line client](../admin/cli.md). The web interface can only sign people in
yet. A person [signs in](sign-in.md), and a program uses the key of a service account. Instances can be given networks: private networks (with NAT) and provider networks, which nodes connect.

To write a program or a script, read the [rules that hold for the whole API](api.md) too.

The API is at the address your administrator gives you (port 8443 by default), over HTTPS only, with a certificate from the cluster's own
certificate authority: get its CA certificate (`ca.pem`) from them, check its fingerprint with them, and never skip
the check. The server must present a certificate for `api.torngat` issued by that authority; no public authority can
issue that name. With curl: `--cacert ca.pem --connect-to api.torngat:443:<address>:<port>
https://api.torngat/...` (the certificate is issued for the name `api.torngat`, whatever the address).

Every request says who makes it, in one of two ways, and the command-line client does either for you
([connect](../admin/cli.md#connect)):

- **with a key**, a service account's or an administrator's: the client presents the key's certificate in the TLS handshake,
  from a file that holds the certificate and the private key (with curl, `--cert key.pem`). The private key itself is
  never sent;
- **with a person's session**, in an `Authorization: Bearer` header, on a connection that proves no key: the header is not
  read beside one, but for the [session of a service account](service-accounts.md#use-it-in-your-program) in another organization, which goes with its key. The session's token is as good as a password until the session ends. The web interface keeps its
  session in a cookie that no page can read; a program cannot use that one.

Any other caller is refused with `401 UNAUTHENTICATED`, which always means that nothing was done. A session works in
one organization alone. So does a service account's key, which can also get a session in
[another organization](service-accounts.md#use-it-in-your-program) that trusts the account. `torngat version` shows the client's version;
the server's is shown only to those who run the platform.
`GET /v1/orgs/{org}/whoami` answers who your request is made as (`404 NOT_FOUND` if there is no such organization).

Any request can answer `503 UNAVAILABLE` when the platform cannot answer it in time, after up to 10 seconds; a create may
first wait for its turn, up to 6 seconds, in rare cases twice: try again a little later. With a `Retry-After` header, nothing was done: try again after that many seconds. A create,
change or delete answered `503` without it (or not answered at all) may still have been made: read the object first,
then repeat only what is missing (a create repeated after it was made answers `409 ALREADY_EXISTS`, a delete `404
NOT_FOUND`; a change sent with the old `etag` is refused if the first one was made). So a `409` or `404` right after
you sent a create or delete again may mean that the first one was done. A `503` without the header can be an exception: with
the reason `CONSTRAINTS_UNREADABLE` in `error.details` nothing was made or changed, and sending it again does not help. An `admin` of
the organization [sets its constraints again](projects.md#constraints-of-the-organization). So it is with `QUOTA_UNREADABLE`, but
the platform's operator sets those, unless the message says that they are the project's.

`400 CONSTRAINT_VIOLATED` means that the request goes over a [limit of the
organization](projects.md#constraints-of-the-organization). Nothing was done: ask for less, or ask an `admin` of the organization
to change the limit. `400 CONSTRAINT_FAILED` means that a [custom constraint](projects.md#custom-constraints) could not be
checked for this request. Nothing was done, and sending it again does not help: an `admin` of the organization corrects that constraint.

`403 RESOURCE_EXHAUSTED` means that the request goes over the [quota](projects.md#quota) of the organization or of the
project. Nothing was done: delete something, or ask for more. The message says whom.

`429 RESOURCE_EXHAUSTED` with a `Retry-After` header means that too many requests are being served at once, yours or
everyone's. Nothing was done: send the same request again after that many seconds, and fewer at a time if it comes back.

`408 DEADLINE_EXCEEDED` means that the data of your request did not arrive within 30 seconds, or, for a part of an
image, stopped coming for 30 seconds. Nothing was done: send it again.

A request counts among those served at once until you have read its answer. If your program reads nothing of an answer for
30 seconds, the connection is closed, and a program that nearly stops reading (less than about 10 KiB a second) is cut
too. Do not close your side of the connection before the answer has come: the rest of it is lost. What the request did
stays done, so read the object before you send a change again.

To repeat the create of an instance, a volume or an image without reading first, give it `request_id={uuid}` in its query, a new
UUID for each create, kept for its retries; ids are per project. No other create takes one: read the object before you
send the create again, as a create goes on to its end, and may be made, although you closed the connection.
A create sent again with the same `request_id`
makes nothing twice: it answers what the first one made (for an instance or an image, its operation, for at least 30 days after that
ended: later the `request_id` counts as new, and makes a second one if you deleted the first; for a volume, the
volume, or `404 NOT_FOUND` once it was deleted), makes it now if the first one made nothing, or answers `409 ALREADY_EXISTS` if the
name was taken by another create, not by yours: then your create made nothing. `503 UNAVAILABLE` means that its outcome
is not known: try again with the same `request_id`. With a `Retry-After` header it says that this try did nothing, but
an earlier one may have made it: send the same `request_id` again too. When very many things are being made at once, your
creates may have to wait for their turn, and one that waited 6 seconds gets such a `503`. Once it was used, the same `request_id` for another name, `spec` or
labels is refused with `400 INVALID_ARGUMENT`; a create that was refused did not use it. In a project that was deleted
and made again with the same name, no `request_id` was used yet. A volume that you deleted
is not made again by its create sent again: that answers `404 NOT_FOUND`, also when the first one was cut short.

Every read today is answered with the current state. Any request may carry `consistency=leader` in its query: it
asks that the request be answered current, never from data a few seconds old, and it stays so if the platform later
answers some reads from such data. Any other value of `consistency`, an empty one, or the parameter given twice is
refused with `400 INVALID_ARGUMENT`.

A request body that is not JSON, or not of the form the request takes (a value of the wrong type, an unknown field or
value), is refused with `400 INVALID_ARGUMENT` and one fixed message, `invalid request body: it is not the JSON this
request takes (what was sent is not repeated)`: the answer repeats nothing you sent. Check the body against the
request's form. The create of an object takes its `labels` and its `spec`: `metadata`, `status`, `etag` and `uid`, which
the platform sets, are refused by name. To make an object from one you read, send its `spec`, and its `metadata.labels`
as `labels`; for a role binding, leave out the `provider_uid` of its `principal` and its `role_uid`, which the platform
sets too; for a [deny rule](access.md#deny-rules-what-nobody-may-do-whatever-their-roles), send its `metadata.node` as `node`,
and leave out the `provider_uid` and `account_uid` of its principals.

A parameter of the query that the request does not take, a misspelt one for example, is refused with
`400 INVALID_ARGUMENT`, and so is one sent twice; nothing is done. The message names the parameter.

To read something at least as new as a change you made, give `min_revision` with the `etag` the change answered,
without its quotes: the answer then holds that change and everything before it. The `etag` is opaque: copy it as you
got it. One that is not an `etag` of this platform (one from before the platform was restored from a backup, for
instance), a number, or the parameter given twice is refused with `400 INVALID_ARGUMENT`: read again without it.
Today every read is current, so it is always met. After your operator recovered the platform from the loss of most
of its controllers, an `etag` from before is still accepted, though the change it names may have been lost: read
the object again.

No field of an answer says on which node of the platform an instance, a volume or an image is: only the operator can
read that. The text of a `status.message` or of an operation's error can still name a part of the platform.

## Signing in

Your own account at your organization's identity provider is your way in, once your organization has recorded that
provider and given you a role: see [Signing in](sign-in.md). Without a provider you can be a
[local user](users.md) of your organization, and sign in with a passkey.

## What the platform offers

The images, volume types and provider networks that your operator made for every project are in the catalog. Read it in your
organization: you need the permission `tenancy.organizations.get` on the organization itself, which the roles viewer, editor,
admin and auditor have (a role on a project only is not enough). It is the same in every one:

```
GET /v1/orgs/{org}/catalog/images          GET /v1/orgs/{org}/catalog/images/{image}
GET /v1/orgs/{org}/catalog/volumeTypes     GET /v1/orgs/{org}/catalog/volumeTypes/{type}
GET /v1/orgs/{org}/catalog/networks        GET /v1/orgs/{org}/catalog/networks/{network}
```

- **Images** to make a boot disk from (`"image": {"name": "debian-13", "platform": true}`): `spec.description`, and
  `status.size_bytes`, which the boot disk's `size_gib` must hold.
- **Volume types**, for `volume_type`: `spec.description`, and `spec.limits`, what each disk of the type may do. A limit is
  a `value` for every disk, or `per_gib` of the volume's size, from `min` to `max`; `burst` lets a disk go `factor` times
  faster for some `seconds`. Without `limits` there is no limit.
- **Networks**, for a network of yours on a provider network: `spec.pool.scope` is `external` when its addresses reach
  outside the operator's networks, else `internal`.
- Each has its `metadata.name`, `uid` and `create_time`. An image that is not ready, a network that is not open to
  projects, and anything being deleted is not in the catalog: it answers `404 NOT_FOUND`.
- Lists take `page_size` (100, at most 1000) and `page_token`: while an answer has a `next_page_token`, ask again with it.
  A page ends at 4 MiB, so it can have fewer objects than you asked for and not be the last.
- With the [command-line client](../admin/cli.md#what-the-platform-offers): `torngat catalog images --org acme`,
  `catalog volume-types`, `catalog networks`, and with a name, such as `catalog images debian-13 --org acme`, that one whole.

## Changing an object

A change is a `PATCH` that holds only what you change (a JSON merge patch, RFC 7396; the content type is
`application/merge-patch+json` or `application/json`):

```json
{"spec": {"user_data": "#cloud-config\n"}, "labels": {"env": "prod", "old": null}}
```

- What you leave out stays as it is: the other fields of the `spec`, and the labels you do not name.
- An object in the `spec` is merged field by field. A list is replaced whole: send every item it is to hold.
- `null` clears a field that can be without a value (an instance's `user_data`, a provider's `ca`), and removes a
  label; `"labels": null` removes them all. On any other field it is refused: to turn `delete_protection` off, send
  `false`.
- A field that the object does not have is refused, wherever it is in the `spec`, and so is a name sent twice in one
  object.
- **Send only `labels`, `spec` and an `etag`.** `metadata` and `status` are the platform's. An object sent back as you read
  it is taken, and they are ignored; a field of them that is not what the object has now refuses the change with `400`,
  and the message names it, or the part it is in: remove it, or read the object again. Values are compared as JSON: `1.0`
  is not `1`, a time written in another form is another one, and `null` is ignored only for a field that the object does not have. The platform changes them
  at any time, so an object sent back whole can be refused while it starts or is busy. If the answer to a change was lost and you send the change again
  with its `metadata`, it can be refused because the first one was made. Labels are changed in `labels`, not in
  `metadata.labels`.
- With an `etag` (the object's `metadata.etag`), the change is made only if the object is still the one you read, else
  it is refused with `409 ABORTED`: read it again. Send it when your change depends on what you read. Without one, the
  change is made to the object as it is when the request is handled, also when someone else changed it at the same
  moment: changes of different fields both hold, and of the same field the last one does. `409 ABORTED` then means that
  the object kept changing, or was deleted and made again: read it, and send the change again.
- A change that changes nothing is answered with the object, and nothing is written.
- A role that your organization made has no `spec` and no labels: its `PATCH` names `title`, `description`, `permissions`
  and `etag` directly. What you leave out stays, the list of permissions is replaced whole, and `null` is refused.

## Following an operation

A create, a start, a stop or a delete of an instance, a create or a delete of an image, and the delete of a volume are
answered with an operation, which says when the work is over. Its `name` is its address:

```sh
torngat api GET /v1/orgs/acme/projects/web/operations/0192f0a0-0000-7000-8000-000000000001
```

`torngat operation list`, `get` and `wait` do the same with an id and `--project`. Creating, starting or stopping an
instance, importing an image, and deleting an instance, a volume or an image can wait for their own operation, with
`--wait`. A script that deletes an
instance and waits until it is gone:

```sh
#!/bin/sh
project=acme/web
torngat instance delete vm-1 --project "$project" --wait --timeout 30m
case $? in
  0) echo "vm-1 is deleted" ;;
  3) echo "vm-1 is not deleted after 30 minutes; the delete goes on"; exit 3 ;;
  130) echo "stopped waiting; the delete goes on"; exit 130 ;;
  *) echo "the delete was refused or failed, or cannot be followed: see the error above"; exit 1 ;;
esac
```

`--wait` and `operation wait` exit with 0 when the operation did what was asked, with 1 when it failed, was cancelled or
cannot be read, with 2 when the command line is wrong, with 3 when the operation was not done in time, and with 130 after
Ctrl-C. The operation does not need the wait: it goes on when that ends early. `--wait` first writes the operation's id, and
the command that waits for it again, to standard error. With `-o json` standard output holds the operation as it was read
last, also when the exit code is 1 or 3; it is empty when nothing began.

- `target` is what it is about, and `verb` what it does to it: `create`, `delete`, `start` or `stop`, and later others. An operation from
  before the platform recorded this has no `verb`.
- Ask again until `done` is `true`. With an `error` it failed, or was cancelled; without one it did what was asked.
  Until then `message` can say what it waits for. An `error` has a `code` and a `message`, and where a program can do
  something about it a `reason`, one word: see [Starting and stopping](#starting-and-stopping-an-instance).
- `GET /v1/orgs/{org}/projects/{project}/operations` lists the project's operations, the oldest first, with `page_size`
  and `page_token` as every list. A page can have fewer than `page_size`, or none, while there is a `next_page_token`:
  go on until there is none. One that began while you were reading the pages may be missing: ask again.
- Whoever has the role `viewer`, `editor` or `admin` on the project or on its organization can read them. A
  [role of your own](access.md#roles-of-your-own) needs `ops.operations.get`, and `ops.operations.list` for the list.
- `404` says that the project has no such operation: also for one of another project, or of an earlier project of the
  same name, or of one that ended more than 30 days ago: these are removed. One that is not done stays, however old
  it is. The operations of a project go with it.

## Projects

Instances, volumes, images and networks are in a project of your organization: `/v1/orgs/{org}/projects/{project}/...`.
Make the project first: a create in a project that does not exist answers `404 NOT_FOUND`. See
[Projects](projects.md) to create, list and change projects, [Folders](folders.md) to group things in the organization, and [Who may do what](access.md) to give people roles in them.
[Tags](tags.md) are keys and values that an organization attaches to itself and to its projects.
[Service accounts](service-accounts.md) for programs: make one, give it a key, replace the key.
[Other organizations](external-organizations.md): agree with one that its people may come into yours, and give them roles there.

## Instances

| Operation | Request |
|---|---|
| Create | `POST /v1/orgs/{org}/projects/{project}/instances?instance_id={name}` |
| List, read | `GET .../instances`, `GET .../instances/{name}` |
| Change | `PATCH .../instances/{name}` with what changes ([Changing an object](#changing-an-object)) |
| Start, stop | `POST .../instances/{name}:start`, `POST .../instances/{name}:stop`, without a body ([Starting and stopping](#starting-and-stopping-an-instance)) |
| Delete | `DELETE .../instances/{name}` |
| Console output | `GET .../instances/{name}/consoleOutput?bytes={n}` |
| Console session | `GET .../instances/{name}/console?mode=interactive\|watch` (WebSocket) |

To create one:

```json
{"spec": {"vcpus": 2, "memory_mib": 2048}}
```

- A create, a start, a stop and a delete answer with an operation, which [you can follow](#following-an-operation). Changing answers at
  once, and the instance takes a moment to follow: `status.phase` is `pending`, `scheduled`, `starting`,
  `running`, `stopping`, `stopped`, `failed` or `deleting` (see [Deleting an instance](#deleting-an-instance)).
- While its `power_state` is `running`, an instance whose virtual machine ends (its guest shuts itself down, or it
  crashes) is started again, within about 10 seconds: `status.phase` is `starting` and `status.message` says that its
  process ended, until it has run for a while. One that ends again and again is started at most once every 10
  seconds, less often while it keeps ending (up to 5 minutes apart), and is `starting` for as long: after a restart,
  the guest already runs while it shows `starting`. To keep it off, [stop it](#starting-and-stopping-an-instance). To start it
  at once, stop it, wait until that operation is done, then start it: another instance can take its place in between.
  If the platform's software on the node restarts between the end and the new start (an update, for example), the
  instance is started again without `status.message` saying so, and the time between two starts begins again at 10
  seconds.
- If `status.message` says that the instance's node cannot tell which instances run on it, `status.phase` is the
  last one known: an instance that runs goes on, one that is to start waits. It ends by itself; if it lasts, ask
  the platform's operator.
- Organization, project and instance names: lowercase letters, digits and `-`, starting with a letter and
  not ending with `-`, at most 63 characters.
- The platform changes an object's `etag` too, when it writes its `status`: a change with an `etag` can be refused
  (`409`) though nobody else changed the object. Read it again.
- An `etag` is text to send back as it was read, quotes included: do not build or change one. One that no longer
  names the object as it is now (it changed, or the platform was restored from a backup since) is refused with
  `409 ABORTED`. One the API cannot read is refused with `400 INVALID_ARGUMENT`: a changed or made-up text, and for
  a short while also an etag read just before, while the platform is being updated. After either, read the object
  again and retry.
- Memory is 64 MiB or more.

### Starting and stopping an instance

```sh
torngat instance stop vm-1 --project acme/web --wait
torngat instance start vm-1 --project acme/web --wait
```

- `POST .../instances/{name}:stop` and `:start` answer an operation, with the `verb` `stop` or `start`. A stop is done once the
  instance is stopped: its guest is asked to shut down, and turned off if it does not. A start is done once it runs.
- **A stopped instance gives its place up.** It keeps its disks, its addresses, its console log and its UEFI variables, and the
  machine that holds it can give its memory to others meanwhile. So a start can find no room.
- `spec.power_state` is what the instance is to be, `running` or `stopped`. You choose it when you create the instance, and
  only these two change it afterwards: a `PATCH` that changes it is refused with `400`.
- **A start can be refused**, by its operation: the request is answered with `200`, and the operation then ends with an
  `error`. The instance stays as it was, stopped, and its `status.message` says why. The `reason` is one of these, and others can
  come:

  | `code` | `reason` | What to do |
  |---|---|---|
  | `UNAVAILABLE` | `NO_CAPACITY` | the machine that holds your instance and its disks has not the memory free now. Start it again later, or [change it](#changing-the-size-of-an-instance) to less memory first; if it lasts, ask your operator |
  | `UNAVAILABLE` | `NODE_UNAVAILABLE` | the machine that holds your instance cannot start it now: it is down, or its software is not ready. Start it again later; if it lasts, ask your operator |
  | `FAILED_PRECONDITION` | `SUSPENDED` | the operator [suspended](projects.md#when-the-operator-suspended-it) your project or organization just then. Start it after the suspension ends |

- A limit of your organization can refuse a start, at the request itself (`400`). Until the start is granted, a change of the
  instance is held to the limits as if it ran.
- **A start that fails is not a start that was refused.** Its `code` is `INTERNAL`, its `message` is what the machine said,
  and the instance is wanted `running` from then on: the platform goes on trying. Stop it if you want it off.
- A stop waits for the machine that holds the instance: while that machine is down, its operation stays open, and a start is
  refused with `409` until it is back.
- An instance has one operation at a time. The same request again answers the one that goes on. A start while it is being stopped,
  and either while it is being created, is refused with `409 ABORTED`, which names the operation to wait for. An instance that waits
  for a machine to run on is still being created: to give up, delete it.
- A stop can be asked while a start goes on: it takes its place, and the start ends `CANCELLED`.
- What is so already is done at once: a stop of a stopped instance answers an operation that is `done`. What is wanted
  already and is not so yet waits as any other, and says the error if it failed. So a start of an instance whose guest keeps
  ending stays open until it runs, fails or is stopped.

### Changing the size of an instance

`vcpus` and `memory_mib` change only while the instance is stopped, to more or to less. Stop it, change it, start it:

```sh
torngat instance stop vm-1 --project acme/web --wait
echo '{"spec": {"vcpus": 4, "memory_mib": 8192}}' \
  | torngat api PATCH /v1/orgs/acme/projects/web/instances/vm-1 --data -
torngat instance start vm-1 --project acme/web --wait
```

- **Wait for the stop to be done** (`--wait`, or its operation). Until then, and once a start is asked, the change is refused
  with `400 FAILED_PRECONDITION`, and nothing changes.
- For a few seconds after any other change of a stopped instance's `spec`, the machine that holds it has not yet said that it is
  still stopped, and a new size is refused the same way. Put both changes in one `PATCH`, or send the stop again: its
  operation is done once the size can change.
- If the stop fails or does not end (its machine is down, or `status.phase` is `failed`), the size cannot change, and
  stopping it again may not help: ask the operator.
- If the machine is lost just after a size change, a second change is refused until the machine is back or the instance is no
  longer on it.
- An instance that is on no machine yet can change its size at any time, unless its start is asked.
- More memory is asked for at the start, which can find [no room](#starting-and-stopping-an-instance) (`NO_CAPACITY`): the
  instance then stays stopped at its new size. Change it back, or to less, and start it again.
- A limit of your organization can refuse the new size, at the change or at the start.

### Deleting an instance

`DELETE .../instances/{name}` (or `torngat instance delete {name} --project ORG/PROJECT`) answers an operation.
The command wants the project typed; the one of `TORNGAT_PROJECT` is not taken for it.

- An instance that runs on a node is not removed at once. It stays, with `status.phase` `deleting`, until its node has
  stopped it. Then it disappears and its operation is done. Until then the operation is not done and its `message`
  says "waiting for the instance's node to stop it". If the operator [suspended](projects.md#when-the-operator-suspended-it) your
  project or organization meanwhile, the message is the same, and the instance goes once the suspension ends.
- While it is `deleting` nothing can change it: a `PATCH`, a start and a stop are refused with
  `FAILED_PRECONDITION` ("being deleted").
- A second delete of an instance that is `deleting` changes nothing and answers the same operation.
- Its network address and its volumes stay yours, and cannot be given to another instance, until it is gone. Then they
  are free. Its boot disk is deleted with it, unless its `boot_disk` says `"keep": true` when you delete it.
- An instance that was never placed on a node runs nowhere: it is removed at once and the operation is already done.
- If the instance was still being created, started or stopped, that operation ends `CANCELLED`.
- If the instance does not go, ask your operator: its node may be down. It leaves when the node is back.

### Console output

```
curl --cert key.pem --cacert ca.pem \
  "$API/v1/orgs/acme/projects/web/instances/vm-1/consoleOutput?bytes=65536" | cat -v
```

- The end of what the guest wrote to its serial console: the firmware, the kernel, cloud-init, a login prompt.
  Cloud images write there by default. Useful when an instance does not boot or cannot be reached.
- `bytes` is how much of the end you get: 64 KiB if not given, at most 1 MiB. The node keeps the last 1 MiB, from
  the instance's first start on, stopped or running.
- The bytes are the guest's, as it wrote them: they may hold terminal control sequences. Pass them through
  `cat -v` or `less` rather than straight to a terminal.
- `503 UNAVAILABLE`: the instance's node is not connected; retry. `400 FAILED_PRECONDITION`: the instance is not on
  a node yet.

### Console sessions

A WebSocket on `.../instances/{name}/console` is the instance's serial console, as a terminal: what you send is
typed on it, what comes back is what the guest writes (binary messages, the guest's bytes as they are). The
WebSocket client must do what curl does above: connect with `wss://` (TLS) to the API's address, present the
certificate and key of `key.pem`, accept only a server certificate for `api.torngat` issued by the CA in `ca.pem`,
and send binary messages. Run it in a raw terminal (`stty raw -echo` before, `stty sane` after).

Your client is not redirected. `503 UNAVAILABLE` to the opening request means that no session was opened: try again
a few seconds later, or another address of the API.

A session already open is checked again about once a minute: it closes when your key was removed, your sign-in has
ended, or you may no longer use the console.

- It is a real terminal: text programs (`vim`, `htop`), text installers, GRUB's menu and the firmware's setup
  screen work. A serial line does not carry the window size: after resizing, run `resize` or
  `stty rows R cols C` in the guest.
- Logging in needs a password: cloud images have none by default. Set one from inside the guest, over SSH with your
  `ssh_keys` (`sudo passwd debian`), or give its hash, never the password itself, in `user_data`: `#cloud-config` with
  `chpasswd: {users: [{name: debian, password: "<hash>", type: hash}]}`, the hash made with `openssl passwd -6`. Whoever
  can read the instance can read the hash and try passwords against it: take a long random one, used nowhere else.
- `mode=interactive` (the default) may type: one session at a time per instance (`409 ABORTED` for a second).
  `mode=watch` only sees the output; up to 8 sessions per instance in all, and 8 for all
  instances of a project that run on the same node.
- A session starts with what the guest writes from then on: for what it wrote before, read the console output.
  Press Enter to get a new prompt.
- A session closes after 30 minutes without a message from the client (pings count), when the client cannot keep
  up with the output (30 s for one message), when the guest does not take typed input for 5 seconds, or when the instance stops. The close
  frame says why. Messages are at most 4 KiB; input is limited to 16 KiB/s: a long paste goes slowly.
- A session also closes, with code 1012 and "open the session again", when the service that holds it moves
  elsewhere in the platform. That close is 1012 when the service stops holding it, also when the guest's node ended the session first; the
  closes above use 1000. A session cut off inside the platform
  (one of its services restarts, or the connection to the guest's node is lost) closes with 1012 too, "the console was
  cut off: open the session again". A session the guest or node ends closes a little over 1 s after that end. Open it again: for a few seconds just after it may answer `503`: try
  again, or another address. What the guest wrote in between is in the console output.
- A session closes with code 1008 when you may no longer use it: "your session or your key has ended, or your key was
  removed or disabled: sign in again", or "you may no longer use this console: open it again to see why" (the answer to the new request says it).
  It closes with code 1013 when that could not be checked for 2 minutes: open it again later.
- `409 ABORTED`: another session types, or too many sessions are open (8 on the instance or of the
  project on its node, or too many on that node): try again later. `429 RESOURCE_EXHAUSTED` with the reason
  `ORGANIZATION_IN_FLIGHT`: your organization has 16 sessions open, or reads 4 console outputs at once: close one.
  `400 FAILED_PRECONDITION`: the instance is not on a node yet, or has no interactive console.
- Instances started before this version have no interactive console until they are stopped and started again
  (`400 FAILED_PRECONDITION`).

### Disks

```json
{"spec": {"vcpus": 2, "memory_mib": 2048,
          "boot_disk": {"volume_type": "fast", "size_gib": 20},
          "disks": [{"volume": "data"}]}}
```

- `boot_disk` makes the volume `<instance>-boot`, which is deleted with the instance. With `"keep": true` it stays
  and becomes a volume like any other (another instance can use it in `disks`). `keep` can be changed at any time before
  the delete, which follows the last change that was answered. The instance's name must then be at most
  58 characters, and no other volume may have that name.
- Creating an instance, a volume or an image is refused with `400 FAILED_PRECONDITION` and `volume type ... is being
  deleted` while your operator removes its volume type: use another type ([what there is](#what-the-platform-offers)), or ask your operator if it stays so. `409
  ABORTED` with `the volume type kept changing: retry` means that nothing was made: send the create again.
- A disk's speed (IOPS, bytes per second) may be limited by its volume type, by the volume's size for some types:
  [the catalog](#what-the-platform-offers) shows the limits of each type.
- `disks` are volumes of the same project, made before. They are never deleted with the instance. At most 16, each used by
  one instance at a time.
- An instance goes to the node where its volumes are, or where they fit. While it cannot run, `status.message` says why
  (for example a volume used by another instance).
- A disk can be added to `disks` while the instance runs (the guest gets it right away, as a hot-plugged PCIe disk); removing one needs it stopped. Any volume, the boot disk too, can
  grow while it runs (the guest is told the new size; the file system on it is yours to grow). The boot disk's type cannot change, and it cannot be added or removed.
- When a disk is removed from an instance, or the instance is gone, the volume is free again once its node has closed it. While an instance is being deleted it still holds its volumes.
- The guest sees them as virtio disks, the boot disk first, then `disks` in order. Each has the serial number made of the last
  20 hex digits of its volume's `uid` (without dashes), so Linux guests find it at `/dev/disk/by-id/virtio-<serial>`.
- It boots from the boot disk with UEFI firmware (no legacy BIOS): the disk needs an EFI system partition, as cloud images
  have. Its UEFI variables (boot entries) and console log are kept across its restarts, and deleted with it; they are
  lost when it leaves its machine (moved, or taken off one being taken out of service), and it starts there with new
  ones. A blank boot disk boots nothing: make it from an image (below). Secure Boot inside the guest is not offered
  yet.
- `"boot_disk": {"volume_type": "fast", "size_gib": 10, "image": {"name": "debian-13"}}` makes the boot disk from a ready
  image of the project, copied once; with `"platform": true` from the platform's image of that name. `size_gib` must hold
  the image's disk (`status.size_bytes`, rounded up to GiB). The instance starts once the copy is done; until then
  `status.message` says what it waits for. The image cannot change afterwards, and it cannot be deleted while a copy runs.
- While the instance waits for its disks to be ready on its node, it stays `starting`, and `status.message` says which.
  A start that fails is tried again every 10 seconds.
- The operator may take the machine your instance runs on out of service. A stopped instance can then be taken off that
  machine: it stays `stopped`, and when you start it again it goes to another machine. If it has disks, they stay where
  they are, and `status.message` says `its disks are kept; it starts again when the node is back`: it waits until
  that machine is back in service. If the operator has to stop a running instance to take its machine out of service,
  it is `pending` with `status.message` `stopped by the operator: its node was taken out of service` (followed by the
  sentence about disks when it has some); one without disks starts again on another machine when there is room.

### SSH keys and user data

```
{"spec": {"vcpus": 2, "memory_mib": 2048, ...,
          "ssh_keys": ["ssh-ed25519 AAAA... me@laptop"],
          "user_data": "#cloud-config\npackages: [nginx]\n"}}
```

- What cloud-init in the guest gets at its first boot: `ssh_keys` (up to 32 OpenSSH public keys, one `authorized_keys`
  line each, without options; cloud images give them to their default user, e.g. `debian`), and `user_data` (up to
  64 KiB of text: cloud-config, a script, ...).
- Both can be changed at any time, running or stopped, but cloud-init reads them once, at the instance's first boot:
  after that, changing them does not change the guest.
- `user_data` is part of the instance: whoever can read the instance can read it. Do not put secrets in it, nor a password
  that is not hashed.
- The guest gets them from its node's metadata service, at `http://169.254.169.254/openstack/`. It also gets its
  instance's `uid` as its id and its name as hostname. Each instance gets only its own; a request that came through
  a proxy (`X-Forwarded-For`) is refused.
- The service speaks the OpenStack metadata format, for compatibility: it is the open format that guest agents read
  without a cloud vendor's own identifiers, so stock images work as they are: cloud-init (most Linux and BSD cloud
  images), cloudbase-init (Windows) and Ignition or Talos images made for OpenStack. Torngat is not OpenStack. The
  guest's SMBIOS chassis asset tag reads `OpenStack Nova`: that is what has cloud-init use this format (cloud-init
  20.4 or later, 2020; Debian 11, Ubuntu 20.04 and RHEL 8 or later).
- Use a distribution's generic cloud image (e.g. Debian `genericcloud`, Ubuntu's cloud image, Rocky or Alma
  `GenericCloud`) or one made for OpenStack; images made for one cloud (`ec2`, `azure`, `gce`) may look only for
  that cloud. Tested: Debian 13, Ubuntu 24.04, Rocky 9. Windows is not supported yet.

## Volumes

```
POST /v1/orgs/acme/projects/web/volumes?volume_id=data
{"spec": {"volume_type": "fast", "size_gib": 10}}
```

- A volume can grow. It cannot get smaller than the space it was given, and its type cannot change. For a smaller one, copy the data.
- `"delete_protection": true` refuses deletion until you turn it off.
- A `PATCH` that does not name `delete_protection` leaves it as it is.
- It is placed on a node at its first use by an instance, and stays on that node.
- A volume in an instance's `disks` cannot be deleted. Remove it from the instance (stopped) first.
- `DELETE` answers with an operation, which [you can follow](#following-an-operation). The volume has the phase `deleting` until
  its storage is freed; then it is gone and the operation is done. One that no instance ever used is gone at once. A second
  `DELETE` meanwhile answers the same operation.
- A deleted volume cannot be brought back. `torngat volume delete NAME` therefore wants `--project ORG/PROJECT` typed; the
  project of `TORNGAT_PROJECT` is not taken for it.
- To make a deleted volume again, empty, use a new `request_id`: with the old one the create answers `404 NOT_FOUND`.

## Images

An image is the content of a disk to start from, such as a cloud image. It is downloaded once and kept as a read-only,
encrypted copy. Boot disks are made from it (see [Disks](#disks)).

```
POST /v1/orgs/acme/projects/web/images?image_id=debian-13
{"spec": {"source": {"url": "https://cloud.example/debian-13-genericcloud-amd64.qcow2",
                     "checksum": {"sha512": "<128 hex digits>"}},
          "volume_type": "fast", "description": "Debian 13"}}
```

- `source.url` is an `https://` URL, without a user name, password or `#`; an IPv4 address in it is written `a.b.c.d`. `checksum` is `sha256` or `sha512`, in lowercase
  hex: an image whose download does not match is refused. qcow2 and raw images are accepted, told apart by their content.
- `volume_type` is where the image is kept, and its space is counted like any volume's. The image's name must be at most 55
  characters, and the volumes `<image>-staging` (the download, while it is imported) and `<image>-image` must not exist:
  they are made for it.
- Only `description` can change. To change anything else, delete the image and make it again.
- The create answers with an operation, which [you can follow](#following-an-operation). It is done once the image is `ready`.
  If the import fails, the operation ends with an error that says why, and the image stays, `failed`, until you delete it. An
  image that you upload keeps the operation open until the upload is finished and the image imported.
- `DELETE` answers with an operation too, done once the image and its storage are gone; an image that was not begun with is
  gone at once. If the image was still being imported, the operation of its create ends `CANCELLED`. A second `DELETE`
  meanwhile answers the same operation.
- If the operator [suspended](projects.md#when-the-operator-suspended-it) your project or organization after you deleted an image, the
  image still goes. An instance is different: it waits until the suspension ends.
- `status.phase`: `pending`, `importing`, `ready`, `failed` (`status.message` says why) or `deleting`. `status.size_bytes` is
  the size of the disk it holds (for a raw image, its length rounded up to 512 bytes), and `status.format` what was found.
- The image's volumes are listed with the project's volumes, with `status.owner.image`. They cannot be changed, deleted or
  used in `disks`: deleting the image deletes them.
- A deleted image cannot be brought back: an uploaded one is gone unless you still have the file. `torngat image delete NAME`
  therefore wants `--project ORG/PROJECT` typed; the project of `TORNGAT_PROJECT` is not taken for it.
- The operator publishes platform images for every project: see [what the platform offers](#what-the-platform-offers).
- With the [command-line client](../admin/cli.md#images):
  `torngat --project acme/web image import debian-13 --url https://cloud.example/debian-13-genericcloud-amd64.qcow2 --sha512 <128 hex digits> --type fast`,
  with `--wait` to wait until it is ready, then `image list`, `image show debian-13` and `image delete debian-13 --project acme/web`.
- To upload a file from your machine with the client:
  `torngat --project acme/web image upload debian-13 ./debian-13.qcow2 --type fast`. It takes the file's checksum before it
  sends anything (give the publisher's with `--sha256` or `--sha512` to have it compared first), creates the image, sends
  the file and has the service check it. A run that was cut is taken up by the same command. See the [command-line
  client](../admin/cli.md#images).
- Without `source.url`, the image is uploaded instead, in parts (resumable):

  ```
  PUT  .../images/{image}/upload/parts/{n}     the bytes of part n (1 to 10000, at most 64 MiB each)
  GET  .../images/{image}/upload               the parts received
  POST .../images/{image}/upload:finish        checks that parts 1 to the last are the image
  ```

  Parts can come in any order, and a part sent again replaces it. `upload:finish` refuses missing parts, an upload larger
  than the limit, or one that does not match `checksum`; it can then be sent again. Once finished the image is
  imported like a downloaded one. An unfinished upload in which nothing changed for a day is removed.
  While it is being removed, a part, `upload:finish` and the list of the parts are answered `409 ABORTED`: ask again later,
  read `.../upload` and send all that is missing.

  `upload:finish` reads the whole image, which takes minutes for a large one. Meanwhile a second `upload:finish` of the same
  image, and a part of it, are answered `409 ABORTED`: ask again later. If the connection breaks before the answer, send it
  again.

  Say the length of each part (`Content-Length`): one that cannot be taken is then refused at once, not in its middle.
  Uploads share the service's space with everybody's, so a part, or `upload:finish`, can also be answered
  `429 RESOURCE_EXHAUSTED`. Nothing was done, and the parts that you sent stay. Send it again after the seconds in
  `Retry-After`; `error.details[0].reason` says why:

  | `reason` | Why | What helps |
  |---|---|---|
  | `ORGANIZATION_IN_FLIGHT`, `metadata.place` is `upload` | your organization is sending 4 parts already | send fewer at a time |
  | `ORGANIZATION_IN_FLIGHT`, `metadata.place` is `upload_finish` | another image of your organization is being finished | finish them one after the other |
  | `API_BUSY`, `metadata.place` is `upload` | everybody together sends as many parts as the service takes | wait |
  | `API_BUSY`, `metadata.place` is `upload_finish` | as many images as the service takes are being finished | wait: this can take minutes |
  | `ORGANIZATION_UPLOADS_FULL` | the uploads of your organization hold their share of the space | finish them, or delete images whose upload you gave up. If this is your only one, the image is too large to upload now: give it by a URL, or ask the operator |
  | `UPLOADS_FULL` | there is no space for uploads now | wait, or tell the operator |

  If the service moves to another machine before the image is imported, the upload starts again: read
  `.../upload` after a break, and send the parts that are missing.
- The download must be reachable on a public address (not your own network), say how long it is (no compressed or
  chunked answers), and be at most the operator's limit (64 GiB by default). Up to 5 redirects are followed, to https only.
- `status.message` says how the import goes (`downloading`, `copying it into its volume`). An import that does not move on
  for 15 minutes fails.

## Networks

```
POST /v1/orgs/acme/projects/web/networks?network_id=lan
{"spec": {"private": {"cidr": "10.0.0.0/24"}}}

POST /v1/orgs/acme/projects/web/networks?network_id=wan
{"spec": {"provider": {"network": "public"}}}
```

- A **private** network is the project's own: its addresses, out to the internet through the node's NAT, and nothing
  comes in. Its first address is its router's. From /29 to /20, IPv4. It cannot overlap the addresses of a provider
  network the NAT may go out by (they would be out of reach).
- A **provider** network gives the instance an address of a network outside the platform, chosen by the operator
  ([the catalog](#what-the-platform-offers) lists them). **Nothing filters what comes in**: the guest's own firewall must.
- With the [command-line client](../admin/cli.md#networks):
  `torngat --project acme/web network create lan --cidr 10.0.0.0/24`, or
  `network create wan --provider-network public`, then `network list`, `network show lan` and `network delete lan`.
- An instance's `spec.interfaces: [{"network": "lan"}, ...]` (at most 8, each on a different network) gives it an
  interface on each, in order. `status.interfaces` shows the MAC and address each got. Interfaces change only while the
  instance is stopped.
- A network that an instance uses cannot be deleted, and its kind and addresses cannot change.
- The guest gets its address by DHCP: the address in `status.interfaces`, the gateway, the name servers and the MTU.
  Only that address works on the interface.
- In this version a private network stays on its node: instances on it but on different nodes do not reach each other.
- Interfaces are virtio network cards (`virtio-net` drivers, in every common Linux distribution).
