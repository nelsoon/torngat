# Projects

Your **organization** is yours on the platform; the operator makes it. A **project** is a place inside it: instances,
volumes, images and networks are always in one project. Use projects to keep things apart, such as a website and its
tests.

A project is in a [folder](folders.md), or directly under the organization, and can be
[moved](folders.md#move-a-folder-or-a-project). The name does not change by it, but who has access can.

## Name, display name, uid

- The **name** (`web`) is in every address: `/v1/orgs/acme/projects/web/...`, or `acme/web` for the command-line client. It is
  unique in your organization and never changes. Lowercase letters, digits and `-`, starting with a letter and not
  ending with `-`, at most 63 characters.
- The **display name** is a text for people, at most 128 bytes. It can change, may be empty, and two projects can have the
  same one. So can the description, at most 256 bytes.
- The **`uid`** (`metadata.uid`) is given by the platform. No other project ever has it, also not one made later with the
  name of a deleted one: keep it if a program of yours must know that a project is still the same one.

## Use projects

| Operation | Request |
|---|---|
| Create | `POST /v1/orgs/{org}/projects?project_id={name}`, with `&parent={folder}` to create it in a [folder](folders.md) |
| List | `GET /v1/orgs/{org}/projects` for all, `?parent={folder}` for those directly in one folder |
| Read | `GET /v1/orgs/{org}/projects/{name}` |
| Change | `PATCH /v1/orgs/{org}/projects/{name}` with what changes |
| Delete | `DELETE /v1/orgs/{org}/projects/{name}?uid={uid}` |
| Read, change your organization | `GET /v1/orgs/{org}`, `PATCH /v1/orgs/{org}` with what changes |

To create one:

```json
{"spec": {"display_name": "Website", "description": "public site"}}
```

With the command-line client:

```sh
torngat project create acme/web --display-name "Website"
torngat project create acme/api --parent team
torngat project list --org acme
torngat project list --org acme --parent team
torngat project show acme/web
torngat project update acme/web --description "public site"
torngat project delete acme/web
```

- A create sent again after it was made answers `409 ALREADY_EXISTS`: read the project to see it. In an organization that
  does not exist, it answers `404 NOT_FOUND`.
- Make the project before what is in it: creating an instance, a volume, an image or a network in a project that does not
  exist answers `404 NOT_FOUND`, naming the project. So does listing them there.
- A `PATCH` holds only what changes: a text you leave out stays, and `""` empties one. See
  [Changing an object](README.md#changing-an-object).
- `status.phase` is `active`, or `deleting` while the project is being deleted. `status.ancestors`, in the answer when you read one project, lists the folders above it,
  the nearest first: none when it is directly under the organization. If it is missing, the platform could not read where the
  folders are: read the project again, and tell the operator if it stays so.
- `spec.parent` is the folder that it is in, or `null`. When you create one, `parent` in the address decides; if `spec.parent`
  is in the body too, it must be the same.
- The list of a folder has the projects directly in it, not those in the folders below it.
- A list has 100 projects a page, or `page_size` (at most 1000). While the answer has a `next_page_token`, ask again with
  `page_token` set to it. A page can have fewer than you asked for and not be the last.

## Constraints of the organization

An `admin` of the organization can constraint what is made in all its projects. Everybody with a role on the organization can read the
constraints. With a role on a project only, you cannot (`403`): a refusal then tells you the constraint you met. There are none until
somebody sets them.

| Constraint | What it is for |
|---|---|
| `compute.max_instance` | the most `vcpus` and `memory_mib` of an instance |
| `storage.max_volume_gib` | the largest volume, the boot disk of an instance too |
| `compute.project_images` | where the images of a project may come from: `any`, `uploads_only` (none that is fetched from an address), `none` |
| `network.external_networks` | whether a project may make a network with external addresses |

```sh
torngat org constraints show acme
torngat org constraints set acme --max-vcpus 8 --max-volume-gib 500
torngat org constraints set acme --max-vcpus none
```

- They hold for everybody, those who set them too. A request over a constraint answers `400 CONSTRAINT_VIOLATED`;
  `error.details` lists every constraint it goes over, with the field and what is allowed. Make it smaller, or ask an `admin`
  of the organization to change the constraint.
- **What exists stays as it is** when a constraint is set: it runs on, can be changed and made smaller. Only making it larger is
  checked. A new instance can still use an external network that a project has already, and an image that was made
  before can still be uploaded.
- They are no quota: none counts what there is in all. That is [below](#quota).
- In the API: `GET` and `PUT /v1/orgs/{org}/constraints`. The `PUT` replaces all the constraints, and one that you leave out is no
  constraint any more: read them, change `spec`, and send `{"spec": ..., "etag": ...}` with the etag you read. What else you read may stay in,
  as it was: another `update_time` or `unreadable` is refused with `400`. `409 ABORTED`
  means that they changed since: read them again.
- `503` "the constraints of orgs/acme cannot be read" (reason `CONSTRAINTS_UNREADABLE`): what is stored is damaged. Nothing was made or
  changed, and sending the request again does not help. An
  `admin` of the organization sets all the constraints again, with `--replace`.

### Custom constraints

An `admin` of the organization can add constraints of its own, each with a formula in [CEL](https://cel.dev). They hold for
everybody in all its projects, beside the constraints above.

With the command-line client:

```sh
torngat custom-constraint create acme/prod-size --kind instance \
  --expression 'resource.spec.vcpus <= old.spec.vcpus || resource.spec.vcpus <= 8' \
  --message 'At most 8 vCPUs. Ask the platform team for more.'
torngat custom-constraint list --org acme
torngat custom-constraint show acme/prod-size
torngat custom-constraint update acme/prod-size --message 'At most 8 vCPUs.'
torngat custom-constraint delete acme/prod-size
```

A constraint is written `ORG/LIMIT`. Put a formula in single quotes, or in a file: `--expression-file size.cel`. `--on create` or
`--on update` makes the constraint count for one of the two only. To see a constraint
(`list`, `show`) you need a role on the organization: with one on a project alone, ask an `admin`.

The same constraint in the API:

```
POST /v1/orgs/acme/constraints/custom?custom_constraint_id=prod-size
{
  "kind": "instance",
  "on": ["create", "update"],
  "expression": "resource.spec.vcpus <= old.spec.vcpus || resource.spec.vcpus <= 8",
  "message": "At most 8 vCPUs. Ask the platform team for more."
}
```

- `kind` is `instance`, `volume`, `image` or `network`, and `on` says when the constraint counts: `create`, `update` or both. The
  request passes when the formula is true; else whoever sent it reads `message`.
- **What exists stays as it is** when a constraint is made. A change of it is checked by the constraints on `update` that read a field
  it changes: with the constraint above, an instance of 16 vCPUs can get another label or less memory. A constraint that reads nothing of the
  object, only the project, is checked at every change. To make smaller what is over a constraint, compare with `old`, as above.
- A stop, a delete and a read are never checked. A start is an update: `resource` is the instance as it is once it runs, with
  `resource.spec.power_state` `running`, so a constraint that reads that field, or none, can refuse to start a stopped instance; and one can refuse to turn a volume's `delete_protection` off. An `admin` of the organization can always
  delete the constraint, and then it can be done.
- A formula reads `resource`, the object as it would be stored (`name`, `labels`, `spec`), `old`, the same before an update,
  `project` (`name`, `tags`) and `request.method`. The fields in `spec` have the names they have in the API, and are always there:
  `0`, `false`, empty text or an empty list when they are not set, so `old.spec.vcpus` is `0` at a create. An image has
  `source.fetched` and `source.host`, the host of its address, in place of the address, and a network has `kind`, `cidr` and
  `provider_network`. User data and SSH keys cannot be read.
- Look whether a label or a tag is there before you read it: `'env' in resource.labels && resource.labels['env'] == 'prod'`.
- A constraint on volumes does not see boot disks: those are `resource.spec.boot_disk` of an instance. `source.host` is the first
  host only: an address can send on to another.
- The language is a part of CEL: comparisons, `&&`, `||`, `!`, `? :`, `in`, `+ - * / %`, `size`, `contains`, `startsWith`,
  `endsWith`, `has`, `all` and `exists`. Numbers are whole. There are no regular expressions, no conversions and no times.
- At most 8 constraints on one kind, 1,024 bytes for a formula and 256 characters for a message.
- `GET /v1/orgs/{org}/constraints/custom` lists them, and `GET`, `PATCH` and `DELETE .../custom/{name}` are for one. A
  `PATCH` with any of `on`, `expression` and `message` replaces the constraint in one step: there is no moment without it. Its kind
  stays. `torngat custom-constraint update` does the same.
- There is one `etag` for all the constraints of the organization: a change of one makes the `etag` of the others old, and a request
  with an old one is refused (`409`). Leave it out when you change several at once.

#### Try a formula

An `admin` can try a formula on one object before making a constraint of it. Nothing is stored, made or changed:

```sh
echo '{"name": "vm1", "spec": {"vcpus": 12, "memory_mib": 4096}}' > vm.json
torngat custom-constraint test --org acme --kind instance --object-file vm.json --in-project web --tag env=prod \
  --expression "!('env' in project.tags && project.tags['env'] == 'prod') || resource.spec.vcpus <= 8"
```

```json
{
  "result": "false"
}
```

- `result` is `true`, `false`, or `no_answer` with a `reason`. A request passes only when it is `true`.
- The file has what the API takes to make the object, and its name. `--in-project` and `--tag` say what the project is like: it need
  not exist. Of one that does, its tags are not looked up: give each one. Leave user data out: no formula reads it.
- `--existing web/vm1` in their place takes an object that exists, with its project's tags, as if it were made as it is now. With
  `--object-file` too, it is changed to what the file has, which `old` is for. You must be allowed to read the object and the tags.
- In the API it is `POST /v1/orgs/{org}/constraints/custom:test`:
  `{"expression": "...", "object": {"instance": {"name": "vm1", "spec": {...}}}, "project": {"name": "web", "tags": {"env": "prod"}}}`,
  or with `"existing": {"kind": "instance", "project": "web", "name": "vm1"}` in place of `object` and
  `project`. With `object` kept, it is a change to that object.
- Only this formula is tried: other constraints can still refuse the object, and a change that does not touch what a constraint
  reads is not checked by it.
- A formula that could not be saved is refused as when it is saved (below). While the operator has suspended the organization, none can
  be tried.

#### When a constraint refuses

A create or a change of what a constraint is on can be refused with:

| Refused with | Why, and what to do |
|---|---|
| `400 CONSTRAINT_VIOLATED` | a formula is false. `error.details` lists every constraint that the request is over, those above too; one of these is `custom/` and its name, with its `message`. Ask for something else, or ask an `admin` to change the constraint |
| `400 CONSTRAINT_FAILED` | a formula has no answer for this request: it reads a label or a tag that is not there, divides by zero, or has too much to go through. Sending it again does not help. `error.details` lists these constraints: an `admin` corrects or deletes them |
| `503` "a formula cannot be checked now" | nothing was made or changed. Send the request again. If it stays so while other requests get through, an `admin` makes the formula simpler |
| `503` "the custom constraints of orgs/acme cannot be read" | see the table below: nothing of these four kinds is made or changed until an `admin` deals with it |

And saving a constraint with:

| Refused with | Why, and what to do |
|---|---|
| `400 INVALID_ARGUMENT` | the formula, the message or a field is not allowed: the text says what, and where in the formula |
| `400 FAILED_PRECONDITION` | there are 8 constraints on that kind already |
| `409 ALREADY_EXISTS` | the organization has a constraint of that name: change that one, or take another name |
| `503` "a formula cannot be checked now" | nothing was stored. Send the request again. If the same formula stays without an answer while others get one, make it simpler |
| `503` "the custom constraints of orgs/acme cannot be read" (reason `CUSTOM_CONSTRAINTS_UNREADABLE`) | what is stored is damaged, or of another version. If the platform was just updated, or put back to the version before, ask its operator first: the constraints may be read again later. Else an `admin` deletes all of them, with `torngat custom-constraint delete-all ORG` or `DELETE /v1/orgs/{org}/constraints/custom`, and makes them again. That is refused while they can be read |

<a id="quota"></a>

## The quota of the organization

An organization can have only so many instances, vCPUs, memory, volumes, storage, images, networks and projects, in all its
projects together. The platform's operator sets how many.

```sh
torngat org quota get acme
torngat project quota get acme/web
```

- The first shows the limits (`in_force`), what the organization holds (`usage`) and what it holds more of than it may (`over`). The
  limits that the operator set for your organization alone are in `limits`. One that is not there is the platform's default, or
  cannot be read, when `in_force` does not have it either.
- The second shows what one project holds, its own limits (`limits`), if your organization [set some](#quota-of-a-project), and those
  of the organization as `organization_limits`: **all projects of the organization share them**, so what is left for this one can be
  less than the difference.
- In the API: `GET /v1/orgs/acme/quota` and `GET /v1/orgs/acme/projects/web/quota`. The roles `viewer`, `editor`, `admin` and
  `auditor` on the organization may read both, and on a project the second. A custom role needs `tenancy.organizationQuotas.get`
  or `tenancy.projectQuotas.get`.
- A name that is missing from `in_force` (or from `organization_limits`) cannot be read now, and nothing more of it can be made:
  tell the operator. `unreadable` in `usage` counts the things that the platform cannot read, whose size is not in the sums.
- `503`: the platform still counts, as it may the first time that you ask, or cannot answer now. Ask again.

What happens at a limit:

- A request that would pass a limit answers `403 RESOURCE_EXHAUSTED`, and nothing is made or changed. `error.details` has one entry
  for each limit, with the reason `QUOTA_EXCEEDED` and in `metadata` its name (`quota`), the `limit`, what was `asked` for and whose
  limit it is (`layer`: `project` or `organization`).
- Delete something, or ask for more: the operator for the organization, an `admin` of the organization for the project. A deleted thing counts until it is gone for good.
- A stopped instance takes no vCPU and no memory once its node has the memory back, so stopping one makes room for another. It
  takes them again when it is started, and a start can be refused for it. Its disks count all the time.
- `volumes` counts the volumes that you make, and the boot disks with `keep`, from the moment that the instance has it. A boot
  disk without `keep` and the volumes of an image count for `storage_gib` alone.
- When a limit is lowered, what you have stays and runs on. You can change and delete it, but make nothing more of it.
- `503` with the reason `QUOTA_UNREADABLE`: the limits cannot be read, and sending the request again does not help. The message says
  whose they are. Tell the operator, or, if they are the project's, ask an `admin` of the organization to set them again.

<a id="quota-of-a-project"></a>

### Limits of one project

An `admin` of the organization can keep one project from taking all that the organization may have:

```sh
torngat project quota set acme/web --instances 5 --storage-gib 200
torngat project quota set acme/web --storage-gib none
torngat project quota reset acme/web
```

- `set` changes the limits that you name and keeps the others. `none` takes one off, `reset` all of them. There is no limit on
  projects here, as a project has none in it.
- They hold beside those of the organization: of two limits the lower one decides. A limit above the organization's is taken, and
  gives the project nothing more.
- A limit below what the project holds is taken too. What it has stays and runs on, `over` says of what it holds too much, and
  nothing more of it can be made.
- They keep no room free: the other projects can still use up what the organization may have.
- In the API: `PUT` and `DELETE /v1/orgs/acme/projects/web/quota`. A `PUT` replaces all limits, with the `etag` of the answer that you
  read before. They need `tenancy.projectQuotas.update` **on the organization**, which its `admin` has and a custom role can have. An
  `admin` of the project alone can read the limits and not change them.
- `torngat project quota set` reads the limits first, so it needs `tenancy.projectQuotas.get` too. Give both in a custom role. Without
  `get`, the answer to a change has the limits alone, and not `usage`, `over` or `organization_limits`.
- They limit a project, not a person. Who may create projects can make another one, which has no limits of its own until you set
  some, and use what the organization may have. So can an `admin` of the project who may create projects: they delete it and make it again.
- While the project or the organization is suspended, they cannot be changed. They go with the project when it is deleted.

## When the operator suspended it

The platform's operator can **suspension** a project, or your whole organization: nothing in it can be changed until the operator
resumes the suspension, and, at the level `stopped`, the instances in it are stopped and none starts. The suspension deletes nothing.
Your settings stay: the instances that should run start again by themselves then.

- `GET /v1/orgs/{org}/suspensions` lists the suspensions on your organization and its projects: what is suspended (`project`; without
  it, the whole organization), since when (`time`), and the operator's `reason`. A suspension whose record is damaged has no
  `reason` and no `time`; it suspends all the same. The list is asked on the organization: with a role on one project alone
  you see in the `status.message` of its instances that it is suspended, and not why. Ask an administrator of your organization.
- `level` says how far it goes. `stopped`: the instances are off. `changes`: they run, and one that should run is started, but
  you cannot change, start or stop any. When both a project and its organization are suspended, the stricter one counts. The
  operator can change the level.
- `deletes` says whether you can delete what is in it: `refused`, or `allowed` when the operator lets you. With `allowed`,
  your people who may delete instances, volumes, images, networks and, in a suspended organization, projects can do so. **A
  deleted volume is erased for good.** Only what is suspended itself, the project or the organization, cannot be deleted. When
  both a project and its organization are suspended, both suspensions must say `allowed`.
- At `stopped`, a suspended instance does not run, and its `status.message` says that the operator suspended it. One that was running becomes
  `stopped`; one that no node had yet waits in `pending`.
- Every create, change and, unless `deletes` is `allowed`, delete in what is suspended is refused with
  `403 PERMISSION_DENIED`, a start of an instance, the parts of an image's upload, giving or taking away a role, and changing
  your own roles, your tags, your deny rules and your organization's limits too. What is also over a limit gets the
  suspension's refusal, and that of the limit after the suspension ends. Someone who must lose access meanwhile is removed at your
  identity provider: they cannot sign in again, but the session they have goes on to its end (1 hour after they signed in
  unless you chose another time, 24 hours at most). To stop them at once, disable the identity provider: that signs out
  everybody of it, until the suspension ends. If you signed in with that provider yourself, add `--acknowledge-lock-out`: you are signed out
  too. A service account can still be turned off (`disabled`), and not on again before the suspension ends, and a key of
  it removed; a request that turns it off and changes anything else is refused. The message says what is suspended and the operator's reason. In `details`, `reason` is `SUSPENDED`, and
  `metadata` has the suspended `resource`, the id of the `suspension`, its `level` and the operator's reason as
  `suspension_reason`; only `resource` when the suspension's record is damaged. Someone who may not make the change anyway gets
  the usual refusal, which does not speak of the suspension.
- You can still sign in, read everything, and open the console of an instance. An administrator of a suspended organization can
  still **disable** an identity provider, for example when its signing key was stolen, but not enable it again before the
  resume. For the one they signed in with, that needs `--acknowledge-lock-out`, and nobody of it signs in before the suspension ends.
  They can also take away the secret of its web client (`torngat provider web-secret remove`), and give none before the suspension ends.
  They can also end an agreement with [another organization](external-organizations.md) (`torngat external-org delete`), in both
  directions at once, and not agree again before the suspension ends, and take back that a service account may act in another organization
  (`torngat service-account external-org delete`), or that one of yours trusts another organization's (`torngat service-account trust delete`).
  Who may ask for a role for a time can be removed too (`torngat access eligible remove`), and a request for one cancelled
  (`torngat access request cancel`, `deny`), or the role that it gave (`revoke`); nobody asks or approves before the suspension ends.
- An instance that was being deleted when the suspension came is stopped, at both levels, and stays until the suspension ends, or until the operator allows deletes, then
  goes by itself; its
  operation still says "waiting for the instance's node to stop it". A volume or an image
  that was being deleted is deleted.
- An upload that was not finished can go on after the suspension ends. The parts that you sent are kept, and you have a day again
  before an unfinished upload is removed. A part that you were sending when the suspension came may have arrived or not: read
  the upload to see.
- Only the operator can End a suspension. Ask them, and name what is suspended.

## Delete a project

Delete what is in it first: instances, then volumes, images and networks. A delete never deletes them for you, nor their
data: while one is there it is refused with `400 FAILED_PRECONDITION`, which lists what is left (`instances, volumes`), and
the project stays as it was. An instance or a volume that is still being deleted counts too: wait until it is gone.
An answer that says the project "still has the key of volume" is about a volume that is gone already: send the delete again
after a minute, and tell the operator if the answer stays. Tell the operator too if it says that the key record of a volume
cannot be read, or that the project's key "still wraps the key of a volume": the project stays as it was.

- "has tags that deny rules read" means that the project has a [tag](tags.md) of its own that a deny rule of your
  organization depends on: a new project of the name would not have it. Whoever may take the tags named off does so first,
  then you delete. A tag of the organization does not matter here.
  - A deny rule that cannot be read could depend on any tag: a project with a tag of its own is then kept until an `admin`
    deletes that rule.
  - A rule made once the delete began does not stop it. If the delete was cut short and you send it again, such a rule
    does: the project is then `active` again, with all it had.
- Send the project's `uid`. `torngat project delete` reads it for you, and prints it; in a script, give `--uid UID`. If
  another project has the name by then, the answer is `409 ABORTED` and nothing is deleted.
- `409 ABORTED` with "the delete of a project is being finished" means that another project's delete is at its last step, or
  that your own, sent before, still goes on: send the same delete again. Until you do, your project stays `deleting`, and
  nothing can be created in it.
- If no answer comes, or `503`, or an answer with a `cleanup` text (the project is deleted, but not all that was kept of
  it is removed yet), send the same delete again, with the `uid`. `404 NOT_FOUND` then means that it was done. `403 PERMISSION_DENIED`
  after a delete you sent can mean the same, when your role was on the project alone and went with it: an `admin` of the
  organization can send it again. Until then the project
  may stay `deleting`: nothing can be created or changed in it, and what is in it can still be deleted. A role on it can
  still be taken away, and none can be given.
- The roles given on the project go with it. If many of them are taken away while the delete runs, it can answer
  `409 ABORTED`: send it again.
- There is no undo. The key that protects the project's disks is no longer given out by the platform. A backup that the
  operator made before still holds it.
- The project's operations can no longer be read, and what the platform kept of the creates sent with a
  `request_id` is removed.
- The name is free again. A project made with it is a new, empty one, with another `uid`, in which no `request_id` was used
  yet: do not send a create of the old project again. The create may answer `503` with `Retry-After` while the old
  project is cleaned up: send it again.
