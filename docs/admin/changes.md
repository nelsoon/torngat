# Updates and changes

**Before you update to this version, copy off or delete every disk in a project: after the update none of them can be
opened again, and their data is lost.** See
[The disks of projects are lost at this update](#the-disks-of-projects-are-lost-at-this-update-breaking).

Does a sealed node still boot by itself afterwards?

| Change | Boots by itself |
|---|---|
| Platform extension (`torngat-install-extension FILE`), no reboot needed | yes |
| New kernel, initrd, command line or boot loader signed with the same keys | yes, when the new image is signed with the same Secure Boot key and PCR policy key and written with [`torngatd host-update stage`](#updating-a-nodes-operating-system), which keeps the node's data, identity, sealed disk and instance volumes (only installing a node from a whole disk image erases it) |
| Firmware update | usually |
| Instances, networks, disks other than the system disk | yes |
| Revocation list (`dbx`) or other Secure Boot key update, from the firmware or a tool | **no** |
| Secure Boot turned off | **no** |
| Option ROM turned on or off, or a card with one added or removed | **may not** |
| TPM cleared or replaced, mainboard replaced, disk moved | **no** |
| New image signed with another Secure Boot key or PCR policy key | **no** |

For **no** and **may not**:

1. Have the recovery key and the console ready. Do one node at a time.
2. Make the change, reboot, type the recovery key.
3. `torngat-seal-root --reseal`, and reboot to check.

A TPM that was cleared or replaced, or a disk moved to another machine, also loses the node's identity: join
it again, under a new name. On a controller, [restore](backup.md) a backup.

Keep the signing keys safe and backed up. Who has them can make an image that unlocks every
node; without them no update can be made.

## A volume says which node may open it

The record of a volume has `epoch` and `grants` in its status, in place of `open`: a grant says which node may open the
volume, for what, and whether it has it open ([storage](storage.md)). `torngat placement volumes -o json` shows `grants`
beside `open`, which keeps its meaning.

**Stop the instances that have a disk before this update, or stop and start each of them once after it.** A volume that was
opened before the update is not taken over: its node closes it first, and cannot while its instance runs. The instance keeps
running with its disks, but its volume says `it is still open for its last use here`, a disk that is added to it or grown
does not reach it, and its volumes cannot be used again until it was stopped. Nothing is lost, and no volume is opened
twice or deleted while it is open.

**Update the controllers first, then the nodes.** An updated controller gives no volume's key to a node that is not updated
yet, and a node that is updated opens volumes only for an updated controller. Until both are updated:

- an instance that stops does not start again until its node is updated;
- a disk that is added to an instance, or grown, does not reach it;
- a volume whose instance is gone is not used again, nor deleted;
- an import of an image does not wait: it fails after 15 minutes. Import no image until the nodes are updated.

## `torngat image upload`

`torngat image upload NAME FILE --type TYPE` makes an image from a file on your machine, also a platform image
(`--platform`). It takes the file's checksum before anything is sent, creates the image with it, sends the parts and
finishes the upload ([how](cli.md#images)). The API is unchanged.

## The store's log is kept in several files

A controller's `log/` holds several files of about 64 MiB instead of one of up to 1 GiB, and a write of a large object
no longer makes the store pause for seconds. There is nothing to do: the existing log is taken over as it is.

## The scheduler's state comes from the controller program

`status.scheduler` of the leading controller's node keeps its values and their meaning
([A paused scheduler](nodes.md#a-paused-scheduler)). Three things differ:

- The warning that a leading controller has no scheduling program is in the log of `torngat-controller`, no longer in that of
  `torngat-controller-serve`. If you have an alert on that line, change its unit.
- While the nodes' heartbeats do not reach the scheduler, the scheduler says so itself. If its store does not answer either, the node
  shows `store_unanswered`, with the `controller` role in `error`, where it showed `waiting_for_nodes` before.
- `since` of `waiting_for_nodes` is when the scheduler stopped getting the heartbeats, up to a few seconds after they stopped, or when
  it started to lead, if it was still waiting then.

All the programs of a controller must be of the same release, as before.

## Names changed to standard terms (breaking)

Commands, routes, permissions, fields and error reasons take the names below. There are no aliases: update `torngat` and the API
together, and change your scripts. What is stored keeps its form.

**Before you update:** delete every deny rule that names a permission of the old list below, and make it again with the new name
afterwards. Such a rule cannot be read after the update, and then refuses everything that a rule could deny. A custom role that
names one loses that permission alone.

| Before | Now |
|---|---|
| emergency account | super admin: an account, not a role |
| `torngat login --emergency` | `torngat login --super-admin` |
| `torngat org emergency`, `emergency-status`, `emergency-code`, `remove-emergency-passkey` | `torngat org super-admin`, `super-admin-status`, `super-admin-code`, `remove-super-admin-passkey` |
| session `<organization>-emergency` | `<organization>-super-admin`; a session kept before is used with `--session` |
| `GET /v1/orgs/{org}/emergency`, `:removePasskey` | `/v1/orgs/{org}/superAdmin`, `:removePasskey` |
| `emergency:challenge`, `:signIn`, `:signInProgram`, `:redeem`, `:beginEnrolment`, `:enrol`, `:confirmEnrolment` | the same under `passkeys:`, for the super admin and local users, `?account=super_admin` or `user` |
| `GET /v1/platform/organizations/{org}/emergency`, `:recoverEmergencyAccount` | `.../superAdmin`, `:recoverSuperAdmin` |
| provider `emergency` in `whoami` and in new records | `super-admin`; older records keep their text |
| actor kind `emergency_account` in answers | `super_admin` |
| freeze, lift | suspension, resume |
| `torngat freeze org`, `freeze project` | `torngat org suspend`, `project suspend` |
| `torngat freeze change`, `lift`, `list`, `show` | `torngat suspension change`, `resume`, `list`, `show` |
| `/v1/orgs/{org}/freezes`, `/v1/platform/freezes`, `:lift` | `.../suspensions`, `:resume` |
| `torngat freeze lift` of an organization or a project by its name | `torngat org resume`, `project resume` |
| list filter `state=lifted`, field `lifted` of a suspension | `state=resumed`, `resumed` |
| refusal metadata `freeze`, `freeze_reason` | `suspension`, `suspension_reason` |
| log event `operator_freeze` | `operator_suspension` |
| troubleshooter: `access: frozen`, field `freeze` | `access: suspended`, `suspension` |
| reason `FROZEN` | `SUSPENDED` |
| visit, `torngat visit ORG` | switch, `torngat org switch ORG` |
| `torngat visit` with `--from --account --reference` | `torngat service-account impersonate ORG/ACCOUNT --from ORG --external-id ID` |
| `POST /v1/orgs/{org}/visits` | `POST .../sessions:switch` for a person, `.../sessions:impersonate` for a service account |
| body `act_as: {account, reference}` | `service_account`, `external_id` |
| outside organizations, `torngat outside`, `service-account outside` | external organizations, `torngat external-org`, `service-account external-org` |
| `.../outsideOrganizations`, deny principal `outside` | `.../externalOrganizations`, `external` |
| reference (of a service account), `--reference`, `:newReference` | external ID, `--external-id`, `:newExternalId` |
| fields `reference`, `reference_time`; `service-account outside new-reference` | `external_id`, `external_id_time`; `service-account external-org new-external-id` |
| fields `in_state`, `out_state`; table columns LETS IN, LETS OUT | `inbound_state`, `outbound_state`; INBOUND, OUTBOUND |
| `--for outside:ORG` of a deny rule; why a role does not count: `outside_not_allowed` | `--for external:ORG`; `external_not_allowed` |
| `lets_in`, `lets_out`, `--lets-in`, `--lets-out` | `inbound_access`, `outbound_access`, `--inbound`, `--outbound` |
| `torngat member forget`, `/v1/platform/members/{node}:forget` | `torngat member remove`, `:remove` |
| `torngat node withdraw-force`, `:withdrawForce` | `torngat node cancel-force-remove`, `:cancelForceRemoveRole` |
| custom limit, `torngat custom-limit` | custom constraint, `torngat custom-constraint` |
| query `custom_limit_id` | `custom_constraint_id` |
| reasons `LIMITS_UNREADABLE`, `CUSTOM_LIMITS_UNREADABLE` | `CONSTRAINTS_UNREADABLE`, `CUSTOM_CONSTRAINTS_UNREADABLE` |
| boot proof, `torngatd init --boot-proof` | boot attestation, `--boot-attestation` |
| `torngat trust` | `torngat ca download` |
| `torngat new-nodes show`, `set-roles` | `torngat default-node-roles show`, `set` |
| `/v1/platform/settings/newnodes` | `/v1/platform/settings/defaultnoderoles` |
| reason `EMERGENCY_ACCOUNT_ONLY` | `SUPER_ADMIN_ONLY` |
| operation ids `iam.emergency.*`, `iam.visits.create`, `iam.outsideOrganizations.*`, `iam.serviceAccounts.*Outside`, `tenancy.customLimits.*`, `platform.freezes.*` and the others of a renamed route | the same words as the routes and permissions: `iam.passkeys.*`, `iam.superAdmin.*`, `iam.sessions.switch`, `.impersonate`, and so on |
| type names in the API description, such as `Freeze`, `CreateVisitRequest`, `OutsideAgreement` | `Suspension`, `SwitchSessionRequest`, `ExternalAgreement`, and so on |

Old permission names, each renamed as its route above: `tenancy.freezes.list`; `platform.freezes.list`, `.create`, `.get`,
`.update`, `.lift`; `iam.outsideOrganizations.list`, `.get`, `.set`, `.delete`; `iam.serviceAccounts.allowOutside`;
`platform.members.forget`; `platform.nodes.withdrawForce`; `platform.newNodesSettings.get`, `.update`; `iam.emergency.get`,
`.removePasskey`; `platform.organizations.getEmergencyAccount`, `.recoverEmergencyAccount`.

What does not change:

- An operation that ended before the update keeps its reason `FROZEN`.
- `?account` left out on the `passkeys:` routes means the super admin, as the requests that they replace did.

**Before you update:** delete an identity provider that is named `super-admin`. The web interface would show its people as the super
admin. No right follows from the name.

## `torngat org switch` switches

- `torngat org switch ORG` makes the session there the current one: later commands act with it, without `--session`
  ([how](cli.md#the-current-session)). Before, it only kept the session. `torngat org switch --none` ends that. A session that is
  kept there already is not the current one until you switch.
- If you run `org switch` in a script, its later commands act in that organization, and so do those of your terminals: name the session with
  `--session` or `TORNGAT_SESSION`, and run `torngat org switch --none` after it.
- **Every change in a customer's organization now prints a line on standard error**, also for who never switches and with a key file:
  `organization: acme (session acme)`. Standard output and `-o json` are the same. A script that takes any text on standard error for a failure
  must look at the exit code.

## Local users

- An organization can have local users, people with an account here and no identity provider, up to 256: `/v1/orgs/{org}/users` in the
  API and `torngat user` ([how](../user/users.md)). They sign in with a passkey, on the sign-in page or with
  `torngat login --user --organization ORG --sign-in URL` ([how](../user/sign-in.md#sign-in-with-a-passkey)), which needs a controller and pages of this
  version.
- On the sign-in page the button "I have a code" is now "I have a code for the super admin".
- The permissions are new: `iam.users.list` and `.get` in `admin` and `auditor`, `.create`, `.update`, `.disable`,
  `.resetPasskeys`, `.removePasskey` and `.delete` in `admin` alone. A role of an organization's own can have the first two and `.delete`.
- The passkeys of a user who has `admin` on the organization, or whom an eligibility there lets ask for it or approve it, are reset by the organization's super admin alone, or by themself:
  anybody else gets `403` with the reason `SUPER_ADMIN_ONLY`.
- What names a local user of the organization by the `uid` shows the name too: a role binding and an eligibility in `user_name`, a deny rule
  and a request for access in `local_users`, with whether they are active, disabled or gone. `whoami` and the answer to a sign-in tell a local user their own, in
  `user_name`.
- Commands that name a local user take `user:local/NAME` too, look the user up and send the `uid`: `torngat access grant`, `torngat access
  eligible add`, `torngat access troubleshoot` and `torngat deny-rule create`. The lists show the name beside it.
- Local users can be in groups, up to 64 in an organization: `/v1/orgs/{org}/groups` in the API and `torngat group` ([how](../user/users.md#groups)). Whoever is added
  to one or removed is signed out. Commands that take `user:local/NAME` for a role, an eligibility or a deny rule take `group:local/NAME` too. The permissions are new: `iam.groups.list` and `.get` in `admin` and `auditor`, `.create`, `.update`, `.delete`,
  `.addMember` and `.removeMember` in `admin` alone. A role of an organization's own can have none of
  `.update`, `.addMember` and `.removeMember`.
- Role bindings, deny rules and eligibilities name such a group by the provider `local` and its uid. A role binding can say `group_gone`, a new
  reason, when it gives nothing.
- An organization with a local user, or a group of them, is not empty: it gets no first code of its super admin.

## Folders

- An organization can have folders, one in another, up to 256 and four deep: `torngat folder create`, `list`, `show`,
  `update` and `delete`, and `/v1/orgs/{org}/folders` in the API ([how](../user/folders.md)).
- A folder and a project can be moved within the organization: `torngat folder move` and `torngat project move`, `:move` in the API
  ([what it changes](../user/folders.md#move-a-folder-or-a-project)). Who had a role only on a folder that it leaves loses the access
  at once. The commands show which roles end and begin to count in it, and ask.
- A role can be given on a folder, and counts in all below it: `torngat access grant`, `list` and `revoke` with
  `--folder ORG/FOLDER`, and `roleBindings` and `policy` under `/v1/orgs/{org}/folders/{folder}` in the API. Nobody has one until
  it is given. An identity provider, a role of an organization's own or a tag that one names is not deleted.
- A project can be created in a folder: `torngat project create --parent`, `?parent=` in the API. `torngat project list` has a new
  column, PARENT, the second: change scripts that read its text by position.
- The permissions are new: `tenancy.folders.list` and `.get` in `viewer`, `editor`, `admin` and `auditor`, `.create` and
  `.update` in `editor` and `admin`, `.delete` in `admin`. A role of an organization's own has them only when somebody
  adds them. `tenancy.folders.move` and `tenancy.projects.move` are in `admin` too, and no role of an organization's own can have them.
- An organization with a folder is not empty: it is not deleted, nor gets a first code of its super admin, until its folders
  are deleted.

## An administrator's key does nothing in a customer's organization (breaking)

**Before you update, look that every organization has a way in of its own:**

```sh
torngat org list
torngat org super-admin-status acme      # each of them, but `system`
```

- Where it does not say `open`, [make a code](organizations.md#its-super-admin) and have it used (`--recover` for an organization
  in use). That needs the [names of the web interface](install.md#browsers): **a cluster without them has no customer's organization
  that anybody can use after this update.**
- `open` says only that a passkey worked when it was made. **Ask each organization to sign in with its super admin once.**

What changes, for all organizations at once:

- The customers' API (port 8443) refuses every request with an administrator's key: `403`, the reason `ADMIN_KEY_REFUSED`. [What you can
  no longer do there, and who does it now](organizations.md#what-you-cannot-do-in-a-customers-organization). Your own organization
  `system` and all that is under `/v1/platform/` work as before, on port 8444 or 8081.
- **Without the customer there is no way for you into their organization but a recovery of its super admin**, which ends the customer's
  passkeys and is logged. For support, [ask the customer for access](organizations.md#access-for-support).
- **`127.0.0.1:8080` is gone**, and with it the option `--api` of `torngatd tenant`. Take it out of a drop-in of
  `torngat-controller-tenant.service` before the update: the program does not start with it. A tunnel needs port 8081 alone.
- `GET /v1/version` and `GET /v1/roles` are on the operators' API alone. Only an administrator's key could ask them before. A `torngat` from
  before this update that is given `--api https://<controller>:8443` cannot show the server's version any more: update it too.
- `torngat` uses `~/.config/torngat/admin.pem` for the operators' API alone. For what is in a customer's organization it takes your
  session there (`torngat login`), or the key file that you name with `--key-file`. The default of `--api` is `https://127.0.0.1:8443`.
- **A script or a program that works in a customer's organization with an administrator's key stops working.** It needs a
  [service account](../user/service-accounts.md) that the customer makes. To [find such programs](troubleshooting.md), read the log of
  `torngat-controller-tenant`: it counts the refused requests once a minute, with the name of the key.

## An operation is read under its project (breaking)

- `GET /v1/operations/{id}` is gone. An operation is read at its own name, which it has always said since it is kept
  with its project: `GET /v1/orgs/{org}/projects/{project}/operations/{operation}`. `GET` on the same path without the
  id lists the project's operations. Change scripts that use the old address: it answers `404`.
- Until now only an administrator's key could read an operation. Now who has `viewer`, `editor` or `admin` on the
  project or its organization can, people and service accounts too (permissions `ops.operations.get` and
  `ops.operations.list`). A role of an organization's own has them only when somebody adds them.
- An operation says what it does (`verb`: `create` or `delete`). One recorded before this version does not.
- An operation of the platform has its own address, `GET /v1/platform/operations/{operation}`, for `platform.viewer`
  and `platform.admin`. Nothing makes one yet.
- An operation is removed 30 days after it ended, at the earliest, with the `request_id` of the create that it answered. One
  that is not done is never removed for its age. The controller that leads removes up to 960 an hour, the first ones an hour
  after it began to lead, by its clock: keep the controllers' clocks right, as one that is ahead shortens the 30 days. A create
  sent again with its `request_id` after that is a new create, and makes a second instance if the first was deleted. The
  log says how many were removed, and warns once an hour if some are kept because their records cannot be read.
- `torngat operation list`, `get` and `wait` show a project's operations and wait for the end of one
  ([how](cli.md#operations)). `torngat instance delete` prints the command that waits.
- Update `torngat` with the controllers: the command that an earlier one prints to follow a delete asks the old address.

## `torngat` waits for what it began, with `--wait`

- `torngat instance create`, `instance delete`, `volume delete`, `image import` and `image delete` take `--wait`, and
  `--timeout` with it. They then exit as `torngat operation wait` does ([how](cli.md#operations)). Without `--wait` nothing changes.
- `torngat operation wait -o json` prints the operation as it was read last also when it ends because the operation cannot be
  read any more (exit code 1). It printed nothing then.

## The create and the delete of an image answer an operation (breaking)

- `POST` and `DELETE` of an image, of a project and of the platform (`/v1/platform/images`), answer an operation. The
  create answered the image before, and the delete `{}`. A script that reads the image from the create's answer has to read
  it with a `GET` of the image.
- The create's operation is done once the image is ready, or ends with the error `INTERNAL` and the image's message when
  the import fails. The delete's is done once the image and its storage are gone. Deleting an image whose import is not over
  ends its create's operation `CANCELLED`.
- The operations of the platform's images are read at `/v1/platform/operations/{id}`.
- The create of a project's image takes a `request_id`, as that of an instance does. The platform's takes none: a create
  sent again answers `409 ALREADY_EXISTS`.
- An image shows the operation that goes on as `status.pending_operation`.
- A delete sent again while the image is being deleted answers the same operation, whatever `etag` it has. It was refused before
  when the etag was old.
- `torngat image import` prints the operation in place of the image, and `torngat image delete` what happened and the command
  that waits.
- Update all controllers together. One of the version before does not know the field: an image that it writes meanwhile loses
  its operation, which then stays open. If it leads and removes an image that is being deleted, the operation of that delete
  stays open for good. Look at the image itself then: `404` says that it is gone.

## An instance is started and stopped by a request of its own (breaking)

- `POST /v1/orgs/{org}/projects/{project}/instances/{instance}:start` and `:stop`, without a body, answer an operation, with the
  new verbs `start` and `stop`. A `PATCH` that changes `spec.power_state` is refused with `400`, which names the two: change
  scripts that send it. One that sends the field as it is, with other changes, is taken as before. An instance is still
  created stopped with `power_state` `stopped`.
- The permission is the one of the change, `compute.instances.update`: no role changes.
- A start can now be refused after it was asked: its operation then ends with an error, whose new field `reason` is
  `NODE_UNAVAILABLE` (the instance's node is down, or its `compute` is not ready) or `SUSPENDED`, and the instance stays stopped. Before, it
  waited for its node.
- `torngat instance start` and `instance stop` print the operation, not the instance, and take `--wait`.
- **A stopped instance gives its node's memory back** once the node says that it is stopped, and the scheduler places
  others there. A start takes it again, or fails with the reason `NO_CAPACITY`: tell your customers. Until now a stopped
  instance kept its memory. It still counts as one of the instances of its node, and its disks stay there.
  `torngat placement instances -o json` shows it as `parked`, and the `vcpus` and `memory_mib` of each instance.
- An instance has one operation at a time: `409` names the one to wait for. A stop takes the place of a start.
- Update the controllers and the client together: a client of the version before starts and stops nothing. If a controller of
  the version before leads while a start is asked, it ends that start as done, without an error, though nothing was started: the
  instance is still `stopped`, and its start has to be asked again.
- Go back to the version before only if you must, and never leave the controllers mixed: that version starts
  an instance without asking for room. So one that is started on a node that others filled meanwhile can take more memory
  than the node has.
- **What is stopped already loses its room soon after the update**, not only what is stopped from then on: a customer who left an
  instance stopped can find no room for it. Tell them before you update.
- **`vcpus` and `memory_mib` change only while the instance is stopped**, once its node says so, or while it is on no node. On one
  that runs a `PATCH` of them is refused with `400 FAILED_PRECONDITION`, which says to stop it first: change scripts that
  send it. Before, it was taken, and the instance had its new size only after a restart.

See [Starting and stopping an instance](../user/README.md#starting-and-stopping-an-instance) and [Changing the size of an
instance](../user/README.md#changing-the-size-of-an-instance).

## The delete of a volume answers an operation (breaking)

- `DELETE .../volumes/{volume}` answers an operation, as that of an instance does, and no longer `{}`. It is done once the
  volume is gone: its node freed the storage, and its key is destroyed. A volume that was never used is gone at once.
- Sent again while the volume is being deleted, it answers the same operation, whatever `etag` it has. It was refused before
  when the etag was old.
- A volume shows the operation of its delete as `status.pending_operation`.
- `torngat volume delete` prints what happened and the command that waits, and with `-o json` the operation.
- Update all controllers together. One of the version before does not know the field. A volume that it writes meanwhile loses its
  operation, which then stays open: send the delete again to get one that ends. A volume that it removes leaves its operation
  open too, for good: a `404` on the volume then means that it is gone.
- If the record of the operation is lost while the volume is still there, a delete sent again answers `500` and says so. The
  delete goes on: read the volume until it is `404`. The same holds for an instance; it was `404` before.

## A page of a list ends at 4 MiB

A list of the API, the customers' and the operators', ends a page before its objects come to more than 4 MiB of JSON. A page
can so have fewer objects than `page_size`, and still have a `next_page_token`. One object larger than that is given
alone. With objects of up to 4 KiB as they are stored nothing changes; instances with large user data come some 15 to a page.

**If a script or a program of yours reads lists**, check that it goes on until an answer has no `next_page_token`, and never
takes a page with few objects for the last. The API always asked for that, but a page was short only in some lists
before. The command-line client does it.

## The metadata service reads a file for each instance

What a node's metadata service gives the guests (SSH keys, user data) is in `/run/torngat-meta` in a file for each
instance, no longer all in `table.json`. The service does not hold it in memory any more, so many instances with
large user data on one node do not stop it.

There is nothing to do. When the platform extension is updated, the node writes the files, stops the metadata service of
the version before and starts the new one. A guest that asks meanwhile gets no answer for some seconds, and an
answer on its way is cut.

**If you go back to an older version**, that version does not know these files and leaves them there, readable by root
and the metadata service only, until the node restarts. To remove them without a restart, once the older version runs:

```
find /run/torngat-meta -type f ! -name table.json -delete
```

## The operators' API runs in a program of its own (breaking)

A controller and a standby controller have one more program, the operators' program: `torngatd platform`, unit
`torngat-controller-platform.service`, as the user `torngat-platform`, with its data in
`/var/lib/torngat-controller-platform`. It answers the operators' API (ports 8444 and 8081), which the serving program did
before. Addresses and ports stay as they are. The serving program keeps what nodes connect to, ports 7443 and 7444.

**Before you update a controller:**

- **Let image uploads and imports end on every controller**, not only on the one that leads. A platform image, or one of a project of `system`, that
  you uploaded and that is not `ready` yet is lost when that controller is updated: its import fails, and you upload it
  again. Images that are `ready`, and images given by a URL, are not affected.
- **If you moved the operators' API with `--platform-api` or `--platform-api-tls`**, look at the drop-in of
  `torngat-controller-serve.service`: these two options belong to `torngat-controller-platform.service` now. Write them in a
  drop-in there, as in [this example](install.md#the-api), on the line `ExecStart=/usr/bin/torngatd platform ...`, **after the
  host image and just before the extension**, and take them out of the other right after the extension. Written earlier, they
  stop the operators' program of a version that has it and does not know them: it is started again every 2 seconds, and the
  host image's trial boot is not marked good. Until they are out of the other, the serving program of
  this version refuses to start and says so in its log, and the nodes' connections of that controller are down. Until they are in
  the new one, the operators' API listens on [its default addresses](install.md#the-api).
- **If a disk is mounted on `/var/lib/torngat-controller-serve/uploads`**, move the mount to
  `/var/lib/torngat-controller-platform/uploads` first, with the directory it is mounted on owned by `torngat-platform`.
  A disk left at the old place is emptied as far as it can be and not used any more; the serving program logs that it is there, and runs.

**The node needs a host image that has the user `torngat-platform`** (`getent passwd torngat-platform` on the node shows
it): every one that has `torngat-tenant` does, and nothing else of the host image is new. Without it the controller program does not start: its log
says that a step before its start failed, with this user's name, and this controller is down. Install [the host
image](#updating-a-nodes-operating-system) first, and one controller at a time: see
[the order](#the-customers-api-runs-in-a-program-of-its-own-breaking), below.

What else changes:

- The program that nodes connect to can no longer write what only the operators' API writes: the platform's identity
  providers, the administrator keys, join tokens, the TPM and boot settings. Of a node it writes what the node reports, and no
  longer its roles, its peer address or its target version. If you fear that somebody
  controlled that program before the update, look once after it at what it could have left, and remove or set again what
  neither you nor another operator made:
  - the platform's identity providers (`torngat provider list --platform`) and the administrator keys
    (`torngat admin-key list`)
  - the join tokens (`GET /v1/platform/joinTokens`) and the registrations of nodes that have not joined yet
    (`torngat node registrations`)
  - the TPM and boot settings (`torngat boot show`, `GET /v1/platform/settings/tpm`)
  - the roles and the peer address of each node, and the members (`torngat node get NAME`, `torngat member list`)

  A certificate of `platform.torngat` that it held before the update stays valid until it ends, at most a year.
- It starts, stops and restarts with the controller program: do not enable or start it yourself. What the operators' API logs is in
  `journalctl -u torngat-controller-platform`, no longer in that of `torngat-controller-serve`: change the alerts you have on
  those lines.
- While it does not run on the controller that leads, commands for the platform fail; nodes, instances, scheduling and the
  customers' API go on. No other controller takes the lead for it, and no node's status shows it.
- A request of an operator and one of a customer no longer wait for each other inside one program.
- The certificate of the operators' API and its key (`tls/platform-api.pem`, `tls/platform-api.key`) are made anew in the program's own
  directory, signed by the same authority for the same name: clients notice nothing. The serving program removes the pair
  and the uploads it had, on a standby controller too. A copy that someone took of the old key can answer as the operators' API until its
  certificate ends (at most a year).
- A later host update's trial boot is marked good on a controller or a standby controller only when this program, too,
  has run for 30 seconds without restarting.
- When a machine runs out of memory, this program is stopped after the customers' program, as the serving program.
- When a node's membership ends, and at `torngatd member reset`, its directory is emptied too, if it is there. A disk that you
  mounted on `uploads` in it, or in the customers' or the serving program's directory, is emptied with it: every file on it is deleted, and it stays mounted. Files that were written
  to `uploads` before the disk was mounted over them are hidden by it and stay: unmount it and delete them by hand.
- Consoles of instances of `system`'s projects have a limit now: 64 sessions and 16 console outputs at once on a controller, one more is
  refused. Which node such a console is on is in the log of the serving program only.
- To go back to the previous version, move the two options back to `torngat-controller-serve.service`, and a disk that you moved to
  `/var/lib/torngat-controller-platform/uploads` back to where it was. Uploads that are not `ready` are
  lost again, and the operators' API can be away for about 30 seconds while the programs change places. This program's directory
  holds the key of a certificate that is valid for up to a year and perhaps uploads. A version from before the operators' program
  (one without a unit `torngat-controller-platform.service`) does not know it: it does not hide it from its other
  programs and does not empty it when the node's membership ends. Once the previous version runs, check that the program has ended, then empty the directory by
  hand. The first command must print nothing; if it prints a process, wait until it has ended:

  ```sh
  pgrep -af '[t]orngatd platform'
  find /var/lib/torngat-controller-platform -mindepth 1 -delete
  ```

## The customers' API runs in a program of its own (breaking)

A controller has a fourth program, the customers' program: `torngatd tenant`, unit `torngat-controller-tenant.service`,
as the user `torngat-tenant`, with its data in `/var/lib/torngat-controller-tenant`. It answers the customers' API
(ports 8443 and 8080), which the serving program did before. Addresses and ports stay as they are.

**Before you update a controller:**

- **Let image uploads and imports end on every controller**, not only on the one that leads. An image that a customer uploaded and that is not
  `ready` yet is lost when that controller is updated: its import fails, and the customer uploads it again. Images that are
  `ready`, and images given by a URL, are not affected. An upload that was finished but whose import had not begun
  stays `pending` after the update, and only fails (`the upload could not be read`) once a node has room for it: delete
  it and upload it again without waiting.
- **If you moved the customers' API with `--api` or `--api-tls`**, look at the drop-in of
  `torngat-controller-serve.service`: these two options belong to `torngat-controller-tenant.service` now. Write them in a
  drop-in there, as in [this example](install.md#the-api), **after the host image and just before the extension**, and
  take them out of the other right after the extension. Written earlier, they stop the customers' program of the version
  before, which does not know them: it is started again every 2 seconds, and the host image's trial boot is not marked
  good. Until they are out of the other, the serving program of this version refuses to start and says so in its log,
  and the nodes' connections of that controller are down.
- **If you moved the control endpoint with `--control`** and gave no `--api-tls`: the customers' API followed that address
  before, and is now on every IPv4 address of the controller. To keep it on one, give `--api-tls` in the drop-in and at the
  moment of the point above: after the host image and just before the extension.

**Then install the host image first, and the platform extension after it**: the other way round than
[usual](#updating-the-platform). One controller at a time, with [`torngatd host-update
stage`](#updating-a-nodes-operating-system), which keeps the node's data. Before you begin with the next one, check that
the five programs of this one are `active`, as [there](#updating-the-platform).

- **With the extension installed first, that controller is down** until it runs the new host image: a host image without the
  user `torngat-tenant` has no `torngat-platform` either, and the controller program
  [does not start without it](#the-operators-api-runs-in-a-program-of-its-own-breaking). Its instances run on; the other
  controllers go on while more than half of all of them are up. With a single controller, both APIs are down, and the
  host image cannot be staged any more, as `stage` asks a controller: see [Troubleshooting](troubleshooting.md).
- **Until the controller that leads has this platform extension, use the previous version's command-line client**: the
  new one asks the operators' API at port 8444, and a controller that is updated already sends it on to the one that
  leads, which does not have that port yet.
- **If `systemctl cat torngat-controller-schedule` finds no such unit on the node**, the new host image alone would wait at its
  first start for [the scheduling program](#the-scheduling-runs-in-a-program-of-its-own-breaking), which only the extension
  has. There, in this order: `torngatd host-update stage` of the new host image, without restarting the node; then the
  extension, with which that controller goes down; then `systemctl reboot` at once. It is back once the node has started.
- The host image makes the program's user, and that of [the operators' program](#the-operators-api-runs-in-a-program-of-its-own-breaking), `torngat-platform` (`getent passwd
  torngat-tenant torngat-platform` on the node shows both).
- A later host update's trial boot is marked good on a controller or a standby controller only when this program, too,
  has run for 30 seconds without restarting.

What else changes:

- It starts, stops and restarts with the controller program: do not enable or start it yourself. What the customers' API
  logs is in `journalctl -u torngat-controller-tenant`.
- While it does not run on the controller that leads, commands for organizations and projects fail and consoles close;
  nodes, instances, scheduling and the operators' API go on. No other controller takes the lead for it. After 30 seconds
  without it, `torngat node get` of that controller shows its role in `error`, `customers_api_not_running`, on every
  controller, leading or not ([what to do](nodes.md#a-controller-without-the-customers-api)). A script that reads
  `status.member_fault` can now find that value there.
- The certificate of the customers' API and its key (`tls/api.pem`, `tls/api.key`) are made anew in the program's own
  directory. The serving program removes the pair it had. A copy that someone took of the old key can answer as the
  customers' API until its certificate ends (at most a year).
- An open console ends at the update, as at every restart.
- Customers' instances, volumes, images and networks are made at most 50 a second, all customers together. The creates past
  that wait for their turn, at most 25 of one key, account or person in the line at once. One that waited 6 seconds is
  answered `503 UNAVAILABLE` with `Retry-After: 1`, and nothing was done.
- When a node's membership ends, and at `torngatd member reset`, its directory is emptied too.
- The platform extension of a release also has the formula program, `torngat-formulas.service`, as the user
  `torngat-formulas`, which this host image makes too. It checks and runs the formulas that customers write in custom
  constraints: without it none can be made or given another formula, and nothing that an organization has such a limit on (instances,
  volumes, images or networks) can be made or changed there (`503`). Deletes, stops, organizations without such limits and all else go on. The same program runs a
  second time as `torngat-formulas-conditions.service`, with a user of that name, for the conditions of roles and deny
  rules; while that one is away, who gets in or is held back by a role or a deny rule with a condition is answered
  `503`. Each takes about 10 MB of memory without work and at most 256 MiB. They start and stop with the controller program, and a later host update's trial boot
  waits for both to run. `systemctl cat torngat-formulas` says whether a node has it. `image/build.sh` now needs
  `--formulas PATH` too. After a change to one, the programs that run go on until `systemctl stop torngat-formulas
  torngat-formulas-conditions` or the next reboot.
- When a machine runs out of memory, the customers' program is the first of a controller's programs to be stopped and
  the controller program the last.
- To go back to the previous version, move the two options back to `torngat-controller-serve.service`. Uploads that are not
  `ready` are lost again.

## A request counts until its answer is read

- A request takes one of the [requests that the API serves at once](install.md#too-many-requests-at-once) until its answer
  was sent, not only until it was made. A script that sends many requests and reads the answers later can now be answered
  `429` with `Retry-After`: read each answer, or send fewer at a time.
- The API closes a connection whose client takes nothing of an answer for 30 seconds. One that nearly stops
  reading (less than about 10 KiB a second) is cut too. A program that starts to download a backup and pauses for longer
  has to start again.

## People and service accounts can use the customers' API

- People of an organization can [sign in](../user/sign-in.md) with their own account, once you have recorded their
  [identity provider](identity-providers.md) and given somebody a [role](cli.md#roles-and-access). A program can use the
  key of a service account on its connection, as an administrator does with theirs. Each may do what the roles given to
  them allow.
- **Roles, service accounts and keys that were recorded before count from this version on.** Before you update, look at
  what is there, and remove what you do not know:
  - the roles: `torngat access list --org ORG` for each organization, and `torngat access list --project ORG/PROJECT` for
    each project of it;
  - the service accounts: `torngat api GET /v1/orgs/ORG/serviceAccounts`, and the keys of each:
    `torngat api GET /v1/orgs/ORG/serviceAccounts/ACCOUNT/keys`.
- **Only on the customers' address for the network, port 8443.** On `127.0.0.1:8080`, and for the operators' API, an
  administrator's key is still the only way in.
- **The controllers must reach the identity providers**, at port 443 of public addresses, and resolve their names: a
  controller fetches a provider's signing keys itself. Where it cannot, a sign-in is answered `503`. A firewall in front of
  the controllers must let that out; nothing new comes in.
- **An `admin` who disables the identity provider that they signed in with is refused it** (`409 WOULD_LOCK_OUT`) until they add
  `--acknowledge-lock-out`: it locks them out too. A script with an administrator's key is not asked. While a controller of an earlier
  release leads, it disables without asking.
- While the record of one identity provider is [damaged](identity-providers.md#when-something-is-wrong), nobody of the organization is
  let in but its super admin. An `admin` who is signed in with another provider, or a service account that is `admin`, can still
  disable a provider.
- Update every controller before you tell people: one of an earlier release refuses a sign-in with `401`.

## Roles and deny rules can have a condition

- A role, and a deny rule, can be made with a [condition](../user/access.md#conditions-when-a-role-or-a-deny-rule-counts): a formula on
  the project's tags and on the time. None is made by itself, and what is stored counts as before.
- **Update every `torngat` client before customers use conditions.** One of an earlier release shows a deny rule with a condition as one
  that always refuses, and does not warn when the only `admin` left has a condition.
- **Update every controller before.** One of an earlier release refuses a request that has a condition with `400`.
- They need the formula program for conditions, `torngat-formulas-conditions.service`. While it is away none is made (`503`), and who one could let
  in or hold back is answered `503`. All others go on.
- The operators' API takes no condition: `400`.

## An organization that nobody administers

- **`torngat org recover` and `POST /v1/platform/organizations/{org}:recover` are gone** (breaking), with the permission
  `platform.organizations.recover`. To let somebody in, recover the super admin, `torngat org super-admin-code ORG --recover`: the customer uses the code and names the `admin`.
  An administrator's key gives nobody a role in a customer's organization any more. See
  [when nobody administers it](organizations.md#when-nobody-administers-it-any-more).
- **That needs the [web interface's sign-in page](install.md#browsers) and a passkey**, and under a suspension no `admin` is named before
  the resume. Change a runbook that has the old command.
- A role that was given by it stays, with `metadata.origin` `recovery`.
- `torngat provider disable` warns when the organization has no administrator left, or one.

## Two organizations can agree on their people

- An `admin` says whose people may come into their organization, and to which others its own may go: `torngat external-org set`,
  `/v1/orgs/{org}/externalOrganizations`. See [external organizations](../user/external-organizations.md).
- Once both say so, a person of one can go to the other with the session they have: `torngat org switch ORG`,
  `POST /v1/orgs/{org}/sessions:switch`.
- They may do there what a role allows that names them: `torngat access grant editor user:ORG:PROVIDER/ID`, in the API
  `organization` in the principal of a role binding. It gives them what it gives the organization's own people, `admin` too, but
  that they are never the last `admin`. A deny rule can name them too, or everybody who comes from an organization
  (`external:ORG`). A client that reads principals must look at `organization`: without it, somebody of another organization looks
  like one of its own.
- `GET /v1/orgs/{org}/whoami` says `"guest": true` to such a person, with their own organization in `organization`. For
  everybody else the answer is as before.
- A suspension of an organization also stops what its people change in others.
- `admin` has the permissions `iam.externalOrganizations.list`, `.get`, `.set` and `.delete`, and `auditor` the first two.

## A service account can act in other organizations

- An `admin` says in which other organizations a service account may act: `torngat service-account external-org allow`,
  `/v1/orgs/{org}/serviceAccounts/{account}/externalOrganizations`. Each gets a reference, for the administrator there. See
  [service accounts](../user/service-accounts.md#let-it-act-in-another-organization).
- The other organization's `admin` makes a service account of theirs trust that one, with the reference:
  `torngat service-account trust add`, `/v1/orgs/{org}/serviceAccounts/{account}/trusts/{other}/{trusted}`. See
  [trust another organization's](../user/service-accounts.md#trust-another-organizations-service-account).
- The program then asks for a session there with its key (`POST /v1/orgs/{org}/sessions:impersonate`), and uses
  the session with the key: see [use it in your program](../user/service-accounts.md#use-it-in-your-program). It lasts an hour. What it
  does there is recorded as done by the account there, for that service account. `whoami` there says so too, in `acting_for`.
- The addresses set on an account (`usable_from`) hold a service of another organization that acts as it too: it works only from
  addresses that both accounts have. Whoever sets them adds that service's.
- `torngat --key-file FILE service-account impersonate ORG/ACCOUNT --from ORG --external-id ID` does it from the command line, and keeps the session as `torngat org switch`
  of a person does.
- A request that comes with a key and with the token of a switch is now judged by both. Before, the token was ignored. A client that
  sends such a token beside a key by mistake is refused (`401`).
- `admin` has the new permissions `iam.serviceAccounts.allowExternal`, `iam.serviceAccounts.trust` and `iam.serviceAccounts.deleteTrust`.
  No service account has the second one, whatever its role: only a person makes a trust. The third can be in a role of your own. Whoever has `iam.serviceAccounts.get` reads what is said.
- The delete of a service account takes these with it.
- **Update all controllers before a service account is made to trust another one.** An earlier version cannot read such an account: it
  shows it as `unreadable`, and can neither disable it nor remove a key of it, though its keys go on working. Do not delete it for
  that: on an updated controller it is whole again.

## An organization can say who may get a role for a time

- An `admin` of an organization says who may ask for a role for a time, and who may approve it: `torngat access eligible add`,
  `list` and `remove`, `/v1/orgs/{org}/eligibilities`. Those people ask with
  `torngat access request create` (`/v1/orgs/{org}/accessRequests`), see the requests with `torngat access request list` and take one back with
  `torngat access request cancel`. The approvers answer with
  `torngat access request approve` or `deny`: the person then has the role until its time is over, or until `torngat access request revoke`.
  The role can be on the organization, a folder (`--folder`) or a project. An approver needs no role, and the operator's key does not
  approve. Who has a role for a time can give it to others, who keep it, and not to
  themself. See the [guide](../user/access.md#say-who-may-get-a-role-for-a-time).
- **You can ask an organization for access, for support**: `torngat support request`, `list`, `show`, `cancel` and `revoke`,
  `/v1/platform/organizations/{org}/accessRequests`. An `admin` there, or the super admin, approves it with
  `torngat access request approve`; then an administrator's key has `viewer` or `editor` on the customers' API, for a time.
  See [access for support](organizations.md#access-for-support). `admin` has the new permission
  `iam.accessRequests.approveSupport`.
- `torngat access request approve` shows the request that it approves, and approves nothing when it was changed at that moment (`409`). In the
  API `:approve` takes the request's `etag` for that; without one it approves the request as it is.
- Who may give no roles somewhere, by a deny rule about `iam.roleBindings.create`, makes none there either.
- `admin` has the permissions `iam.eligibilities.list`, `.get`, `.create` and `.delete`, and `auditor` the first two;
  the same for `iam.accessRequests.list`, `.get`, `.cancel` and `.revoke`. Nobody needs a permission to ask, or to see and end what they asked for. A role of an
  organization's own has them only when somebody adds them.
- The answers about role bindings have a new field, `metadata.request`, and `metadata.origin` a new word, `approval`: for those that an
  approval made. They end by themselves, and `torngat access list` says when.

## An organization begins with its super admin

- **No identity provider is recorded in an organization before its super admin opens**: `torngat provider create`
  is refused (`400`) until then, and says what to do. A program that makes organizations and their
  providers makes the code first, and waits until the customer used it: see [its first administrator](organizations.md#its-first-administrator).
- **Write the names of the web interface before your first customer** ([Browsers](install.md#browsers)): the passkey of the
  account is made on its pages and nowhere else, so without them no organization can record an identity provider.
- `torngat org super-admin-code` makes the code with which somebody of an empty organization enrols a passkey, and
  `torngat org super-admin` shows the account to the organization's own people. `torngat org super-admin-status`, new, tells the
  platform's operator whether it opens, by how many passkeys and since when, and whether a code waits. It is for `platform.admin`
  (permission `platform.organizations.getSuperAdmin`), not `platform.viewer`.
  See [its super admin](organizations.md#its-super-admin). The pages
  where a code is used are in the web interface (next).
- **The first code is for an empty organization**: one with a provider, a role, a project, a service account or an agreement about
  [external organizations](../user/external-organizations.md) is not. A code that you handed out before does not work
  while one of these is there.
- With `--recover` it ends every passkey of the account at once, takes an administrator's key, and writes a warning with
  `event=operator_recovery` in the log. It also makes the account for an organization that is in use and has none.
- `torngat login --super-admin --organization ORG --sign-in URL` signs the command-line client in with a passkey of the account, for an hour, with
  everything that `admin` can do ([how](../user/sign-in.md#the-super-admin)). It needs the web interface, and a controller and pages of
  this version. The session's file is beside the person's own. Without `--session`, commands use the person's.
- While the account opens, the last `admin` of the organization can be taken away, and everybody have the role only for a time
  ([how](../user/access.md#without-an-admin-for-good)). Without an account that opens it is refused as before.
  `torngat access revoke` of your own last `admin` asks for the organization's name: give `--confirm` in a script.
- The account can have up to four passkeys. It adds one itself on those pages; `torngat org remove-super-admin-passkey` takes one away.
- **Before the first code, be sure of the name in `SIGN_IN`** ([Browsers](install.md#browsers)): the passkeys are bound to it for ever.

## Each organization has a quota

- **From this version, an organization can only have so much**: 20 instances, 40 vCPUs, 100 GiB of memory, 40 volumes, 2 TiB of
  storage, 20 images, 20 networks and 10 projects, until you say otherwise. An organization that has more already
  keeps it, but makes nothing more of it.
- `torngat quota list` shows what each one holds and may, `torngat quota set ORG` changes its limits, and `torngat quota defaults set`
  those of all that have none of their own. See [quotas](organizations.md#quotas).
- What passes a limit is refused with `403`, reason `QUOTA_EXCEEDED`.
- New permissions: `platform.quotas.list` and `platform.quotas.get`, which `platform.viewer` and `platform.admin` have, and
  `platform.quotas.update`, `platform.quotaSettings.get` and `platform.quotaSettings.update`, which `platform.admin` has.
- An organization's own people read its quota with `torngat org quota get ORG`, and what a project holds with `torngat project quota get ORG/PROJECT`.
  The roles `viewer`, `editor`, `admin` and `auditor` have the new permissions for it, `tenancy.organizationQuotas.get` and
  `tenancy.projectQuotas.get`. Custom roles do not, until an administrator of the organization adds them.
- An organization limits its own projects with `torngat project quota set ORG/PROJECT`. The role `admin` on the organization has the
  new permission for it, `tenancy.projectQuotas.update`. No project has such a limit until one is set.

## The web interface has its first pages

- The platform extension has the pages of the sign-in and of the application, which `torngat-web.service` gives browsers on port 443. **Nothing
  changes until you write its [names](install.md#browsers)**: without them the program stays inactive.
- People sign in there with their company account, once their organization's administrator
  [set it up](identity-providers.md#for-the-web-interface).
- An organization's super admin gets its passkeys there and signs in. Whoever is signed in sees who they are and until when, and can
  sign out. Nothing else can be done there yet.
- `image/build.sh` needs `--pages TAR` for a release too; a `--dev` image is built without the pages when it is not given.

## The permissions on identity providers have other names (breaking)

`iam.providers.list`, `get`, `create`, `update` and `delete` are now `iam.identityProviders.list`, `get`, `create`,
`update` and `delete`, as the path says. An earlier name is refused in a request, and nothing that is stored is changed.

- **Before the update, look for deny rules with an earlier name**, in every organization: `torngat deny-rule list --org ORG`,
  then `torngat deny-rule show ORG/NAME`. After the update such a rule cannot be read, and **nobody in that organization can
  do anything until it is deleted** (`503`, `DENY_RULES_UNREADABLE`), but list and delete rules. So before the update:
  1. Make a second rule under another name, for the same people and place, with all the other permissions of the old one.
  2. To go on refusing the create, update and delete of identity providers, give that rule `--changes` too. It stops **every**
     change there, not only those of identity providers.
  3. **A denial of `list` or `get` of the identity providers cannot be kept across the update**: no other rule says it. Until
     step 5, people whose role allows it can read them.
  4. Delete the old rule.
  5. After all controllers are updated, make the rule with the new names, and delete the second one.

  A rule that names none of the five permissions is not affected.
- **An organization's own role with an earlier name** goes on without that permission: only `iam.providers.list` and
  `iam.providers.get` could be in one. The role no longer shows it. After the update, add the new name to it:
  `torngat role update ORG/ROLE --add iam.identityProviders.list,iam.identityProviders.get`.
- The predefined roles hold the new names, so nothing changes for who has them.
- In the API's description the `operationId` of these calls has the new name too. A client made from it is made again.

## The operators' API has its own port, name and certificate (breaking)

**Update all controllers together, and `torngat` on every machine that uses it, at the same time.** Do not update one
controller at a time to this version: until all have it, a command can fail or be answered `404`, depending on which
controller leads. Instances and nodes are not affected.

- What runs the platform (`/v1/platform/...`: nodes, members, settings, administrator keys, join tokens, pools, volume types,
  organizations, backups) is answered on port 8444 of each controller, on its peer address, and on `127.0.0.1:8081` on the
  controller itself. Ports 8443 and 8080 answer `404` to it. What is in an organization (`/v1/orgs/...`) stays on 8443
  and 8080. See [the API](install.md#the-api).
- **Let the machines you administer from reach port 8444** of every controller and standby, in your firewall.
- The operators' API proves the name `platform.torngat`, with a certificate and a key of its own
  (`tls/platform-api.pem`, `tls/platform-api.key`), which each controller makes at its first start with this version.
- `torngat` finds the operators' API by itself: each host of `--api` at port 8444, or 8081 for a loopback address. If it is
  elsewhere, give `--platform-api` (`TORNGAT_PLATFORM_API`). An SSH tunnel needs both ports:
  `ssh -N -L 8080:127.0.0.1:8080 -L 8081:127.0.0.1:8081 root@<controller>`.
- **Your own scripts** (`curl` and others) that call `/v1/platform/...`: change the port to 8444 (or 8081) and the name to
  `platform.torngat`, as in [this example](nodes.md#add-a-node).
- A standby answers the operators' API only: nothing listens on its ports 8443 and 8080 any more. Under a controller
  of the earlier version it answers no API. Its old certificate for `api.torngat` (`tls/api.pem`, `tls/api.key`) is not used
  any more: the serving program removes both files, and the certificate stays valid for up to 30 days.
- Both APIs answer on one address by default. With one controller, you can move the customers' to another network with
  `--api-tls`. With several, do not: the others send customers to the
  leader's peer address, port 8443.

## A change sends only what changes (breaking)

A `PATCH` of any object with a `spec` is now a JSON merge patch: what it names changes, the rest stays. Before, it
replaced the whole `spec` and all the labels. (An organization's own role has no `spec`: its `PATCH` names `title`,
`description` and `permissions` directly.) See [Changing an object](../user/README.md#changing-an-object).

A program that reads an object and sends its whole `spec` back works as before, with these differences:

- **A field left out is no longer cleared, nor put back to its default.** To clear one, send `null`; to turn one off
  (`delete_protection`, a pool's `unschedulable`), send `false`; for a node's placement, send
  `eligible`; a volume type's limits are [removed one by one](storage.md#disk-limits).
- **A label left out is no longer removed**: send it as `null`, or `"labels": null` for all of them. `"labels": {}`
  changes nothing.
- **A body whose `metadata` or `status` is not what the object has now is refused** (`400`), and the answer names the
  field; before, they were ignored, so a label changed in `metadata` was lost without a word. The same values as read are
  still ignored. Send `spec`, `labels` and `etag` only: the platform changes the rest at any time, so that an object sent
  back whole can be refused while it starts or is busy. For the node of the controller that leads, leave `status` out:
  what it says of the scheduler is known to that controller only, so the node read there can be refused by another one.
- An unknown field is refused at every depth of the `spec`, not only at its top. For an instance it was never refused.
  A name sent twice in one object is refused too.
- Without an `etag`, a change made by someone else at the same moment no longer refuses yours with `409`: changes of
  different fields are both made, and of the same field or list the last one holds. For the roles of a node, the later
  one is refused (`409`): read the node again.
- For a node, a body with the roles only keeps the target host version, the placement and `peer_address`; before, it was
  refused where the node had one of the first two, and cleared the last. `"host_version": null` clears the target. An
  empty `role_placement` changes nothing.

**Update every controller before you use the `torngat` of this version.** It sends only what changes, and an earlier
controller takes that for the whole `spec`: `torngat org update --display-name` then empties the description, and
`torngat node set-roles` drops the node's `peer_address`; other commands, `provider disable` among them, are refused.
Going back to the previous version: go back to its `torngat` too.

An earlier `torngat` with this version does not remove labels with `node set-labels`, nor reopen a node with
`node eligible`: its command answers as if it had.

## A create takes only what you can set (breaking)

The create of an object takes its `labels` and its `spec`, and nothing else: any other field, anywhere in the body, is
now refused (`400`), as a change refuses it, and so is a name sent twice in one object. (An organization's own role
has no `spec`: its create names `title`, `description` and `permissions` directly.) Before:

- `metadata`, `status`, `etag` and `uid`, which the platform sets, were ignored: remove them. **To make an object from one
  you read, send its `spec`, and its `metadata.labels` as `labels`.**
- A misspelt field below the top of the `spec`, any misspelt field of an instance, and a misspelt `labels` were ignored,
  so that a misspelt `keep` of a boot disk was lost without a word.

After a `400` on a create sent again with its `request_id` across this update, read the object: the first attempt may
have made it.

## A query takes only what the request has (breaking)

A parameter of the query that the request does not take, or one sent twice, is now refused (`400`), at every address; the
message names it. Before, one that was not known was ignored: a create with a misspelt `request_id`, or of an object
whose create takes none, was made, and was not safe to send again. Only the creates of an instance, a volume and an
organization take a `request_id`.

Every request may still have `consistency` and `min_revision`; the list of role removals and the removal of an administrator
key refused them, and take them now.

## Image imports see none of the node's sockets in `/run`

`qemu-img`, which reads the images that customers bring, has no network, but the socket of the node's
name resolver, in `/run`, was still in its reach: an image that took it over could have sent data out. Its unit now has an
empty `/run`.

There is nothing to do. An import or a copy that runs during the update keeps its old unit until it ends. The units of
instances had an empty `/run` already and are not changed: no instance needs a restart for this. In general an instance that
runs keeps the unit it was started with until its next start.

## An organization of your own

Every cluster has the organization `system`, for the operators' own machines. A cluster that exists gets it, empty, a few
seconds after the update. It cannot be deleted. It is on the operators' API only (port 8444): `torngat` goes there by
itself, and the customers' API answers as if there were no such organization. A program that reads the list of organizations sees one more: leave it out of
what you bill. See [Your own workloads](organizations.md#your-own-workloads).

## An image's address names its host in one way

An image whose `source.url` has an IPv4 address in another form than `a.b.c.d` (`https://3221225991/x`, `https://0xc0.0.2.7/x`),
or a host name with more than one dot at its end, is refused. None could be downloaded before either, as no certificate is
for such a name. An image that was made with one is still shown and can be deleted, and is not changed any more: delete it
and make it again.

## Instances with claims are refused

`claims` in the spec of an instance is refused, at a create and at a change: `claims are not available yet`. It was
accepted before and did nothing. An instance that was stored with claims keeps running, but no change of its spec is
taken while they are in it: `torngat instance stop` and `start` fail too. Remove the claims first, with a `PATCH` of the
API that sends `{"spec": {"claims": []}}`. It can be deleted as it is.

## `torngat volume delete`, `torngat instance delete` and `torngat image delete` need `--project` (breaking)

- A delete that loses data wants the project typed: `torngat volume delete`, `torngat instance delete` and
  `torngat image delete` no longer take it from `TORNGAT_PROJECT`. Give
  `--project ORG/PROJECT`, also for an instance whose boot disk stays (`keep`). Without it, nothing is sent and the exit code
  is 2. Change the scripts that set only the variable. `torngat image --platform delete` is as before: a platform image is in no project.
- The other deletes in the project of `TORNGAT_PROJECT` work as before, and first print on standard error what goes, with
  its organization and project. With `--project` nothing more is printed.

## Projects and organizations can be deleted

- `torngat project delete ORG/PROJECT` and `torngat org delete ORG`, and `DELETE` in the API, delete a project or an
  organization in which there is nothing any more; otherwise they are refused and say what is left. See
  [Delete](organizations.md#delete).
- The name of a deleted project can be used again; the name of a deleted organization never:
  `torngat org delete` asks you to type it, or takes it with `--confirm`.
- What the platform kept of the creates made in a project (request ids with what was sent) and its operations go with
  the project, and an organization's identity providers with it. Backups made before still hold them.
- The key of a deleted project, which protects the keys of its disks, is no longer given out, and none is made for that
  project again; the controller log says `project key destroyed`. Backups made before still hold it. A project is only
  deleted once the keys of all its volumes are destroyed; otherwise the delete is refused, and the project is as it was.
  One project's delete is finished at a time: another one can be answered `409 ABORTED`, send it again.
- In a project or an organization that is `deleting`, also one left so by a delete that was cut short, nothing can be
  created or changed any more, also with an administrator key: `400 FAILED_PRECONDITION`. What is in a project can still
  be deleted. Send the delete again: it ends, or makes the object active again, and then the change goes through.
- The create of a volume sent again after the volume was deleted always answers `404 NOT_FOUND`. Before, it could make the
  volume again, empty and never usable, if the first create had been cut short.

## The disks of projects are lost at this update (breaking)

**Before the update, copy off the data of every volume in a project, or delete the volume. After it, no volume made in a
project by an earlier version can be opened again, and nothing brings its data back**: not making the organization and
the project, not a restore of an earlier backup on this version. This is every boot disk, every other disk and every
image that belongs to a project. The platform's own images are not touched.

1. Copy what you need from inside the instances to a place outside the cluster, and check the copy.
2. Stop the instances of every project, then delete them, their volumes and the projects' images. What you leave
   can still be deleted after the update, but not read.
3. Update all controllers. Make no volume, image or instance before the last one is updated: a disk that a controller
   of the earlier version gives its key to meanwhile is lost too.
4. Make the organizations and projects (next section), then the images, volumes and instances again, and copy the data
   back.

What you see on a disk that was left: an instance that still runs goes on until its node must open the disk again (a
stop, a restart of the node), so copy its data while it runs. Then it does not start, and the volume's message says
`key refused: the key that wraps this disk's key is not there: the disk was made before project keys went by uid, or its
project's key record is gone. This version cannot open it.` While nobody made the project, it says `key refused: the
volume's project is not found`. Delete the instance and the volume.

Why: the key that protects a project's disks now belongs to the project itself (its `uid`) and no longer to its name, so
a project made later under the same name never gets the key of an earlier one. Keys made under a name are not converted.

## A node goes on with an upload it could not read whole

- A node that reads an uploaded image from its controller and is cut off, or finds the controller busy or restarting, now
  asks for the rest instead of failing the image, or for all of it when it had to connect to its controller again. The
  image fails after 30 minutes on one connection to the controller without a new byte, or a day in all; its message names
  the last cause. Nothing is to be done at the update.

## Uploads leave the controller's disk room

- Uploads of images now leave a fifth of a controller's disk free, at least 5 GiB and at most 50, and one organization takes at
  most half of what is above that, less when others upload too. **On a small disk an image that could be uploaded before may
  be too large now**: see [how much room an upload needs](storage.md#room-for-uploads), and give a larger one by its URL.
- **Before you update, let uploads finish and their images be imported**: a finished upload of the version before cannot be
  read any more. Its import fails; delete the image and upload it again. Do the same if `upload:finish` was cut off by the
  update and fails when it is sent again. Parts of an unfinished one stay good.
- An upload needs its size on the controller's disk once, no longer twice while it is finished. An organization finishes one
  upload at a time, and all together 4 on one controller.
- An organization sends at most 4 parts at once, of 32 in all, and has at most 16 console sessions and 4 reads of a console
  output at once, of the 64 and 16 that all customers have together.
- What is refused is answered `429` with a reason: [what each means](troubleshooting.md#uploads-are-refused).

## A limit on console sessions of a node

- A node takes at most 16 console sessions at once, 8 of them of one project. One more is refused with `409 ABORTED`:
  close one, or try again later. Before, only the 8 sessions of one instance were counted, and enough of them on several
  instances made the node look offline.

## Nodes wait to be told what is suspended before they start instances

- You can now suspend an organization or a project, with `torngat suspension`: its instances stop on every node, and
  start again when the suspension ends, and its people can read but not change
  ([Suspend a customer](organizations.md#suspend-a-customer)). Suspend nothing before every controller and node is updated: an
  older node keeps running what is suspended, and an older controller lets it be changed.
- A suspension can allow deletes (`--deletes allowed`, `torngat suspension change`). Use that only once every controller is updated:
  an older one cannot read such a suspension, and refuses deletes under it.
- A suspension can refuse the changes alone and let the instances run (`--level changes`). Use that only once every controller is
  updated: an older one cannot read such a suspension, and stops the instances. Before you go back to an older version, resume
  these suspensions or set them to `stopped`.
- **Update the controllers first, then the nodes.** The controller now tells each node what is suspended, also when
  nothing is. A node of this version starts no instance until it was told once since its agent started. Under a
  controller of the previous version it is told nothing: what runs keeps running, but an instance that stops, or is new
  there, waits with `waiting for the platform's controllers`, and the node's log says `this controller does not say what
  is suspended: update the controllers`. It starts within seconds once an updated controller leads.
- **A node that is a controller and also has `compute`** gets both at once, so it waits in the same way until an updated
  controller leads. Update one such node; when it is back, restart `torngat-controller` on the one that leads
  (`torngat member list` shows it), and again as long as one that is not updated leads. Then update the others.
- Leave `torngat streams` at `leader` until every controller is updated.
- **Going back to the previous version: the nodes first, then the controllers.** Where a node is both, the controller
  that leads goes back last. A node left at this version under controllers of the previous one keeps the last suspensions it
  was told, and hears no resume, until its agent starts again; then it starts nothing.

## Projects no longer show the node (breaking)

What the API answers under `/v1/orgs/` holds only what a project's users may read. These fields are gone from the answers
of its reads, lists, creates and changes:

| Object | No longer shown |
|---|---|
| all | `metadata.cell` |
| instance | `status.node`, `status.node_uid`, `status.runtime` |
| volume | `status.pool`, `status.granted_bytes`, `status.formatted`, `status.format_started`, `status.open`, `status.fill.volume`, `status.fill.size_bytes` |
| image | `status.node`, `status.node_uid` |

- The operator's lists of [the next entry](#where-every-projects-instances-volumes-and-images-are) show them, but for
  `status.format_started`, `status.fill.volume` and `status.fill.size_bytes`, which are shown nowhere any more.
- `status.message` and the error of an operation are still shown as the platform wrote them, and can hold the words of a
  node: a device, a path or the name of a pool.
- `torngat instance list` has no `NODE` column any more: use `torngat placement instances`.
- A script that reads one of these fields from a path under `/v1/orgs/` finds nothing there and gets no error: change it
  before the update. What a script sends does not change.
- The version of the client before this one shows `-` for the node.
- `metadata.etag` is still shown, and holds the cluster's id and a number that grows with each write of the platform.

## Where every project's instances, volumes and images are

- The operator reads it with `GET /v1/platform/placement/instances`, `.../volumes` and `.../images`, or
  [`torngat placement`](cli.md#where-instances-volumes-and-images-are): for every project the cell, the node, the runtime,
  the pool, `granted_bytes`, `formatted` and `open`. Only the platform's administrator may.

## Customers read the platform's images, volume types and networks in a catalog

- `GET /v1/orgs/{org}/catalog/images`, `.../volumeTypes` and `.../networks`, and `torngat catalog`, show every customer
  what they can use: see [the client](cli.md#what-the-platform-offers). Give your customers these paths instead of
  `/v1/platform/...`, which stay the operator's.
- The descriptions of your platform images and volume types, and the types' limits, are read there by every customer: look
  through them before this update.

## A limit on API requests at once

- A controller serves at most 320 API requests at once, and at most 128 of one administrator key from the network. One
  more is answered `429 RESOURCE_EXHAUSTED` with `Retry-After: 1`; nothing was done, send it again. Before, there was no
  limit.
- 32 of the 320 are kept for the controller's own loopback listener, so a busy script cannot keep you out. See
  [Too many requests at once](install.md#too-many-requests-at-once).
- `torngat` now waits and tries once more when every controller answered such a `429`.
- A request must send its data within 30 seconds; a part of an image may take longer, but not stop for 30 seconds.
  Otherwise it is ended with `408 DEADLINE_EXCEEDED`, and nothing was done. Before, there was no limit.
- The create of a volume without a `request_id`, an image, a network, a provider network or a volume type now goes on to
  its end when its client goes away, as that of an instance already did: it may be made, and it counts among the
  requests at once until then.
- **Scripts that send more than 128 requests at once with one key** must send fewer, or try again after a `429`.

## A volume type that an instance waits for is not deleted

- Deleting a volume type is refused with `400 FAILED_PRECONDITION` while an instance names it for its boot disk, also one
  whose volume is not made yet because its image is still being imported. The message names one such instance. Before, the
  type could be deleted then, and the instance stayed without a boot disk.
- An instance, a volume or an image created while its volume type is being deleted is either found by the delete, which is
  then refused, or refused itself. If creates answer `volume type ... is being deleted` and that does not end, the delete
  was cut short: [send it again](storage.md#pools-and-volume-types). `torngat volume-type list` shows such a type as
  `deleting`. A create sent again with its `request_id` still answers what the first one made.
- A create can answer `409 ABORTED` with `the volume type kept changing: retry` when its volume type is changed again and
  again meanwhile. Nothing was made.
- Creating something in a project that does not exist, with a volume type that does not exist either, now answers
  `404 NOT_FOUND` for the project; before, `400 INVALID_ARGUMENT` for the type.
- Update all controllers before you delete a volume type: a controller of the earlier version does not look at this.

## Nothing is created in a project that does not exist (breaking)

- Listing the instances, volumes, images or networks of a project that does not exist answers `404 NOT_FOUND`, naming
  the project; before, the list was empty. One object of it can still be read and deleted by its name. **Before the
  update, list what is in every `ORG/PROJECT` you use, and note the names**: above all under an `ORG` named `default`,
  `platform` or `torngat`, whose projects can never be made, so that what is in them is not listed again.
- Creating an instance, a volume, an image or a network in a project that nobody made is refused with `404 NOT_FOUND`,
  naming the project. **Make the organization and the project of every `ORG/PROJECT` you use**, with the same names, right
  after the update: see [After an update](organizations.md#after-an-update). What is already in them can be read by its name, changed,
  stopped and deleted before that too, but [its disks cannot be opened
  again](#the-disks-of-projects-are-lost-at-this-update-breaking).
- Under an `ORG` named `default`, `platform` or `torngat` nothing can be created any more: these names are
  reserved, so the organization cannot be made. `system` is [your own organization](#an-organization-of-your-own): it is
  made for you, and you make only its projects.
- Scripts that create something in a new project make the organization and the project first (`torngat org create`,
  `torngat project create`); both answer `409 ALREADY_EXISTS` when they are there already.
- A create that is refused no longer uses its `request_id`: it can be sent again with the same id, also corrected. A
  create cut short (a controller that stops) made everything or nothing, and is sent again with the same id; before, an
  instance's could answer `503` for ever.
- **Do not send a create again across this update with the `request_id` it had before.** The earlier version did not
  record which project an id was used in, so the id counts as not used: if what the first create made was deleted since,
  it is made again. If it is still there, the answer is `409 ALREADY_EXISTS`.
- The `request_id` of an instance's create sent again with another `spec` or other labels is refused with
  `400 INVALID_ARGUMENT`, as a volume's was; before, it answered the first create's operation.
- A change of an instance, a volume, an image or a network that meets another object made meanwhile under the same name
  is refused with `409 ABORTED`; before, it could be made on the new one if that had the same `spec` and labels.
- The operations of creates and deletes say the uid of their project (`project_uid`).

## `torngat member list` waits before it advises on keys not reported

- While a node becomes a controller, `torngat member list` advised to take the role `controller` away and give it
  again while the promotion was still going. It now says that the promotion is under way and that nothing has to be
  done, and gives that advice only once 3 minutes have passed since the keys were sent. The time is compared with the
  clock of the machine where `torngat` runs. Only `torngat` changes.

## Operations are kept with their project (breaking)

- An operation now says its own name (`name`), when it began and ended (`create_time`, `end_time`), and the
  `request_id` of the create that made it, if it had one. Its address was `/v1/operations/{id}` then; a later
  change [moved it under the project](#an-operation-is-read-under-its-project-breaking).
- No migration: an operation recorded before the update can no longer be read (`404`). Its record stays in the store,
  unused. An instance that was being created or deleted during the update still finishes. Until then, a second
  delete of an instance already `deleting` answers `404` for its operation; the first delete goes on.
- Update all controllers together: a controller of the earlier version does not find the new operations, nor this one
  the earlier ones.
- Deleting an instance records its operation, and cancels a create still in progress, in the same write as the delete
  itself. A delete that is refused changes nothing: the create goes on.
- An instance on a node is removed and its delete's operation is done in the same write. If that operation's stored
  record cannot be read, the delete now ends all the same; before, the instance stayed `deleting`.

## A request whose permission cannot be checked is refused

- Before it serves a request, the API reads the state of the organization and the project in its path. When it cannot,
  it answers `503 UNAVAILABLE` with `Retry-After`, "the permission this request needs cannot be checked now: retry", and
  nothing was done. See [Troubleshooting](troubleshooting.md) for the causes.
- So reading or deleting one instance, volume, image or network by its name is refused too while what the cluster keeps
  of its project or organization cannot be read. Before, only a create, a list of projects and the like were.
- A controller that does not lead asks the leader how far the store has gone before it sends such a request on to it. When
  it gets no answer it answers this `503` in place of the redirect; the client tries its next address.

## Backups are saved with `torngat backup save` (breaking)

- **A backup file made with `torngat api GET /v1/platform/backup > file` is damaged and does not restore**, although
  the command ended without an error. Make a new backup now, with
  [`torngat backup save`](backup.md#back-up), and delete the damaged file. A backup made with `curl` is not concerned.
- `torngat api` refuses an answer that is not text: a backup, and console output. It prints nothing and fails. Use
  `torngat backup save` and `torngat instance console`.
- `torngat backup save` needs controllers of this release: an earlier one sends no SHA-256 with the backup, and the
  command refuses it.

## Organizations and projects can be made

- `torngat org` and `torngat project` create, list, show and change organizations and projects
  ([Organizations and projects](organizations.md)). A program can send the create of an organization again safely, with a
  request id.
- **Make the organization and the project of every `ORG/PROJECT` you already use**, with the same names: what is in them
  stays as it is (but for [its disks](#the-disks-of-projects-are-lost-at-this-update-breaking)), and nothing more is
  created in them before.
- **An `ORG` named `default`, `platform` or `torngat` cannot be made**: these names are reserved. If you use one, move to
  another name. `system` is made for you, as [your own organization](#an-organization-of-your-own). See [After an update](organizations.md#after-an-update).
- Nothing can be deleted yet, and there are no folders yet.

## An organization's identity providers can be recorded

- `torngat provider` records the OpenID Connect providers of an organization ([Identity providers](identity-providers.md)),
  and so does the API, at `/v1/orgs/{org}/identityProviders`.
  Its people then [sign in](#people-and-service-accounts-can-use-the-customers-api).
- An answer `429 RESOURCE_EXHAUSTED` with `Retry-After` can now also mean that a change was made too soon after the last
  one: an organization records or deletes one provider a minute, and a provider's keys are thrown away at most once a minute, except by a change that leaves the provider disabled.
- `tokens_not_before`, which signs everybody out, can be set to at most 120 seconds after the controller's time: a later
  one is refused with `400`, as nobody could sign in until then. A minute ahead covers a provider whose clock is fast.
  If the controller's clock is more than two minutes behind yours, your "now" is refused too: in an emergency, disable
  the provider first, which is never refused for this.
- A provider is stopped with `POST .../identityProviders/{name}:disable` and started again with `:enable`, which must
  carry the `metadata.etag` you read; `torngat provider disable` and `enable` use them. **A `PATCH` that changes `disabled`
  is refused** (`400`): change scripts that sent one. So is any change of the `spec` without the etag, also while the
  provider is disabled. Update all controllers before you use the new `torngat`: it cannot stop a provider on an older
  controller.
- The platform can have identity providers of its own, for operators: `torngat provider` with `--platform`, and
  `/v1/platform/identityProviders`. Nobody can sign in with those yet. A cluster that is
  updated has nothing to do for them.
- `GET /v1/orgs/{org}/whoami` is new: it answers the name of the administrator key that a request is made with.
- `POST /v1/orgs/{org}/sessions` is new: it gives people who sign in a session, and
  `GET` and `DELETE /v1/orgs/{org}/sessions/current` show and end it. They refuse an administrator key (`400`), which has no session and needs none.
- **An open console session now ends, within about a minute, when the administrator key it was opened with is removed**
  (`torngat admin-key`). Before, it ran on until it closed. The close code is 1008, and the text says why.

## A sign-in on the command line lasts as long as the organization says (breaking)

- A session of the command line ends 8 hours after its sign-in, as the provider's token dates it, however often it is renewed. Before, it went on for as long as
  the identity provider renewed it. An organization can have another time, from 15 minutes to 24 hours: `cli_session_seconds`, beside
  `web_session_seconds`, which counts in the same way now. It is for the sign-ins after the change.
- Between those two moments it works while the provider vouches for the person: it is renewed, and is the same session, with the groups that
  the provider names then. **Somebody whom you remove at the provider still loses it when their last token ends**, as before.
  A console that is open closes at the end that the session had when it was opened, also when the session was renewed since.
- **A program of your own that calls `POST /v1/orgs/{org}/sessions` needs a change**: it asks the provider with a `nonce`
  made of a secret, and sends that `secret` with the token. A provider's token alone, or one that a refresh gave, makes no session.
  A session is renewed at the same address with `"grant": "renewal"`.
- **Update `torngat` with the controllers, and sign in again once**: the client of before cannot sign in to these, and the session's file has a new
  format (3). `torngat login` and `torngat whoami` say until when the session is renewed.
- `torngat org update --cli-session SECONDS|unset` sets the length, as `--web-session` does for the web interface.

## Sessions for a web interface

- The API can keep a person signed in in a browser, with a cookie, for the web interface. **Nothing changes until you
  write the names of the web interface in `/etc/torngat/names`** ([Browsers](install.md#browsers)).
- Browsers get a listener of their own, on port 8446 (`--api-browsers`), with a certificate of yours, on the controller that leads
  alone. Port 8443 takes no cookie and nothing from a web page.
- A controller has one program more, the web program (`torngat-web.service`, as the user `torngat-web`), which gives out the
  pages on port 443. It stays inactive until the names are written. Its user comes with the host image of this
  release: with an older one it cannot start (`217/USER`), and nothing else is affected.
- In a browser that can (Chrome), a session is tied to that browser, and a copy of its cookie is refused elsewhere: a person's, also at
  another organization, and the super admin's ([Browsers](install.md#browsers)). Sessions that were begun before the update go on as
  they are. If you go back to the version before, the people who signed in in a browser since then sign in again.
- `--web-origin` and `--sign-in-origin` are gone (breaking, if you set them): take them out of your drop-in of
  `torngat-controller-tenant.service`, or it does not start, and write the names in the file.
- An identity provider has a new setting, the client id that the web interface signs people in with:
  `torngat provider update ORG/PROVIDER --web-client-id ID` ([for the web interface](identity-providers.md#for-the-web-interface)), and
  the return address to register at the provider. Update all controllers before you set it: an older one
  goes on without it, and removes it at the next change of the provider.
- An identity provider can hold the secret of that client, for a provider that wants one: `torngat provider web-secret set`
  ([the secret of a web client](identity-providers.md#the-secret-of-a-web-client)). With one, the platform finishes a sign-in in a browser itself, so
  people of Google and others like it can sign in there. Update all controllers
  before you set one, and the pages with them (they come with the host image).
- An organization has a new setting, how long such a session lasts: `torngat org update ORG --web-session SECONDS`
  ([organizations](organizations.md#how-long-a-session-lasts)). Update all controllers before you set it: an older
  one can remove it at the next change of the organization.

## The command-line client can keep a person's sign-in

- `torngat --session NAME`, `torngat whoami` and `torngat logout` use a sign-in kept in `~/.config/torngat/sessions`
  ([Signing in](../user/sign-in.md)). `torngat login` signs a person in, in a browser, at their
  organization's identity provider.
  The client hands the provider's token in once, for a session of the platform's own, and `torngat logout` ends that session.
- `torngat provider login-file` writes a file that people sign in with (`torngat login --file`), in place of typing the
  addresses ([For the command-line client](identity-providers.md#for-the-command-line-client)).
- Nothing changes for the administrator's key: where there is a key file, it is used unless a session is
  named. Of `--key-file` and `TORNGAT_SESSION`, the option is used.

## Constraints

- `torngat org constraints set` and `PUT /v1/orgs/{org}/constraints` constrain the size of instances and volumes, where images of
  projects come from, and networks with external addresses ([Constraints](organizations.md#constraints)). There are none until
  somebody sets them, and what exists then stays as it is.
- A create or a change over a constraint answers `400` with the new status `CONSTRAINT_VIOLATED`. The constraints hold for the
  administrator's key too.
- An organization's `admin` can add constraints with a formula of its own, with `torngat custom-constraint` or at
  `/v1/orgs/{org}/constraints/custom` ([Custom constraints](../user/projects.md#custom-constraints)). **Those that were saved with an earlier build held nothing
  back; from this one on they refuse**: list them after the update (`torngat custom-constraint list --org ORG`) and delete those that were a trial. A formula that cannot be
  answered for a request refuses it with the new status `CONSTRAINT_FAILED`.
- After an update with another version of the formula program, each create and change that such a constraint is on asks the program
  twice, as the constraints were checked by the version before. Nothing is refused for that, but the program is full sooner. It
  ends for an organization once the formula of each of its constraints is written anew: an `admin` changes it in any way that
  means the same, a space inside the formula say (one at the end of
  a formula file is not sent).

## Roles can be given on organizations and projects

- The API gives a user or a group of an organization's identity provider a role, on the organization or on one project:
  `POST` to `/v1/orgs/{org}/roleBindings` or `/v1/orgs/{org}/projects/{project}/roleBindings`. `GET` lists what was given,
  `DELETE` with the id takes it away, from the next request on. The roles are `viewer`, `editor`, `auditor` and `admin`,
  and on an organization `service-account-key-admin`, for the keys of its service accounts alone.
- `torngat access grant`, `list` and `revoke` do the same ([Roles and access](cli.md#roles-and-access)). `torngat role list`
  and `GET /v1/roles` list the roles, and `GET /v1/roles/{role}` all that one allows, to every caller that is let in. The two `platform.` roles there are for
  those who run the platform, and cannot be given yet.
- `GET /v1/orgs/{org}/projects/{project}/policy` lists the role bindings of a project and those of its organization, and
  `GET /v1/orgs/{org}/policy` those of an organization. `status` says which count. `inherited_hidden: true` means that
  some are not shown, as you may not list them on the organization.
- An organization can make roles of its own, up to 64: `POST /v1/orgs/{org}/roles?role_id=<name>` with a `title`, a
  `description` and a list of `permissions`; `GET` lists them, and `GET`, `PATCH` and `DELETE` on
  `/v1/orgs/{org}/roles/{role}` read, change and delete one. Whoever makes one, or adds to one, holds each of its
  permissions on the organization. Some permissions are only in the roles above: the answer names the one that is.
  Everyone of the organization can read them; the list has the five roles above too, with no `owner`. `admin` holds the
  permissions for this: `iam.roles.create`, `iam.roles.update` and `iam.roles.delete`. To give one, send
  `"role_owner": "organization"` beside `role` in the `spec` of the role binding.
- `torngat role create`, `update` and `delete` do the same, `torngat role list --org` lists them, and `torngat access grant`
  gives one with `--role-owner organization` ([Roles and access](cli.md#roles-and-access)).
- The list of an organization's roles takes `?permission=`, and a list of role bindings `?role=`, with
  `&role_owner=organization` for a role of your own. Without `role_owner` it is the predefined role of that name.
- An organization's `admin` can define tag keys, up to 16, each with up to 16 values: `POST /v1/orgs/{org}/tagKeys` with
  a `name`, a `description` and `values`; `POST .../tagKeys/{key}/values` adds one, `DELETE` removes a value or a key.
  Everyone with a role on the organization can read them.
- An organization's `admin` can attach a tag, a key with one of its values, to the organization or to a project, up to 16
  each: `POST /v1/orgs/{org}/tagBindings`, or `/v1/orgs/{org}/projects/{project}/tagBindings`, with
  `{"key": "env", "value": "prod"}`. A project has its organization's tags too; its own value comes first. `GET` lists
  them, `DELETE .../tagBindings/{key}` takes one off. Who is `admin` of the project only can read
  them, not change them. Nothing depends on a tag yet.
- A tag key or a value that is attached cannot be deleted: take it off first. The answer names the first ten places.
- While one of an organization's deny rules cannot be read, no tag key or value of the organization is deleted, nor a
  project with a tag of its own: delete the rule first. The answer names it.
- A tag key that cannot be read cannot be deleted either while something may have it. `GET .../tagBindings` shows such a
  tag with a `key_uid` and no `key`: take it off with `DELETE .../tagBindings?key_uid=<uid>`, then delete the key.
- A project's tags go with it: one that is deleted and made again under its name has none of its own.
- When the tags of an organization or a project cannot be read, everyone but the organization's
  [super admin](organizations.md#its-super-admin) and an administrator's key is refused there with `503`. By either
  of the two, `DELETE .../tagBindings?all=true` takes all of them off; then attach them again.
- A role of your own that is given to someone cannot be deleted: remove its role bindings first. One that is shown as
  `unreadable` gives nothing: remove the role bindings that name it, delete it, make it again and give it again.
- A permission of your own role that this version does not let such a role hold is in `inactive_permissions` and gives
  nothing. It stays there while you change only the title or the description, and counts again if a later version
  allows it. Send the list of permissions to take it out.
- An `admin` of an organization can make **deny rules**, up to 32: `POST /v1/orgs/{org}/denyRules?deny_rule_id=<name>`; `GET` lists them, `GET`
  and `DELETE` on `/v1/orgs/{org}/denyRules/{name}` read and delete one; or `torngat deny-rule`. A rule keeps permissions from people whatever their
  roles give ([the user guide](../user/access.md#deny-rules-what-nobody-may-do-whatever-their-roles)). It never
  stops an administrator's key. An identity provider cannot be deleted while a rule is about one of its users or groups.
- The last `admin` of an organization cannot be taken away (`409 WOULD_LOCK_OUT`) while its super admin does not open: give
  `admin` to someone else first.
  Those of a disabled or deleted provider do not count, and are taken away without a refusal.
- An organization, a folder or a project can have 256 of them. Give roles to groups when there are many users.
- An identity provider cannot be deleted while a role is given to one of its users or groups. The answer names the first
  ten: remove them, and send the delete again. The provider can be disabled at any time.
- One that cannot be read is in the list with the reason `unreadable`. It gives nothing; delete it, and give the role
  again.

## Service accounts can be recorded

- The API records service accounts, identities for programs, of an organization: at `/v1/orgs/{org}/serviceAccounts`, and
  their keys at `/v1/orgs/{org}/serviceAccounts/{account}/keys`.
- An account can be given a role on its organization or on a project of it, as a person can:
  `"principal": {"kind": "service_account", "owner": {"kind": "organization", "org": "acme"}, "account": "app"}`. The role
  bindings of a deleted account stay, and give nothing, with the reason `account_gone`; remove them. An account made
  again under the name does not get them.
- A deny rule can be about an account of the organization, or let one through. An account that a rule is about cannot be
  deleted: delete the rule first.
- An account never adds a key to an account, not even with the role `admin`, so it cannot give `admin` to
  anyone either: a person does both.
- A key is recorded by its fingerprint. Never send a key or a certificate. It ends after 90 days unless the request
  says otherwise, and after 366 at most.
- An organization can have 256 accounts and 2,048 keys, an account 2 keys, ended ones among them: enough to put a
  new one in the old one's place, then remove the old one.
- Under a [suspension](organizations.md#suspend-a-customer), an account can still be turned off and a key removed. Nothing else of
  an account is changed, and none is turned on, before the suspension ends.
- An account can have the addresses that its keys work from (`usable_from`): see
  [service accounts](../user/service-accounts.md#let-its-keys-work-from-your-addresses-only). **The API compares the address of the
  connection.** With a balancer, a proxy or address translation before port 8443 that puts its own address in place of the
  caller's, every caller has that one address, and customers cannot tell their programs apart by it: have it pass connections on
  with the caller's address, or tell your customers. `X-Forwarded-For` and the PROXY protocol are not read.
- **Update every controller, and every `torngat` client, before an account is given addresses.** One of an earlier release does not know
  them:
  - while an earlier controller leads, it shows such an account as `unreadable`. None of its keys works, the account cannot be
    disabled there, and none of its keys can be removed. **Do not delete the account for that**: it is whole again once an
    updated controller leads;
  - an earlier client cannot read such an account: `list`, `get`, `enable` and `key delete` fail.
- Once every controller is updated, one that cannot be read is in the list with `unreadable`. None of its keys works; delete it
  and make it again.
- `torngat service-account` makes, lists, stops and deletes them, and adds and removes their keys. `key create --out FILE` makes the key on
  the machine it runs on ([Service accounts](../user/service-accounts.md)).

## The log says who asked for each change

- Each request that may change something, and each that opens a console, now has one line in the log: `a request was
  allowed`, with `caller=`, `method=` and `path=`. For a person who signed in it has the id of their session
  (`session=`), for a service account its uid and the name of its key (`account_uid=`, `key=`).
- **It says that the request was allowed, not that it changed anything**: the request can still have failed, for example
  because the object was not there.
- Read them on the controller that led at the time: `journalctl -u torngat-controller-tenant` for customers' requests,
  `journalctl -u torngat-controller-platform` for operators'.
- The log grows by one line of about 300 bytes for each such request. One that only reads adds none. An image
  that is uploaded adds one line for each of its parts, 10,000 at most.
- A create that names in its query what it makes has the path of that as `new=`. A `?` stands for text that is not a name.
- **journald drops lines when a program logs too many**: by default more than 10,000 in 30 seconds, or a few times that on a
  disk with much space. It says so: `journalctl -u systemd-journald | grep Suppressed`. If you must keep every line, raise
  `LogRateLimitBurst=` for the unit in a drop-in.

## The log names the administrator key that changed a node

- These log lines of the API say which administrator key made the change, `by_name=`, the key's name in
  `torngat admin-key list`: a node's target host version, its roles (`roles changed`, with the roles before and after)
  or its placement changed; its role `compute` taken away or given back; a role removal forced, cancelled or
  forgotten; and a node update that the server undid, whole or in part (`node update undone`, `node update partly
  undone`). Read them with `journalctl -u torngat-controller-platform` on the controller that led at the time.
- When the server undoes an update that changed `compute`, its line for `compute` put back has no `by_name=`; the
  `node update undone` line after it has.

## A role removal can name a person who forced it

- When a person who signed in forces the removal of a role, the record names them: what they are called, and the uid of
  their identity provider. **Nobody can write such a record yet**, since nobody can sign in as an operator: today there
  is nothing to do.
- **Update every controller before a person forces a removal.** A controller of an earlier release cannot read such a
  record.
- After that, going back to an earlier release has a cost. The record of a forced removal of `compute` (version 3)
  stays until that node's next removal of `compute`, or until the node is deleted. The mark that ends the wait for a
  controller or standby controller role (version 2) stays for good. While one is there, an earlier release refuses to
  change the roles of that node or to remove it, and it refuses to restore a backup that holds such a mark. An
  administrator key's force is written as before.

## The scheduling runs in a program of its own (breaking)

- A controller has a third program: the scheduling program, `torngatd schedule`, unit
  `torngat-controller-schedule.service`, as the user `torngat-scheduling`. It places instances and does the other
  periodic work on resources, on the controller that leads; it has no files, no keys and no network. It starts, stops
  and restarts with the controller program: do not enable or start it yourself. Its log is
  `journalctl -u torngat-controller-schedule`.
- When it does not run on the controller that leads, nothing is placed, `torngat node get` of that controller's node
  shows `status.scheduler` `paused` with the new reason `scheduler_not_running`, and its `controller` role is in
  `error` ([A paused scheduler](nodes.md#a-paused-scheduler)). The lead does not move for it.
- A host update's trial boot is marked good on a controller or a standby controller only when the scheduling program,
  too, has run for 30 seconds without restarting. On a node that has the serving program already, install this
  release's platform extension before its host image, one controller at a time: with the new image and an extension
  without the scheduling program, the boot check waits for it, and after 15 minutes the node reboots into its previous
  image.
- The controller and the serving programs no longer see the shared memory and the message queues of the machine
  (`/dev/shm`, `/dev/mqueue`), nor does the scheduling program. Nothing to do.

## The API and the endpoints run in a program of their own (breaking)

- A controller has a second program: the serving program, `torngatd serve`, unit `torngat-controller-serve.service`, as
  the user `torngat-serving`. It serves the API, the control and the join endpoints; the controller program
  (`torngat-controller.service`) keeps the store and the cluster's keys and serves none of them. It starts, stops and
  restarts with the controller program: do not enable or start it yourself.
- **A controller or a standby controller cannot be updated to this release in place, and installing it again erases
  it. Back up first**: on the cluster's only controller, the store and the cluster's CA key are lost without a backup.
  Then install one member at a time from this release's host image, and wait until each is back before the next:
  [the steps](backup.md#before-you-install-a-controller-again). Neither order of update works: the unit of the
  serving program is in the platform extension and its user in the host image. With the new image and the previous extension, the boot check waits for
  the serving program, which is not there, and after 15 minutes the node reboots into its previous image. With the new
  extension and the previous image, the controller program does not start (below).
- `--api`, `--api-tls` and `--join` are options of `torngatd serve` now, and the controller program refuses them: **a
  drop-in of `torngat-controller.service` that gives one keeps the controller program from starting.** Give them in
  a drop-in of `torngat-controller-serve.service` instead ([the API](install.md#the-api)). `--control` is an
  option of both: give the same one to both.
- Its files are in `/var/lib/torngat-controller-serve`: `tls/` (the certificates of the API and the endpoints, with their
  keys) and `uploads/`. At its first start it makes both certificates anew, for new keys, signed by the same cluster CA:
  clients and nodes notice nothing. `torngatd init` and `torngatd restore` make none any more: a restore in place
  keeps the ones of the machine ([how to replace them](backup.md)).
- Image uploads were kept in `uploads/` in `/var/lib/torngat-controller`, which nothing reads any more: an upload that
  was not imported before the update must be sent again. A node whose membership ended under an earlier release may
  still hold that directory. There is nothing to remove by hand: the agent has it emptied at its first start with this
  release, and so does the end of any membership and `torngatd member reset`.
- When a node's membership ends, and at `torngatd member reset`, `/var/lib/torngat-controller-serve` is emptied after
  `/var/lib/torngat-controller`: the two keys go, and so do **image uploads that were not imported yet** (send them again
  to another controller). The node reports the membership `cleared` only once both are empty
  ([the programs of a node](nodes.md#the-programs-of-a-node)).
- A host update's trial boot is marked good on a member of the store only when the serving program has also run for 30
  seconds without restarting, as the controller program must.
- Logs of the API and the endpoints: `journalctl -u torngat-controller-serve`.
- Restarting the serving program does not change which controller leads. While it does not run on the controller that
  leads, the API and the endpoints do not answer; another controller does not take over by itself yet.
- A request sent just before the serving program stops is normally answered, also when its connection was only being
  opened. What can still be cut, and what to do then:
  [the programs of a node](nodes.md#the-programs-of-a-node).

## The controller program opens its local sockets for the serving program (breaking)

- The base image makes two more users, `torngat-serving` and `torngat-scheduling`. When the controller program's unit
  starts, it makes `/run/torngat-controller` (root's) and in it `serve` and `schedule`, and the controller program
  listens on a local socket in each (`seam.sock`, mode 0660; `serve` for the user `torngat-serving` only, `schedule`
  for `torngat-scheduling` only) once it can serve. They are for the serving and the scheduling programs (above).
- The serving program's unit makes a third directory there, `heard`, and on a controller the serving program listens
  on a local socket in it (`heard.sock`, mode 0660, for the user `torngat-scheduling` only).
- A platform extension of this release needs a base image that has the users `torngat-serving` and
  `torngat-scheduling` (`getent passwd torngat-serving torngat-scheduling` on the node shows both). On an image from
  before them the controller program's unit fails at its start, for want of their groups, and is tried again every 2 seconds, so the node's
  controller program does not run. This release's host image adds the users when the node starts from it. On a controller
  or a standby controller, install the node again all the same, for the reason given in
  [the section above](#the-api-and-the-endpoints-run-in-a-program-of-their-own-breaking): that erases it, so
  [back up first](backup.md#before-you-install-a-controller-again).
- The controller program's stop may take up to 112 seconds before it ends anyway (90 before): it gives the calls on its
  local sockets up to 30 seconds to end. The node agent's stop shares this limit, so it too may take up to 112 seconds
  (90 before). Both stay within the units' 120-second stop timeout.

## A controller whose services wait for a read tries again within seconds

- A controller whose services could not start because a read could not be made yet (its copy of the member records not
  read yet after a restart, a leading controller that did not answer in time or no longer leads, or none known after
  30 seconds) tries again 1 second later, then 2, then every 4 seconds, instead of every 30 seconds. A refusal by the
  leading controller still waits 30 seconds. A controller restarted or joined no longer runs as a plain node for half
  a minute for nothing.
- A controller being removed while it leads hands leadership to a voter that stays before one being removed, and
  then to a voter whose node reports that it runs the controller's services before one whose services have not
  started yet, within the same group (caught up and answering, or only answering). A new leader whose services had
  not started served no API and no control endpoint until they did. A node now reports at once that its
  controller's services stopped or started, not at its next minute's look.

## Provider network addresses are kept apart from the network (breaking)

- The addresses given on a provider network are kept in a record of their own, no longer in the provider network
  itself. `status.allocations` of a provider network shows them as before, on a get, a list and the answer to a
  change.
- A provider network whose addresses cannot be read (a record written by a later version) shows none, says so in
  `status.message`, gives and frees no address, and cannot be deleted until the version that wrote it is running
  again.
- No migration: the addresses a provider network held before the update are no longer read. On a cluster updated in
  place, every address on a provider network is given again, from the lowest free one, at the first pass: an
  instance's address on a provider network, and a node's NAT address on the egress network, can change, and a guest
  keeps its old one until its DHCP lease is renewed. Reinstall instead of updating in place when instances use
  provider networks. Private networks are not touched.

## A busy node keeps up with its controller

- A node reads what its controller sends while it starts, stops or formats. Before, a node busy
  for more than a few seconds read nothing meanwhile: its controller logged "a node and the
  controller disagree: it compares again" and sent it everything again, and the node then acted on
  each change it had missed one after the other, which took minutes on a node with many instances
  or volumes.
- Changes that come while the node is busy are acted on together, as soon as the work in hand
  ends. That work is not cut: an instance being stopped is stopped, then started again if it was
  asked to run meanwhile.
- When its controller asks it for a new comparison, the node starts it at once, at most once every
  15 seconds; a repeat sooner is taken after the work in hand. Started at once, also while it is
  busy, its log says "the controller asked for a new comparison: a new stream in this
  session". When the leading controller changes, the node connects again once the work in hand
  ends. When the connection is lost, the node leaves the work in hand where it is, as before (a
  format goes on), connects again, and takes up the rest then.
- Storage follows the newest word of the controller volume by volume, also in the middle of
  its work: a volume deleted, or no longer listed, while the node works on its other volumes is
  handled from its own turn on. A volume the controller no longer lists is left
  as it is (its pool's message then counts it among the volumes the platform does not know), not
  deleted.
- Nothing to do on update.

## `torngat boot add-signer` takes a certificate file only

- `torngat boot add-signer` no longer takes `--sha256`: give the certificate with `--cert <file>` (PEM or DER), and the
  client computes its SHA-256 itself. `--sha256` is now refused as an unknown argument (exit code 2) and nothing is
  sent. So a key in hex pasted by mistake can no longer become a signer that the setting keeps and shows.
- `torngat boot remove-signer` still takes `--sha256 <hex>`, the value `torngat boot show` lists.
- Update scripts that call `add-signer --sha256`.

## A boot disk set to be kept is kept, also right before the delete

- `boot_disk.keep` set to `true` on an instance that was deleted right after (or while no controller placed instances)
  could be ignored: the boot disk was deleted, and its key destroyed. A delete now follows the last change of `keep`
  that the API answered.
- `delete_protection` set on a boot disk just after its instance was gone could be ignored in the same way: the API
  answered the change, and the disk was still deleted. A disk protected before its delete began now stays.
- An instance whose boot volume's stored object cannot be read is no longer removed, since whether to keep that volume
  cannot be told. The delete of one on no node answers `500 INTERNAL` and changes nothing; one on a node stays
  `deleting`, its operation not done (the controller's log says so). No command repairs one stored object: restoring a
  [backup](backup.md) brings the whole cluster back to the time of the backup, and every later change is lost.
- Nothing to do on update.

## A request body the API cannot read is refused with a fixed message

- A body that is not JSON, or not of the form the request takes, is refused with `400 INVALID_ARGUMENT` and the one
  message `invalid request body: it is not the JSON this request takes (what was sent is not repeated)`. Before, the
  message repeated the parser's text, which could hold values and field names from the body.
- A refused label now says "a label key is invalid" or "a label value is invalid", without the key, and a boot
  setting that lists a certificate twice says "db: a SHA-256 is listed twice", without the value.
- Find what is wrong by checking the body against the request's form in the documentation.
- Nothing to do on update.

## Writes that lose to another write wait a little before they try again

An update that loses a race with another write (typically the platform writing `status`) is tried again, up
to 10 times, waiting a random 10 ms, doubling to 160 ms, between tries. Under heavy contention one write can
wait up to about 950 ms before it is answered or refused with `409`.

## Many requests at once from one address are no longer held back

- More than about ten requests at once from one address, with a valid key, no longer get `429` ("too many failed
  authentications from this address"): only refused requests count towards that limit.
- One address may have 128 requests being authenticated at once on a controller's network listener. One more gets
  `429 RESOURCE_EXHAUSTED`, "too many requests from this address are being authenticated at once: retry", with
  `Retry-After: 1`. Nothing was done and it counts nothing: send it again (see [Install](install.md)). The
  loopback listener has no such cap.
- Nothing to do on update.

## The node write budget is enforced, and has a setting

- Each node may cause 200 writes to the cluster's store at once, then 5 a second. A node past it now has its write
  refused and is told when to come back; before, it was only counted. A well-behaved node stays far below it. See
  [what a refused node shows](troubleshooting.md).
- `torngat node-writes show` and `torngat node-writes set` read and change the budget: a burst, then a rate, and
  whether a node over it is refused (`enforce`) or only counted (`count`) (see [Node write
  budget](cli.md#node-write-budget)). The API takes it at `/v1/platform/settings/nodewrites`. The controllers follow a
  change within a second or so, with no restart.
- A cluster that never set it reads 200 writes at once, 5 a second, `enforce`. Only the values you set are stored;
  the others follow the release's defaults (`node-writes show` names them in `defaults`).
- To keep only counting, run `torngat node-writes set --mode count` before you update the controllers. It stores the
  mode alone: the rate and the burst stay the defaults, and follow a later release's.
- Update the nodes' agents with the controllers: an agent of the previous release whose registration is refused ends
  its session and connects again after a few seconds, where this release's waits for the time the controller gives.

## A join that finds no leader says what to do

- A join or a renewal with a token that reaches a controller which cannot find a leader, or cannot reach the one it
  knows, is answered `UNAVAILABLE`, "no controller leads now, or this one cannot reach it: run the command again",
  where it said "retry". It names no controller. Run `torngatd join` or `torngatd renew` again a few seconds later.

## A new member follows a lead that moved before its first data

- A controller or standby being added takes its first copy of the store only from the controller that led when it
  was added. If the lead moved to another controller before that copy arrived, the new member stayed empty, a
  `learner` in `torngat member list`, until `torngat member renew`. Now, while it has no data, it asks that controller
  every 10 seconds which controller leads, and takes its copy from the one named. Nothing changes once it has data.
- While a new member has no data, its log says at warn, once a minute, why the controller it was named named no
  leader, and that it closed connections from an address that is not a member's. See
  [Troubleshooting](troubleshooting.md#controller-members).
- The controllers already answer this question; no step is needed when updating.

## A volume being formatted is grown only once its format ended

- A volume whose first format still runs (left running by a pass of the node that was cut) is grown on its node only
  once the format ended, as a deletion or a detach already waited. Meanwhile its `message` says it waits for the
  format to end, and its size stays as it was.

## A leader being removed prefers a controller that stays

- A controller being removed while it leads hands leadership to a voter that is caught up before one that only
  answers, as before; within each of the two, a voter that stays now comes before one being removed too. A caught-up
  voter being removed is still chosen over a staying voter that is behind: it then hands leadership over in turn, so
  the hand-overs are bounded by the number of caught-up voters being removed.

## Upload data is removed on every controller

- Every controller now removes the image upload data it holds within two minutes once the image is deleted, imported
  or failed, whether it leads or not. Before, only the leading controller removed any, and the data of an image deleted
  while it was still pending stayed an hour; a controller that no longer led kept its uploads until it led again.
- Temporary files left by a controller stopped in the middle of an upload are removed when its services start.

## The leading controller's scheduler shows whether it places

- `torngat node get` on the node of the controller that leads shows `status.scheduler`: `placing`, or `paused` with a
  `reason` and `since` ([A paused scheduler](nodes.md#a-paused-scheduler)). It is not stored, and only that
  controller's answer has it. A client of the previous version ignores it.
- `paused` with `store_unanswered` (the store answers the scheduler nothing in time) also shows the `controller` role
  of that node in `error`, with that reason.
- After a restart or a change of leader, the new leader waits until it has heard its nodes, 20 seconds at most, before
  it places new instances (`paused`, `waiting_for_nodes`), so that they are spread over the nodes and not all put on
  the first ones back. The `controller` role is not shown in `error` for it.
- Operations of instances that reached their state are completed by the scheduler at once, no longer at the end of the
  controller's other periodic work.

## A controller that cannot catch up shows it in its role's health

- A controller or a standby whose copy of the store cannot catch up by itself
  ([A controller that was away too long](nodes.md#a-controller-that-was-away-too-long)) now shows it on its node: the
  `controller` or `standby-controller` role's health is `error`, reason `cannot_catch_up`. Before, only its log and
  `torngat member list` said so.
- `status.member_fault` (the node's report, `cannot_catch_up` now) and `status.member_fault_since` (set by the server)
  are new. They are shown only: nothing acts on them. A controller of the previous version ignores them.

## A node is known by its id, not only its name (breaking)

- Each node has a unique id, made when it joins, which its record (`metadata.uid`) and its identity hold. An instance,
  an image being imported, a storage pool and a host network show their node's id in `status.node_uid`, beside the
  node's name. The id is set by the controller; a `node_uid` you send is refused.
- A node removed and joined again under the same name is a new node with a new id: it gets nothing of the old one.
  An object of the old node (a pool, a host network, an instance, an import) is on no node: nothing is sent to the new
  node for it, and the status of an instance, an image or a pool says "placed on a node that no longer exists: delete
  it and create it again". Delete it and make it again on the new node.
- A join token for a node's name is refused while a node of that name exists ("the node n2 exists: a token for its
  name is made once it is removed"). To replace a machine under the same name, remove the node first, then make the
  token. Removing a node deletes the unused tokens made for its name. A token without a name works as before.
- What a controller remembers of a node between its calls (whether it is heard, its console connection, how often it
  may call) belongs to that node: a node joined again under the same name starts afresh.
- A cluster set up by an earlier release cannot be updated in place: its controller refuses to start ("holds a node
  identity without a node id: it was made by an earlier version; set the cluster up again"), and so does
  `torngatd recover-store`. Set the cluster up again with `torngatd init`.
- A backup made by an earlier release cannot be restored: `torngatd restore` refuses it before writing anything ("this
  backup was made before node ids: it cannot be restored by this release"). Restore it with the release that made it.
- An instance or pool made by an earlier release in a store you edited by hand names its node without an id: it is
  on no node and its status says "has no node id: delete it and create it again".
- A storage pool on no node that was claimed is never released when you delete it: only its node releases a pool, and
  no node is sent it. It stays `deleting`, and a new pool on the same storage of that machine is refused until it is
  gone. Only a store edited by hand or a restored backup can hold such a pool (a node with pools cannot be removed).
  No command removes it: to use that storage again, set the cluster up again.

## A node shows whether the controller hears it

- `torngat node list` has a `REACHABLE` column, and a node a `status.reachability`: `online`, or `offline` once the
  controller that leads has not heard it for a minute. A node's roles then show `unknown` (`node_offline`) with their
  last health. It is shown only; where new instances go does not change. See
  [A node that is offline](nodes.md#a-node-that-is-offline).
- Each change of it is a write of the node's record, which changes the node's etag: an update made with an etag read
  before it is refused with `409`, as after a node's connection. Read the node again.
- A node shows `-` until it connects to a controller of this release.

## A role takes work only when it is ready (breaking)

- A node's `compute` takes new instances only once its node reports it runs it (`ready`): a node given `compute`
  waits a few seconds for its report, and one whose report is refused, or that has not reported since a restore,
  takes none until it reports again. Instances already on it are not touched. See
  [What a node's states mean](nodes.md#what-a-nodes-states-mean).
- **A node of an earlier release takes no new instance**: its agent sends no compute report. Update every node with
  the controllers.
- `status.roles` (each role with its placement and health) and `status.compute_since` are new, both set by the
  server; a node's compute report may carry `error` (`no_acceleration`: [A node without hardware
  acceleration](nodes.md#a-node-without-hardware-acceleration)). Such a node used to get instances that failed at
  their start; now none is placed there.
- **The node phases `maintenance`, `draining` and `failed` are gone** (they were never set). A node is
  `provisioning`, `joining`, `active` or `decommissioned`, and only an `active` one is served its volume keys and
  host target. What they would have said is now a role's health or the node's placement.
- Going back to the previous version places on `starting` and `error` nodes again.

## Stop placing work on a node: eligible and ineligible (breaking)

- `torngat node ineligible <node>` stops placing new instances and new image imports on a node, and
  `torngat node ineligible <node> --role compute` new instances only; `torngat node eligible` opens them again. Nothing
  on the node is stopped or moved. See
  [Stop placing work on a node or on compute](nodes.md#stop-placing-work-on-a-node-or-on-compute).
- **The node's `spec.unschedulable` is gone**, replaced by `spec.placement` (`eligible`, the default and not written,
  or `ineligible`) and `spec.role_placement` (`{"compute": "ineligible"}`). A body that sends `unschedulable` is
  refused as an unknown field, as it was refused before as a field the update did not take. `torngat node list` shows
  `PLACEMENT` where it showed `SCHEDULABLE`.
- **A change of either needs the node's etag.** A `PATCH /v1/platform/nodes/{node}` that leaves the fields out keeps
  them, with or without one.
- The placement of `compute` goes with the role: taking `compute` away drops it, and the role given back is
  `eligible`.
- **Update every controller before you make a node or its compute ineligible.** A controller or API server of the
  previous version that writes a node's record (a status report, a change of roles) drops both fields, and the node
  takes new work again. After going back to an earlier release, every node is eligible again; set the placements again
  once you have upgraded.

## Roles for new nodes

- `torngat default-node-roles set compute` (or `compute,storage`, `gateway`, `none`) sets the roles every node receives
  when it joins; `torngat default-node-roles show` prints them. By default a new node receives none, as before. `controller`
  and `standby-controller` are refused. See [Give roles to new nodes
  automatically](nodes.md#give-roles-to-new-nodes-automatically).
- A node receives them once, in its join. Nodes already listed are not changed, and a role you take away from a node
  is never given back by the setting.
- While the setting holds `compute`, a join token is worth that role: make tokens for one node and short-lived.
- While you update the controllers, a node that joins while a controller of the previous version leads gets no
  role: that controller ignores the setting.
- Going back to the previous version: the setting stays in the cluster and is ignored, and new nodes join with no
  role again.

## Nodes registered in advance, node labels

- `torngat node register <node> [--roles compute] [--label key=value ...]` registers a node before it joins: its
  join gives it those roles and labels and uses the registration up. `torngat node registrations` lists them,
  `torngat node unregister` deletes one. See [Register a node in advance](nodes.md#register-a-node-in-advance).
- **A registered name joins only with a join token made for that name** (`node` set): any other token is refused
  as an invalid one and kept.
- A node's labels can now be set: `torngat node set-labels`, or `labels` in `PATCH /v1/platform/nodes/{node}`, which
  refused them before. Nothing decides from them yet.
- While you update the controllers, a join served by a controller of the previous version ignores registrations:
  the node joins with the roles for new nodes and no label, its registration stays beside it (delete it), and a token
  not bound to the name joins it. The rule of the token bound to the name holds only once every controller runs this
  release. Update every controller before you register nodes.
- Going back to the previous version: registrations stay in the cluster and are ignored, and a token not bound to a
  registered name joins it again; labels set on nodes stay.

## A join makes the node's record (breaking)

- A node is listed in `torngat node list` as soon as `torngatd join` is done, with no role and in phase `joining`,
  before `torngatd` on it first connects to the controller. That first connection makes it `active`. Until then no
  instance is placed on it, it gets no volume key and no target host version, and it is not counted as connected.
- While it is `joining` you can give it `compute`, `storage` or `gateway`. `controller` and `standby-controller` are
  refused ("is not active") until it is `active`: give them once it has connected. Taking `compute` away from a
  `joining` node removes the role at once and opens no removal of compute, since nothing can have been placed there.
- A node that joined under an earlier release and had not connected yet when you updated cannot connect any more:
  the controller refuses it with "node is not enrolled" (its join recorded its identity but no record of the node).
  The same holds for such a node in a backup of an earlier release that you restore. [Remove the
  node](nodes.md#remove-a-node) (this removes a node that has only its identity), then join it again with a new join
  token: on the machine, stop `torngatd`, remove `/var/lib/torngat/node.json` and the directory
  `/var/lib/torngat/identity/`, then run `torngatd join` and start `torngatd`.
- Going back to the previous version: a node still `joining` becomes `active` at its first connection, as before.

## Taking compute away opens a removal, which an administrator can force (breaking)

- `torngat node set-roles` (`PATCH /v1/platform/nodes/{node}`) now takes `compute` away also while instances are
  on the node: it opens a removal of `compute`, which stops nothing by itself. Stopped instances are taken off the
  node; after 60 minutes with instances left it shows `failed` (a display only). See
  [Take compute away from a node](nodes.md#take-compute-away-from-a-node).
- `torngat node force-remove <node> compute [--wait W]` forces it after a wait of 0 to 24 hours (60 minutes by
  default), and `torngat node cancel-force-remove <node>` cancels a force that has not started. Once it starts, every
  guest on the node gets 120 seconds to shut down, then is stopped; instances without a disk on the node start
  elsewhere, the others wait for the node. Nothing is deleted.
- `compute` cannot be given back while a force waits (cancel it first) or once it started. A node is not removed
  while a removal of `compute` is open.
- `status.role_removals` and `GET /v1/platform/roleRemovals` show removals of `compute` too, with a `compute` object
  (its number, the force's request, due moment and start, and the instances that hold the node).
- **Update every controller before taking `compute` away or removing a node.** The removal record is now written as
  version 2, and the role change, the node removal and the removal record are written together in one store
  transaction. A controller of the previous release cannot read either: it refuses a version 2 record, and it stops
  following the store at the first transaction. A record written by the previous release is still read, and written
  as version 2 at its next change. A force that record holds has no due moment: it never starts, and its removal does
  not end `done` while it is there; cancel it (`torngat node cancel-force-remove`) or ask for a new one
  (`torngat node force-remove`).

## A node reports its instance side, and can stop every guest on it

- The node's status has `status.compute`: whether it runs the instance side and why, how many instances it keeps,
  the removal of `compute` it is told of, and what it could not finish (for example its tables): see
  [What a node runs from its roles](nodes.md#what-a-node-runs-from-its-roles). A controller of the previous release
  ignores the field; a node of the previous release sends none. A restore and a recovery of the store drop it, as
  they drop the membership reports.
- The roles a node is told, and keeps in `/var/lib/torngat/roles.json`, can carry the removals of its roles
  (`"removals"`; the file's version stays 1). A node of the previous release ignores them. A node told that a removal
  of `compute` is forced stops every guest on it: each is asked to shut down and given 120 seconds, then systemd
  stops every `torngat-vm-*` unit and `torngat-vms.slice`. That also ends the short units that make or remove an
  instance's files on the node, which are done again later. The sweep removes nothing itself: disks, volumes and keys
  are kept, and an instance's state on the node stays until the instance leaves the node. A controller tells a node
  so only once an administrator's force of the removal has started (see the change above).
- Image imports and volume fills (`qemu-img`, in `torngat-image-<uid>` units) now run in a slice of their own,
  `torngat-images.slice`, instead of `torngat-vms.slice`: stopping the instances' slice no longer stops them.

## A join is recorded whole or not at all (breaking)

- You must update every controller before the next join; nothing checks it. A controller of an earlier
  release cannot take how this release records a join. If half or more of the controllers still run an earlier
  release, the cluster takes no change at all from the first join on, until enough of them are updated. That
  join is answered "the join was not confirmed": it is recorded whole once enough controllers are updated, or
  dropped if another controller takes the lead first, possibly long after. Update the controllers before you
  run the join again; if the node was enrolled more than an hour after its join, remove the node and join it
  again with a new join token. If fewer than half run an earlier release, those stop following the cluster
  until they are updated. Nothing recorded is lost.
- A join now uses its token and records the node in one step. A join cut by a controller stop, a change of
  leader or a lost connection either enrolled the node and used the token, or did neither: the token is left
  as it was (it may expire meanwhile, and a TPM join starts again with a new challenge). A token is no longer
  used up by a join that did not enroll its node.
- When the controller cannot tell which happened, `torngatd join` says "the join was not confirmed: run
  `torngatd join` again; the same token works if the node was not enrolled" (`UNAVAILABLE`), or the command
  times out. Run `torngatd join` again on the node with the same token: it finishes the join within an hour of
  the enrolment if the node was enrolled, and joins with the token if it was not. After that hour, remove the
  node and join it again with a new token ([troubleshooting](troubleshooting.md)).
- The message "join interrupted after the join token was used; the node may not be enrolled"
  (`FAILED_PRECONDITION`) is gone, and so is the advice to make a new join token after it.

## The node daemon runs under AppArmor profiles (breaking)

- The platform extension now ships AppArmor profiles for the node daemon and the programs it runs, and the image
  loads them before the daemon starts; the daemon does not start without them.
- Install nodes again with this release's image and extension together. An extension of this release does not
  start its node daemon on an image from before it, and an extension from before it (without profiles) is not
  installed on this image.
- On this image, an extension that is put back after a failed install and has no profiles still runs, with a
  warning: its node daemon runs without a profile until a newer extension is installed.
- A trial boot of a new image is marked good only when the six profiles are loaded in enforce mode, no other
  profile is, and the node daemon runs under its profile.
- `torngat-install-extension` now always restarts the node daemon (`systemctl restart torngatd`), also when it was
  not running, so that it runs under the profiles just loaded. The command it prints to finish an install by hand
  does the same. The controller program is still restarted only if it runs.
- The procedures that stop the node daemon (new recovery code, restore in place, recover-store, member reset,
  set-controller, set-admin-key) now mask it first (`systemctl mask --runtime torngatd`) and unmask it before they
  start it again, so that nothing starts it meanwhile. `torngat-install-extension` leaves a masked daemon stopped and says so. A
  forgotten unmask leaves the node without its daemon until it reboots, and `torngat node list` does not show it
  ([The programs of a node](nodes.md#the-programs-of-a-node)).
- The profiles deny the node daemon the node's password hashes (`/etc/shadow`, `/etc/gshadow` and their backups), its old passwords (`/etc/security/opasswd`) and its SSH host keys.

## One join at a time on a node

- `torngatd join` now holds the node's state directory while it runs, as `init`, `restore` and `run` already
  did. A second `torngatd join` on the same node stops at once ("another torngatd join (or torngatd) holds this
  state directory: wait for it to end", exit 75) and writes nothing. Before, two joins at once could leave the
  node with a key that does not match its certificate, and it had to be joined again with a new token.
- `torngatd init`, `torngatd restore` and `torngatd run` started while a join runs stop the same way (exit 75)
  and write nothing; on a node's state directory their message now also names a join
  ([troubleshooting](troubleshooting.md)).
- `torngatd init` on a node that is already set up still says that the directory already holds a node, whether
  or not its `torngatd` runs.
- Nothing to do on update.

## Nodes can take their stream from any voting controller

- A new setting decides where nodes take their stream of changes: `torngat streams voters` lets each node take it
  from one voting controller chosen from its name, to spread that load over the controllers; `torngat streams
  leader`, the default, keeps every stream on the leader. It is off until you turn it on (see [Where nodes take
  their stream](cli.md#where-nodes-take-their-stream)). Turn it on only once every controller and every node runs
  this release; nothing checks that for you.
- With it on, a node keeps its connection to the leader for everything else (registration, reports, keys,
  requests) and opens a second one to the voting controller chosen from its name. When that controller cannot serve
  it (it stops, is cut off, does not answer within 5 seconds, does not send all the node needs within 30
  seconds, runs an earlier release, or the setting is turned off), the node takes its stream from the leader at once, with one more comparison there, and does not choose that
  controller again for a minute or more. Nodes that are members of the store (controllers and standby controllers)
  always take their stream from the leader, and never connect to another controller for it.
- When leadership moves, a node's stream from a voting controller goes on until its connection to the old leader
  ends: about 5 seconds after a hand-over, up to about 10 seconds when the old leader was cut off from the others.
  The node then connects to the new leader and chooses its voting controller again.
- Nothing to do on update: the setting starts at `leader`.

## Controllers prepare to share the nodes' streams

- Controllers of this release can serve a node's stream of changes and its heartbeats from any voting controller,
  not only from the leader, to spread that load. It stays off: nothing in this release turns it on, and nodes are
  served by the leader as before. A later release adds the setting and the node's side (see above).
- The list of controllers sent to nodes can mark a controller that serves streams; nodes of earlier releases
  ignore the mark, and it is not sent while the feature is off. Nothing to do on update.
- Controllers that do not lead now keep their own copy of what nodes are sent, in memory, even while the feature
  is off: expect some more memory on those controllers.

## A controller's peer address is required (breaking)

- `torngatd init` requires `--peer-address`: the first controller always has a peer address, fixed from then on.
  Before, it could be left out and set once later through the API; that step is gone (`torngat node set-roles
  --peer-address` now corrects only a membership that is `adding`).
- `torngatd restore` is refused, before anything is written, when neither `--peer-address` nor the backup gives the
  restored controller a peer address (a node that was not a member in the backup, or a backup made before
  memberships existed). With an address in the backup, it is kept as before.
- A cluster whose first controller was set up without a peer address by an earlier version is not converted: set it
  up again, as for any change before the first release.
- A standby whose membership was made under the previous version and that stays stuck (it does not catch up with
  the controllers' store) is made a member again with `torngat member renew <node>`.

## After a force or a forget, the node reports again first

- After `torngat member remove` or `torngat node force-remove`, a node is given a member role again only on a report
  of its membership the controller received after that command: one received before may come from before the node
  joined. A node that stays connected does not report again by itself while nothing changes on it: restart
  `torngatd` on it (`systemctl restart torngatd`), or wait for it to connect again (for example to a new leading
  controller). Until then `torngat node set-roles` says "... was stored ..., not after the wait for member N was
  ended". See [Troubleshooting](troubleshooting.md).
- The controller keeps when it received each node's report: `status.membership_time`, set by the controller, never by
  the node. Nodes need no update. Reports received by a controller of an earlier release have no time, and count as
  received before any force or forget.
- `torngat member remove` and `torngat node force-remove` are refused while the node's last report was stamped more
  than 5 minutes ahead of the clock of the controller you ask (the controllers' clocks disagree): correct that clock,
  restart `torngatd` on the node, then run the command again; for a node that cannot report (it is off), run it again
  with `--drop-report-time` (API: `"drop_report_time": true`), which clears that time first (only a time more than
  5 minutes ahead; if the command is still refused after that, or fails, the time stays cleared: the node is made a
  member only once it has reported again, and running the command again works). Or wait until the
  controller's clock is within 5 minutes of the time the error shows. A controller of an earlier release refuses the
  new field. See [Troubleshooting](troubleshooting.md).
- During the update of the controllers, a controller of the earlier release that records a node's status drops that
  time: after a force or a forget, that node is refused a member role the same way until it reports again to an
  updated controller.
- After a [restore](backup.md#restore), the nodes' reports from the backup are dropped: a node is given a member role
  only once it has reported again to the restored controller (it does when it connects). `torngatd recover-store`
  now drops them the same way ([Recover](backup.md#recover)): before, the recovered controller kept them.

## Etags are opaque tokens

- An etag is now a token the API makes (in quotes, for example `"AREREREREREREREREREREREAAAAAAAAABw"`), no longer a
  number. Send it back as it was read; never build one.
- Etags read before the update are refused once, with `409` ("etag mismatch; re-read and retry"), as when the object
  changed: read the object again and retry. `torngat` reads the object before each change, so its commands are not
  affected; a script that keeps an etag across the update gets the `409` once.
- An etag read before a [restore](backup.md#restore) is refused the same way after it, never taken for a change of
  the restored cluster.
- During the update of a cluster with several controllers, a change sent with an etag read from an updated controller
  can reach a leader not updated yet, which refuses it with `400` ("malformed etag"); `torngat` does not retry a
  `400`. Read the object again and retry (run the command again); once every controller is updated this stops.
- Going back to the previous release: etags read since the update are refused with `400` ("malformed etag") until the
  object is read again. Read it again and retry.
- The etag is opaque by contract, not secret: it carries the cluster's identity and the position of the write, which
  anyone holding it can decode. It grants nothing: the API only compares it with the object as stored now. The
  position counts every write of the cluster, so a tenant can tell from its own etags how fast the cluster as a whole
  is written to, other tenants' writes included (as with the numeric etags before). Hiding it is planned (#155).

## Controllers and nodes of two releases work together

The protocol between a node and the controllers (the control protocol) now has a number, and each release speaks two:
its own and the one before it. When a node connects, it and the controller each say which numbers they speak, and
they talk in the highest number both speak. This release is number 1, and it also speaks with the release before it,
which has no number: a node of this release works with a controller of the previous one, and a node of the previous
release with a controller of this one. So from this release on, controllers and nodes do not need to be updated
together, and there is no order between them, unless the notes of a release say so ([these
do](#nodes-wait-to-be-told-what-is-suspended-before-they-start-instances)). Update one release at
a time, as for [the cluster level](#the-cluster-level): a node and a controller two releases apart share no number.

`torngat node get NAME` shows the number the node's agent spoke at its last accepted registration
(`status.control_protocol`; absent for a node of a release before numbers). `torngat node list` has no column for it.

A node that shares no number with the controller is refused: it is not served (no changes reach it, it is not counted
live, nothing new is placed on it), and what it runs keeps running: its instances are not stopped and nothing is
removed from it. Its log says, once a minute, `control protocol refused: this node is not served until it is updated`
(or `until this controller is updated`, when the controller is the older side), with the numbers of both sides; it
tries again every minute or so, and is served at its first try once the older side is updated. The controller's log
says `control protocol refused: no number in common with this node` once per node and numbers, at most once a minute
per node. A node of a release before numbers that is refused by a later controller prints the controller's message
(`control protocol: this node announces no number ...: update this node`) in its log at each try. See
[troubleshooting](troubleshooting.md#the-control-protocol).

A node whose operating system was updated two releases ahead of its controller is refused in the same way, so it
completes no comparison with its controller, and it returns to its previous image by
[the rule of a trial boot](#a-new-host-version-is-kept-only-once-the-node-reaches-its-controller).

This covers the control protocol only. Rolling upgrades are still not supported (see
[Deleting an instance takes two steps](#deleting-an-instance-takes-two-steps-breaking)): the store's forms follow the
cluster level, and the members of the store keep their own peer protocol number.

Going back to the previous release is a plain update back: it ignores the numbers.

## Controllers follow the leader's copy closely; `consistency=leader`

- Every controller and standby that does not lead now asks the leader once a second how far the store has gone, and
  notes when its own copy has caught up with it. Nothing is answered from a controller's copy yet: every request but
  the version still goes to the leader. When a member cannot reach the leader its log says, once, that its copy does
  not follow the leader now; it says so again when it does.
- A controller that cannot check your key at that moment (its store does not answer) answers `503` with
  `Retry-After`: nothing was done, and the client tries its next address. The previous version answered `503`
  without it, which the client took as a change that may have been made.
- A controller or standby that cannot reach the leader (cut off from it, or removed and still running) answers
  every request `503` with `Retry-After`, `torngat version`, the redirect to the leader and a request without a key
  included: its copy may be behind, so it no longer checks your key against it. The client tries its next address. These answers do not
  count towards the limit of refused requests.
- During an election, a controller or standby that knows no leader answers every request `503` with `Retry-After`
  at once, `torngat version` and a request without a valid key included, where it answered the version or `401`
  for up to 3 s: it checks no key while no leader is known. The client tries its next address; these answers do
  not count towards the limit of refused requests.
- Any request may carry `consistency=leader` in its query, to be answered by the leader, current. Any other value of
  `consistency`, an empty one or the parameter twice is refused `400` once your key is checked. A controller of the
  previous version ignores the parameter (and answers every read from the leader anyway).
- A read may also carry `min_revision`, the `etag` of a change without its quotes, to be answered with a state that
  holds that change. Anything else in it (a number, an `etag` from before a restore into a new cluster, the parameter
  twice) is refused `400`. Every read is answered by the leader, which always meets it. After `torngatd recover-store`
  the cluster keeps its identity, so an `etag` from before is still taken as met although the recovery may have lost
  that change, as for an `etag` sent with a change (see [What is lost](backup.md#what-is-lost)).

## A node is made a member again only once it cleared its old membership

- The controller that leads records a removed membership as over once its node reports it cleared (or, for one whose
  node never joined, reports holding nothing). Until then the node is not made a member again: giving the role
  `controller` or `standby-controller` back is refused, a renewal (`torngat member renew`) and a standby kept at a
  restore wait, and the node cannot be removed. A node is also made a member only while it reports that it holds no
  membership. See [A removal waits for its node](nodes.md#a-removal-waits-for-its-node).
- **Update the nodes before you take away or give back a controller's or standby's role.** A node of an earlier
  release sends no report, so it is not made a member until it is updated.
- Which of the next two applies to you: only a node whose role `controller` or `standby-controller` was taken away
  before this release; the first if that membership was made after your update to
  [Members of the store use a key of their own](#members-of-the-store-use-a-key-of-their-own-breaking), the second if
  it was made before.
- **Memberships that ended before this release** (removed under an earlier release, after members had keys of their
  own: the node joined) can never be reported cleared: their node wrote no mark when it left, and
  `torngatd member reset` writes none afterwards, so it reports holding nothing. Each shows in `torngat member list`
  as waiting, then `failed`, and its node can neither be given the role `controller` or `standby-controller` again
  nor be removed, until you end the wait from the controller (`torngat member remove`, see
  [An administrator can end a removal's wait](#an-administrator-can-end-a-removals-wait)). Nothing is lost meanwhile:
  its other roles, instances and volumes work as before. A restore records every membership of the backup as over.
- A membership made before members had keys of their own looks like one whose node never joined: the controller
  records it as over as soon as its node reports holding nothing, though the node did join. Such a node is still made
  a member again only while it reports holding nothing, and its join empties what is left first. But it can then be
  removed while it may still hold the cluster's keys, and it is not told to leave: run `torngatd member reset` on it
  (or wipe it) before you remove it.
- `torngat member renew` is refused for a node that does not report its membership (an earlier release): update it
  first; and for a node of a newer release than the controllers: update the controllers first.
- The member list shows a node's report of a cleared membership without checking its cluster (`reports cleared
  (cluster not checked)`); the controller checks it before it records the removal as over.
- `torngat member list` now lists removed memberships that wait for their node, with a line saying where each
  stands; `torngat node get` shows them in `status.role_removals` (worked out at each read, not stored). Read by an
  earlier client, they are extra rows in the table.
- If a node never reports its removal cleared, run `torngatd member reset` on the node, or end the wait from the
  controller ([An administrator can end a removal's wait](#an-administrator-can-end-a-removals-wait)).

## An administrator can end a removal's wait

- `torngat member remove <node>` and `torngat node force-remove <node> <role>` stop the cluster's wait for a removed
  membership whose node never reported it cleared: a node that is gone, or a membership that ended before
  [the release where a node is made a member again only once it cleared its old
  membership](#a-node-is-made-a-member-again-only-once-it-cleared-its-old-membership). Nothing is erased on the node:
  they show what its machine may still hold (for a former controller, the cluster CA's key and the platform key, not
  revoked) and ask you to type the node's name. Then the node can be removed; it is made a member again only once it
  reports that it holds nothing. See
  [End a removal's wait from the controller](nodes.md#end-a-removals-wait-from-the-controller).
- `torngat node removals` lists the removals that wait, of every node; `--ended` (or `torngat member list
  --removed`) those that ended, how, when and by which administrator key.
- **Update the controllers before you use these commands.** A controller of an earlier release does not know the calls:
  the client says `the controller runs a release without this command: update the controllers first`. Nodes need no
  update. Read by an earlier client or controller, the entries of `status.role_removals` and of the member list are
  as before.
- A removed membership left by a `torngat member renew` made before the member gate (an earlier release made the node
  a member again while that one waited) cannot be ended while the node holds its current membership: it ends once that
  one is removed and cleared too, or by `torngat member remove` then.

## No process debugs another or opens its memory; the node daemon is bounded (breaking)

Every image, development builds included, now keeps processes on a node from reading each other's memory with
`ptrace`, `/proc/<pid>/mem` or `process_vm_readv`, root's included, and bounds the node daemon. A root login, the
system manager and the node daemon keep another way to the controller's memory (they can change and restart its
unit). See [what
protects the controller](install.md#what-protects-the-controller).

- Debuggers no longer work on a node, for any process and as root too (`kernel.yama.ptrace_scope = 3`, set before the
  root is mounted). The kernel is locked down in confidentiality mode (`lockdown=confidentiality` on the signed
  command line), debugfs and tracefs are not mounted, core dumps are off, and the boot check waits for these and for
  no swap: a node with swap on fails its boot check.
- `torngatd.service` runs as root bounded to `CAP_NET_ADMIN`, `CAP_SYS_ADMIN`, `CAP_SYS_RAWIO` and `CAP_IPC_LOCK`,
  with no new privileges, a list of devices, and none of the system calls that debug another process or read its
  memory (`ptrace`, `process_vm_readv`, BPF and the like fail with "Operation not permitted"), no `fanotify`, none
  of the new mount calls (`open_tree`, `fsopen` and the like) and no user namespace (`unshare -U` fails under it),
  so that it cannot go around other users' file modes. It is in group `tss`, the TPM's (`/dev/tpmrm0` is `tss:tss`
  0660): without it (images built with the bound before this change) `torngatd` could not open the TPM and
  restarted in a loop with "Permission denied" on `/dev/tpmrm0` on every node with a TPM. Its local socket is
  now made by `torngatd.socket` (same path, owner, group and mode as before), started and stopped with it. The ZFS,
  md and loop modules are loaded by `torngat-zfs-load.service` before `torngatd` starts, not by `torngatd.service`
  itself.
- An instance's state directory is now mode 0711 and its console log 0606 (they were 0700 and 0600), so that
  `torngatd` reaches the log. A deleted instance's state is removed by a short unit
  `torngat-vm-forget-<uid>.service` as the instance's own user, then by `torngatd`.
- The metadata table's directory, `/run/torngat-meta`, is made by `torngatd.service` (mode 2750, group
  `torngat-meta`), not by `torngatd` itself.

Install the new image on every node (the platform extension alone gives the bound without the kernel's settings, and
`torngatd` does not start on a base image without the group `tss`).

## A node reports what it holds of the store's membership

- The node's status has `status.membership`: the membership it holds (`held`), or one that ended and whose
  controller's directory was emptied (`cleared`), or not yet (`clearing`, with a reason): see
  [Clear a standby's copy](nodes.md#clear-a-standbys-copy). A controller of the previous release ignores the field; a
  node of the previous release sends none. From the next release on, the controller decides from it (below).
- Every end of a node's membership (told to leave, told to join under a later number, or a controller's `left` after a
  recovery) now writes in `/var/lib/torngat/node.json` the mark that `torngatd member reset` already wrote
  (`cleared_member`). A node then no longer joins again under the number it left, or a lower one: it is given a new
  number (`torngat member renew`, or the role given again).
- `torngatd controller-wipe` (the unit `torngat-controller-wipe.service`) syncs what it removed before it ends, and
  ends with its own exit status when it refuses: 77 without the controller program's evidence that the membership
  ended, 75 while another process holds `/var/lib/torngat-controller`, 78 while a recovery is cut short; 1 for any
  other failure. Any `torngatd` command refused because another process holds the state directory it takes itself
  (`torngatd run`, the controller program, `controller-wipe`, an offline command's node half) now ends with 75 (it
  was 1). An offline command (`member reset`, `recover-store`, ...) whose work in `/var/lib/torngat-controller` is
  refused so still ends with 1, with the message.

## The controller runs as a program of its own (breaking)

On a controller, and on a node that keeps a copy of the store, the store, the keys, the certificates and the API, control
and join endpoints now run in the controller program, `torngat-controller.service` (`torngatd controller`), as the user
`torngat-controller`, never root. The node's agent, `torngatd.service` (`torngatd run`), starts and stops it.

- What the controller keeps moved from `/var/lib/torngat` to `/var/lib/torngat-controller`: `store/`, `pki/`, `keys/`,
  `member/`, `uploads/`, `replaced/` and `recover.json`. `/var/lib/torngat` keeps `node.json` and the node's identity.
  No migration: install a cluster afresh with this version.
- Logs: the controller's are in `journalctl -u torngat-controller`, the agent's in `journalctl -u torngatd`.
- Commands run with the controller stopped (`torngatd member reset`, `recover-store`, `restore`, `new-recovery-code`,
  `set-admin-key`): stop both, `systemctl stop torngatd torngat-controller`, then `systemctl start torngatd`
  after (it starts the controller program). Run them as root, as before. Since the release whose agent runs
  under AppArmor profiles, mask the agent first and unmask it before the start
  ([The programs of a node](nodes.md#the-programs-of-a-node)).
- `init`, `restore`, `new-recovery-code`, `set-admin-key`, `recover-store` and `member reset` do their work in
  `/var/lib/torngat-controller` as the user `torngat-controller`, under the controller program's restrictions; nothing
  to type differently. They refuse while any process of that user runs, and take no `--data` other than
  `/var/lib/torngat`. Nothing in `/var/lib/torngat-controller` is root's, so nothing there needs to be given back to the
  controller's user.
- An `init`, or a `restore` on an empty `/var/lib/torngat`, cut short is refused when run again, naming both
  directories to remove (`/var/lib/torngat` and `/var/lib/torngat-controller`). The backup `restore` opens has no new
  size limit.
- Options of the API and the endpoints (`--api`, `--api-tls`, `--control`, `--join`) are the controller program's: set
  them in a drop-in of `torngat-controller.service` ([install](install.md)).
- While a recovery is cut short (`/var/lib/torngat-controller/recover.json`) the controller program refuses to start and
  is started again every 2 seconds; the agent runs on. The node's status shows it: `status.controller_refusal` is
  `recovery_cut_short` (the program's own word, read from its exit status, 78) until the program runs again.
- The base image must have the `torngat-controller` user (made at boot by `systemd-sysusers` from the image): on an
  older base image the agent runs on and logs that the user is missing, nothing starts the controller's unit, and the node acts
  on no membership of the store. Install the node again from this release's host image: that erases it, so
  [back up first](backup.md#before-you-install-a-controller-again).
- `torngat-install-extension` restarts the controller program too, after `torngatd`.
- The controller program is started again 2 seconds after any failure, without a limit.
- A host update's trial boot is marked good on a member of the store only when the controller program has also run
  without restarting for 30 seconds.
- The controller program keeps its own copy of the node's membership (`member/membership.json`) and runs on it while
  `torngatd` is stopped or restarting.
- A member told to leave whose copy of the store has had no leader for a minute no longer leaves by itself: it leaves
  once the store, or a controller, says that it was removed. A member removed while it was stopped is told so by a
  controller once it starts again, if it reaches one from its recorded address. Otherwise (after `recover-store` on
  another controller while a former controller has not answered, a standby stopped for more than 30 days, a member
  whose address changed, a node whose copy of the store cannot start, or a node that was deleted) run
  `torngatd member reset` on it: until then it keeps its copy of the store, and a former controller also the keys a
  leading controller holds. With those keys anyone can sign certificates for the cluster and read the secrets made
  from the platform key, and removing the node does not revoke them: when you remove a controller that is
  decommissioned, stolen or no longer trusted, run `torngatd member reset` on it at once; if its disk cannot be
  trusted, treat the cluster's CA as exposed.
- Each membership has a member key of its own (`member/peer-<number>.key`), removed when the membership ends.
  **Breaking:** the member key of the previous version (`member/peer.key`) is not read: install the cluster afresh
  with this version (no migration).
- The controller program and the agent of the previous version refuse each other (a new local protocol number):
  update both together, as the host image and the platform extension do.

## A node runs instances only with compute (breaking)

- The controller now tells each node its roles, and the node keeps them (`/var/lib/torngat/roles.json`). It runs
  virtual machines, their network and their consoles only when it has `compute`, or while it still has instances of
  its own; storage, imports and the rest work whatever its roles. See [What a node runs from its
  roles](nodes.md#what-a-node-runs-from-its-roles).
- **Update the controllers first, then the nodes.** An updated node keeps no roles yet: with instances of its own it
  keeps running and managing them, without any it starts without the instance side. An updated controller tells it
  its roles within seconds, and a node with `compute` then starts its agent again with it (in the same process, its
  instances untouched). Under a controller of the previous version an updated node is told nothing (its log says
  `this controller sends no roles: update the controllers`): it manages the instances it has, also after a restart,
  but takes no new ones once its last instance is gone, until its controller is updated.
- This holds for the controllers' own nodes too: an updated controller with `compute` and no instance, while a
  controller of the previous version still leads, runs no instance side until an updated controller leads.
- A node of the previous version under an updated controller works as before.
- Taking `compute` away never stops an instance, unless the removal was forced: the node keeps the instance side
  until its last instance is gone, and meanwhile starts none.
- Going back to the previous version: nothing to undo (`roles.json` is ignored by it).

## Nodes follow the controller that leads

- Each node keeps a list of the controllers (`/var/lib/torngat/controllers.json`) and goes to the one that leads the
  store: leadership can move between controllers without leaving the nodes unserved. Every node must reach port 7443
  of every controller. See [More controllers](nodes.md#more-controllers).
- A controller that does not lead refuses the nodes' calls and names the one that leads. Update the controllers first,
  then the nodes: a node of the previous version keeps dialing the one address of its `node.json`, and is served only
  while that controller leads.
- New: `torngatd set-controller <host>:7443`, for a node that can reach no controller of its list.
- Joins work at any controller: see [Joins and consoles through any controller](#joins-and-consoles-through-any-controller).

## The API on every controller

- Every controller answers the API: one that does not lead checks your key and sends the client to the one that
  leads (`307`). The machine you administer from must reach port 8443 of every controller, and 8444 since
  [the operators' API has its own](#the-operators-api-has-its-own-port-name-and-certificate-breaking).
- `torngat --api` takes several addresses (comma-separated, or `--api` again; `TORNGAT_API` too) and tries the next
  one when nothing was done at one (it cannot be reached, or answers `503` with `Retry-After`, `429`, or `503` to a
  read);
  after a round where every one said there is no leader, it waits up to 2 seconds and tries the list once more. A
  change answered `503` otherwise, or sent and not answered, is the answer: it may have been made, read before
  sending it again. Update the
  client with the controllers: a client of the previous version follows no redirect, and gets an error from a
  controller that does not lead.
- A controller of the previous version that does not lead still answers `503`, without `Retry-After`: the new client
  passes it over for a read, but a change answered so is the answer (it cannot be told from a change whose outcome is
  unknown). So while controllers of both versions run, a controller of the previous version first in the client's
  list stops every change: update the controllers first, or put the leader first in the list.
- With several controllers, the network API listener must stay on each controller's peer address at port 8443 (or
  every address, the default): the others send the client there. `torngatd run` warns at start otherwise.
- An SSH tunnel to a controller's loopback listener works to the controller that leads only; `torngat` run on
  another controller follows the redirect to the leader's port 8443 if that machine reaches it.

## Standbys answer the API

- A standby controller now answers the API on ports 8443 and 8080 (on the node itself), as a controller that does
  not lead: it answers the version and sends every other request to the controller that leads (`307`). Open port
  8443 of each standby to the machine you administer from if you want to list it in `torngat --api`; nothing
  else needs it. (Since [the operators' API has its own port](#the-operators-api-has-its-own-port-name-and-certificate-breaking),
  these are 8444 and 8081, and `--platform-api`.)
- Its certificate for the API comes from the controller that leads. Update the controllers before the standbys:
  under a controller of the previous release, a standby of this release answers no API and its log says so once
  a minute; it keeps its copy of the store as before, and answers the API once the controllers are updated.
- A controller member that is not yet a voter answers the API the same way until it runs the controller's
  services; once it does, it uses its own certificate and deletes the one the leader gave it.

## Joins and consoles through any controller

- `torngatd join` works at any voting controller: one that does not lead passes the connection on, unread, to the
  one that leads (port 7444), where the node checks the certificate and sends its token, inside TLS. Each
  controller must reach port 7444 of the others, and its join endpoint (`--join`) must stay on its peer address at
  port 7444 or every address (the default); `torngatd run` warns at start otherwise. See
  [More controllers](nodes.md#more-controllers).
- While controllers of both versions run, join at a controller of this version (or at the leader): one of the
  previous version that does not lead answers `UNAVAILABLE` "retry", as before, and passes nothing on. A leader of
  the previous version serves a passed connection as any other.
- `torngatd renew` takes `--controller HOST`. A renewal sent to a controller that does not lead is counted by the
  leader under that controller's address (for IPv6, its whole /64, shared with every node and controller in it), one
  attempt a minute shared by every renewal through it: name the leader when renewing many nodes at once ([renewal tokens](nodes.md#a-node-whose-certificate-has-expired)).
- A console session ends when the controller that holds it stops leading: a close frame with code 1012 when the controller stops leading, also when the node's side ended first (a session the guest or node ends closes a little over 1 s later), "this
  controller no longer leads: open the session again". It closes with 1012 too, "the console was cut off: open the session
  again", when the node's agent stops or restarts, or the controller loses its connection to the node. Open it again: the controller you ask sends you to the new
  leader (`307`), and just after the change it answers `503` for a few seconds, until the node is connected there.
  What the guest wrote meanwhile is in the console output. A WebSocket client must follow the `307` itself: see
  [the user guide](../user/README.md).

## Any controller can be removed

- The first controller (where you ran `torngatd init`, or the one a restore made) is no longer special: taking the
  role `controller` away from it is accepted under the same rules as for any voter (not the last voter, and the
  others must keep a majority that answers). See [Removing a controller](nodes.md#removing-a-controller).
- A controller being removed while it leads hands leadership to the voter of the lowest number that is caught up and
  answers (before: to the first controller when it could).
- A controller leaves (writes the role of a plain node and deletes its copy and keys) only once its list of
  controllers names another one. A plain node whose `node.json` has no controller address (the first controller,
  after it left) goes to the first other controller of its list.
- **Update every node before you remove a controller**, the first one above all: a node of a version before
  [Nodes follow the controller that leads](#nodes-follow-the-controller-that-leads) dials only the address of its
  `node.json`, and is served by no controller once that one is removed.
- **Update every controller before you remove the first one**: a leading controller of the previous version refuses
  the removal; the first controller, removed while it leads, may hand leadership to a voter of the previous version,
  which then refuses to take it out until that voter is updated; and a first controller of the previous version,
  once removed, refuses to leave (it logs an error at
  each try and keeps its copy and the keys until it is updated, or cleared with `torngatd member reset --controller
  <host>:7443`).
- A controller member removed while its `torngatd` was stopped now finishes its leave once it is started again, as
  any controller: once its list of controllers names another one (#241, the known gap of
  [More controllers](#more-controllers-they-learn-take-the-keys-and-vote)).
- The error `the store does not record its first controller` on a removal is gone, and so is the wait of a ready
  controller to be made a voter in such a store.
- **Not supported**: a store set up by a version from before member records (it has no member id counter). A
  controller of such a store does not start its services: it logs `the member id counter is missing or cannot be
  read` and tries again. Nothing converts such a store.

## Recover a controller after the loss of most controllers

- New: `torngatd recover-store`, on a stopped controller that remains when most voters of the store are lost for good.
  It keeps the cluster (same uid, CA and keys) with what that controller's copy of the store holds, makes it the only
  voter, ends the other memberships, takes the controller roles away from other nodes, drops join and renewal tokens
  and keeps only the administrator key given. It refuses while another voter answers. `--show` prints what the copy
  holds and changes nothing. See [A cluster that lost most of its controllers](backup.md#a-cluster-that-lost-most-of-its-controllers).
- The recovered controller calls the other controllers until each stands down: one whose own copy has no working
  leader, or a leader newer than the recovery, leaves and is wiped at its next start; one whose leader has led since
  before the recovery refuses it, and the recovered controller then stands down for good (`recover.json` phase `void`:
  it serves no store and no API, its control endpoint sends nodes to that leader; `torngatd member reset` clears it).
  The leader an old controller follows is called too, also one the recovered controller does not know. If the
  recovered cluster grew and leadership moved, it is handed back to the recovered controller while old controllers
  wait (not once the recovered controller is being removed: nobody calls them then, reset them by hand). An old side that removed the recovered controller refuses its calls before TLS: logged as an error, nothing
  stands down. See [The other controllers](backup.md#the-other-controllers).
- A controller or standby leaves on an instruction only when its own copy of the store confirms that its membership
  ended, or after a minute without a working leader (log: `not acted on, tried again`).
- Peer protocol: a new call, `Recovered`. A controller of the previous version refuses it as unknown: it is not
  told, so upgrade every controller before you recover one.
- A restore no longer carries a recovery record of the backup's cluster.
- While a recovery is cut short (`/var/lib/torngat/recover.json`), `torngatd run`, `member reset`, `set-admin-key`,
  `new-recovery-code` and a restore in place refuse: run `torngatd recover-store` again.

## Restore on any machine, in place, and with several controllers

- `torngatd restore` takes a backup of a cluster with several controllers, voting or not: every membership of the
  backup ends, and the restored node becomes the only voter under a new member number (no longer member 1). Every
  other node loses its role `controller`.
- It also runs in place on a stopped node of the cluster (a controller, a standby or a plain node): the node keeps its
  name, key and volumes; its old store is moved to `/var/lib/torngat/replaced/`. Refused when
  the node's CA is not the backup's, or when its key is in a file while the cluster requires TPMs. `--name` names the
  node on an empty directory. See [Restore](backup.md#restore).
- Backups now record their cluster's identity (backup format 2). Backups of the previous version still restore; the
  previous version refuses a backup made by this one.
- Renewal tokens of nodes are not restored: a node whose certificate expired joins again.
- `torngatd member reset` works on a former controller, after a typed `yes`: it makes it a plain node and deletes its
  keys (`--controller <host:port>` on the first controller). `--replaced` deletes the copies a
  restore in place set aside. See [Clear a standby's copy](nodes.md#clear-a-standbys-copy).
- The store records which member is the first controller, in place of taking member 1 for it. A cluster set up by the
  previous version has none until it is restored from a backup or set up again; nothing reads it to decide
  anything since [Any controller can be removed](#any-controller-can-be-removed), so an update needs no restore for it.
- A node of the previous version that held member 1 (the old first controller, reset and following a restored
  cluster) refuses the controller's leave of that record and logs an error at each try, harmlessly: update it.

## The administrator's key replaces the admin token

The API no longer takes a bearer token. The administrator is whoever proves, with a TLS client certificate, a key whose
fingerprint the cluster keeps ([Administrator keys](cli.md#administrator-keys)). No node holds a credential of the
administrator any more: the key is made and kept on the administrator's own machine.

- `torngatd init --admin-key <fingerprint>` is required: run `torngat admin-key new` on your own machine first. `init`
  writes no `admin-token` file. It prints the CA's fingerprint, and the `torngat ca download` command that takes the CA
  certificate from the cluster against it ([Connect](cli.md#connect)).
- The client's `--token-file` (`TORNGAT_TOKEN_FILE`) is gone: `--key-file` (`TORNGAT_KEY_FILE`, default
  `~/.config/torngat/admin.pem`) takes its place. On a controller there is no default credential any more. A request
  with `Authorization: Bearer` is refused like a request without a key; the header is not read.
- `torngatd new-admin-token` is gone: `torngatd set-admin-key` takes its place ([below](#set-the-administrators-key-on-the-node)).
- `torngatd restore` takes `--admin-key` every time, on an empty directory and in place: the restored cluster takes
  that key alone, never the backup's keys ([Restore](backup.md#restore)).
- `admin-token` and `admin-token.new` files are no longer read or written; `torngatd member reset` still deletes them.
- `torngatd set-admin-key` deletes the admin token's digest from the store, and `torngatd restore` leaves it out of
  the restored store: a `torngatd` of an earlier version then refuses to start on that store, instead of taking the
  old token again.
- **After this update an existing controller does not start**: `torngatd run` stops, saying that its store holds no
  administrator keys. On a controller that is the only voter, stop `torngatd`, run `torngatd set-admin-key` with your
  new key's fingerprint, and start it. A cluster with several voting controllers cannot be given a key this way
  (`set-admin-key` refuses there): stop every controller for good, [restore](backup.md#restore) a backup with
  `--admin-key` on one machine (in place or on a new one), then make the others standby controllers again; or set the
  cluster up again. A backup made before this update restores with `--admin-key`, as every restore.

## Set the administrator's key on the node

`torngatd set-admin-key <fingerprint> [--name NAME]` replaces every key the cluster keeps by this one (named `admin`
by default). It is the way back when every key is lost. It works only while the controller is the only voting
controller of the cluster (standby controllers do not count). On the controller, as root, with `torngatd` stopped
(instances keep running):

```sh
systemctl mask --runtime torngatd
systemctl stop torngatd torngat-controller
torngatd set-admin-key torngatk1-sha256:...
systemctl unmask --runtime torngatd
systemctl start torngatd
```

The mask keeps anything from starting the agent meanwhile; a start before the unmask is refused, and a reboot
unmasks it ([The programs of a node](nodes.md#the-programs-of-a-node)).

It refuses, and changes nothing, while `torngatd` runs, on a node that is not the controller, and when the cluster has
more than one voting controller: a lost key on such a cluster means a [restore](backup.md#restore) with `--admin-key`.
If the store does not confirm the change, it says so: run it again.

## The admin token and the TPM vendor roots are kept in the cluster

The cluster keeps the TPM vendor roots (the CA certificates given to `torngatd init --tpm-ca`) and the admin token's
digest (what checks the token, not the token) in its own state; backups carry them. (The admin token has since been
replaced: see [The administrator's key replaces the admin token](#the-administrators-key-replaces-the-admin-token).)

- **After this update an existing controller does not start**: `torngatd run` stops with a message saying that the
  controller was set up by an earlier version. Setting it up again (`torngatd init`) makes a **new cluster**, with a
  new CA and a new platform key: every node must join it again, and the data on the old cluster's encrypted volumes
  can no longer be read. To keep that data, stay on the earlier version (or restore with it) until the cluster can be
  made again.
- A backup made by an earlier version is not restored: `torngatd restore` refuses it, with the same explanation,
  before it writes anything. Make a new backup once the controller is set up again.
- TPM makers' certificates can no longer be added after `torngatd init` (`/var/lib/torngat/pki/tpm-roots` is no longer
  written or read). For a TPM whose maker's certificate the cluster does not have, make its join token for that TPM
  (its pin from `torngatd tpm-pin`, as `ek_sha256`).

## The cluster level

The cluster keeps a **level**: the release, `year.release` (for example `2026.1`), that every controller and standby
controller of the cluster runs. `torngatd init` sets it to its own release. The controller that leads raises it, within
a minute, once every current member reports that release or a higher one; a member that has not reported a version
(its node is not known, has not reported, or reports something that is not a version) keeps the level where it is, and
so does a member that is down, which counts as the release it last reported. The level is never lowered, and a
controller never raises it above its own release. Today the level decides one thing: the number of the protocol that
the controllers and standbys use between themselves.

```sh
torngat level show      # {"level": "2026.1", "hold": false}
torngat level hold      # keep the level from rising
torngat level unhold    # let it rise again
```

Today no level changes what the members send to each other: every level uses the same protocol. The hold exists so
that a later release, which may change what the members say to each other at a higher level, can be taken back: hold
the level before updating the controllers, and take the hold off once the update has proved itself; the level then
rises as soon as every member runs the new release. A level that has risen is not lowered by going back, and a
controller refuses to start on, or to restore a backup of, a level above its own release: the message names both
releases, and you use a release at least that of the level.

The level does not rise while a member's node is on a trial boot of a new host image (see [Two copies of the operating
system](#two-copies-of-the-operating-system)), or while its last update failed or is unknown: it rises once the new
image is kept. Update one release at a time, and take the hold off (`torngat level unhold`) before the next update.

**A controller does not start: "holds the cluster level X, above this release"**: the cluster's level rose to a release
newer than the one this controller now runs, usually because the machine went back to the previous host image after the
level rose. Start the newer boot entry from the boot menu (the machine keeps both copies of the image), or install the
newer release; a controller never lowers the level. A message that says the level asks for a peer protocol this release
does not accept means the same: the controller is more than one release behind, and has to be updated one release at a
time.

A controller or standby whose node reports an older release, or none, keeps the level where it is for as long as it
does: if the level seems stuck, `torngat node list` shows each node's agent version; update the node, or take its
role away. A standby controller is not added to the cluster (its record stays `adding`) while its node reports a
release below the level or none, or a peer protocol number (`status.peer_protocol` in `torngat node get`; a node that does not report one counts as 1) that does not accept the level's; the controller's log says so once.

- **After this update an existing controller does not start**: its store holds no level, and `torngatd run` stops with
  the message about a controller set up by an earlier version, as for [the admin token and the TPM vendor
  roots](#the-admin-token-and-the-tpm-vendor-roots-are-kept-in-the-cluster) (the same cost: setting it up again makes
  a new cluster). A backup made before this update is refused by `torngatd restore` for the same reason. A restore
  keeps the level the backup holds.

## Boot attestation at join

A node now proves, at join, what it booted: Secure Boot on, the firmware's Secure Boot lists holding only certificates
you accept, and every boot component verified by a certificate you accept (see [Boot attestation](nodes.md#boot-attestation)). The
node keeps the key its TPM proved at join beside its node key, and the controller records it.

What to do:

- A cluster made by an earlier release has no boot attestation setting: it then counts as required while TPMs are, with no
  certificate accepted, so no node can join. Before you join a node, set it: `torngat boot set-required false`, accept
  the certificates of your boot with `torngat boot add-signer` (those you enrolled with `torngat-enroll-secure-boot`, in
  `pk`, `kek`, `db` and `boot`), then `torngat boot set-required true`; or leave it not required to keep joining as
  before.
- Nodes that joined before cannot prove their boot (their check says `cannot_prove`, `no_attestation_key`). Nothing
  refuses them today. To give one the key, [remove](nodes.md#remove-a-node) it and join it again with this release.
- A node of an earlier release cannot prove its boot: while boot attestation is required it cannot join. Install this release
  on it first.
- Do not go back to an earlier controller once a node has joined with boot attestation: that version cannot read the node's
  identity and refuses it (join it again after going back).

## An older platform extension is refused

`torngat-install-extension` now refuses a platform extension older than the one the node runs, and one whose
version it cannot read, and says so; nothing changes on the node. Installing the same version again still works.
See [Updating the platform](#updating-the-platform).

## Standby controllers: the role and the store's members

A node can be given the role `standby-controller` (see [Standby controllers](nodes.md#standby-controllers)). The node
becomes a member of the controllers' store, shown in `status.member`, and holds a copy of the store that follows the
controller's; taking the role away removes the member and its copy. Members speak to each other on port 7445 (allow it
between their peer addresses). `torngatd init` records its node as the first member, at the address given with
`--peer-address`, which `init` now requires (an earlier version let you leave it out and set it later; see
[A controller's peer address is required](#a-controllers-peer-address-is-required-breaking)). A standby's address is
by default the node's address as the controller sees its connection; behind address translation or a proxy give the
node's own address, since a member listens on it. It can be corrected while the membership is `adding`. A node that
becomes a standby, or stops being one, restarts `torngatd` once (its instances keep running).

- A cluster made by an earlier version has no record of its members: the role is refused there (make the cluster
  again with this version, as for any change before the first release).
- A node that is a member cannot be removed until its membership is `removed`: take its role away first, and wait
  until `status.member` is gone (seconds).
- A controller set up by an earlier version is not run by this one (`node.json` has no membership section): set it
  up again, as for any change before the first release. `torngatd init` and `torngatd restore` write that section.
- `node.json` of every controller, and of a node that is a standby controller, holds its membership: the previous
  version does not read it, and does not start there.
- Node status shows, besides the membership, the address the node's connection to the controller comes from
  (`status.control_address`). A connection from the node itself (loopback, the agent of a controller's own node) is not
  recorded: the node keeps the address it had, or shows none.
- `torngatd restore` brings back the memberships of the backup, with the restored controller as member 1 for its new
  identity (at `--peer-address` if given); the standbys' memberships end, and only the nodes named with
  `--keep-standby` keep the role (the restored controller makes them members again); a backup made before
  memberships existed had member 1 without a peer address unless one was given; now it must be given (see
  [Restore](backup.md#restore) and
  [A controller's peer address is required](#a-controllers-peer-address-is-required-breaking)).
- **Before updating to this version** a cluster that was restored from a backup by an earlier version: that restore
  left the role `standby-controller` on the old standbys while it ended their memberships, and this version makes
  every node that holds the role a member again by itself. First take the role away from every node that holds it and
  has no membership, or one that is `removing` (`torngat node list`, and `status.member` in
  `torngat node get <node>`).
- A controller membership being removed (`removing`) that has no peer address kept new members from being
  added until a later version finished its removal; every controller now has a peer address (see
  [A controller's peer address is required](#a-controllers-peer-address-is-required-breaking)).
- A backup taken by this version and restored by the previous one: member 1 keeps the dead controller's key (the
  previous version does not rewrite it), and once rolled forward to this version it fails closed (no member
  certificate for the restored node): restore it again with this version.

Going back to the previous version: **take the role `standby-controller` away from every node first.** The previous
version ignores the memberships and the new status fields, but it does not know that role, so it cannot read a node
that holds it, and then:

- the API fails on that node (`node get`, and `node set-roles` too, so the role can no longer be taken away there) and
  on every page of `node list` that includes it;
- the controller's pass that gives and frees instances' addresses fails at every pass, for every instance of the
  cluster;
- that node's registration, certificate renewal (also with a renewal token), volume keys and target host version are
  refused, and no instance is placed on it.

Other nodes keep their connections, heartbeats, volume keys and placements.

## More controllers: they learn, take the keys and vote

The role `controller` now has an effect on a node other than the first controller: the node becomes a controller
member of the store, receives a copy of it, and then, once, the two keys a leader needs, after it proved what it
booted. It then restarts `torngatd` to run the controller's services, and the leading controller makes it a voter (see
[More controllers](nodes.md#more-controllers)).

- The nodes and the API still use the first controller's address. If leadership moves to another controller, the
  nodes are not served and the API answers `503` until the first controller leads again; more than one controller is
  for testing in this version.
- Two voters tolerate the loss of none: with two controllers, either one down stops every change. Three or four
  tolerate one. Add controllers one at a time; `torngat member list` says how many voters may be down, and warns
  while there are exactly two that losing one for good means a restore.
- With more than one voter, `torngatd new-admin-token` (now `set-admin-key`) and `torngatd new-recovery-code` are refused (they work on a
  controller that is the only voter of its store). `new-recovery-code` was not refused before.
- A controller's `torngatd` now keeps its node's agent running while the controller's services cannot start because
  no leading controller is known or answers, and tries them again every 30 seconds, instead of stopping. Its copy of
  the store and its peer port stay up meanwhile, so a voter keeps voting while it waits. A fault of the node's own (a
  key or certificate file, a stored setting) still stops it, as before. Once the cluster says that its membership is
  over, it stops trying and waits to be told to leave.
- A controller that starts to vote deletes the controller certificate the leading controller issued it while it did
  not vote (it signs its own); a copy taken before stays valid until it expires.
- A voter whose removal cannot be made yet (the other voters have no majority that answers) stays `removing` with
  no time limit and is removed once they do. A node told of a later membership of its cluster while it runs as a
  controller now ends the one it holds, as other nodes do.
- Known gap: a controller member removed while its `torngatd` is stopped never finishes its leave once that is
  started again. Stop it and run `torngatd member reset` on that node (see
  [Troubleshooting](troubleshooting.md)). A later version closes this (#241).

- The node must hold its key in its TPM, and the cluster's boot setting must name certificates in its `boot` and `db`
  lists. Otherwise `torngat node set-roles` refuses the role and says why.
- A node made a controller holds the cluster's CA key and platform key as files readable by root only; more than one
  controller is for testing in this version.
- A standby controller given `controller` in place of its role keeps its membership and number.
- Taking `controller` away from the first controller is refused (not possible in this version). Taking it away from
  another controller member removes its membership, a voter's too (refused for the last voter, and while the other
  voters would not have a majority that answers); the node deletes its copy and the keys.
- `torngat node set-roles <node> controller` on a node that does not pass these checks was accepted by the previous
  version and did nothing; it is refused now.
- `torngat member list` says under the table what each controller member waits for.
- `torngatd member reset` clears a controller member and deletes the two keys it was given; it was refused on the
  first controller (see [Restore on any machine](#restore-on-any-machine-in-place-and-with-several-controllers)).
- `torngatd restore` ends the memberships of the controller members of the backup and takes their role
  `controller` away; a backup with a second voting controller was refused (restored since: see above).
- A node of the previous version cannot become a controller member: update it first. A controller of the previous
  version does not give the keys (it answers that it does not know the call).
- Going back to the previous version: once the keys were given to one controller member, the previous version cannot
  read that member's membership (it holds the mark of the keys given). Every member operation of the cluster then
  stops on the previous version (adding, removing and renewing members, the member list, the peer connections that
  check memberships), and a controller member's `torngatd` does not start on it (its membership section is a
  controller's on a node that is not the first controller). Taking the role away does not help then: the ended
  membership is kept for good, with its mark. Going back after a controller member was given the keys is not
  possible in this version, not even by restoring a backup taken after the first delivery with the previous version
  (it refuses the same membership); a backup taken before the first delivery restores. Before the keys were given to any controller member (`torngat member list` shows no controller member
  that holds them or waits for its report), take the role `controller` away from every node but the first, and wait
  until `torngat member list` no longer lists them; then go back.

## Members of the store use a key of their own (breaking)

The controllers and standby controllers now talk to each other with a key made for that purpose, not with the
node's key. Each member makes it the first time it joins the store (or at `torngatd init` or `restore`) and keeps
it in `/var/lib/torngat/member/peer.key`, readable by root only. The leading controller records that key for the
member the first time it gives it a certificate and never gives a certificate for that member to any other key.

- A member renews its certificate with the leading controller over the members' own connection (their peer
  addresses), before it expires. A member whose certificate expired (its node was off more than 30 days) asks through its
  node's connection again, for the same key.
- A standby that leaves the store deletes its key, and so does `torngatd member reset`. A join cut short keeps
  it, to ask again with it.
- The member key is a file, not a key in the TPM: whoever can read the node's `/var/lib/torngat/member/` as root
  can use it until its certificate expires. Keep that directory as safe as the node's other key files.
- Before you update, make a backup ([Back up](backup.md#back-up)): once updated, a controller of a store made by
  the previous version cannot run, so it cannot make one any more. Setting the cluster up again without a backup
  loses its store.
- Then install every controller and standby controller again from this version, restore the backup on one
  controller ([Restore](backup.md#restore): the restored controller's key is recorded), and run
  `torngatd member reset` on each old standby controller before you give it the role again. A member of the
  previous version cannot get a certificate from a controller of this version (it sends no key of its own), a
  member of this version cannot renew with a controller of the previous version, and the members of a store made
  by the previous version have no recorded key and cannot connect to each other on this version.
- `torngatd recover-store` refuses a store whose voters have no recorded member key (one of the previous version).

## The keys a leader needs travel on the members' connection (breaking)

A node made a controller now receives the cluster CA's key and the platform key from the leading controller over
the members' own connection (their peer addresses, port 7445), authenticated with its member key, and no longer over
its node's connection to the controller. The conditions are the same as before (the node proves what it booted
during the request, once per membership), and the membership's recorded member key must be the one the request is
made with.

- Port 7445 must be open between the new controller and the leading controller, as it already is for the copy of
  the store.
- Update every controller together: a controller of the previous version does not give the keys this way, and a node
  of the previous version asks for them in a way this version no longer answers. A node waiting for the keys during
  a mixed update asks again by itself once both run this version.
- Messages a refused node may log are listed under [Controller members](troubleshooting.md#controller-members).

## Connections resist later decryption by a quantum computer

Every TLS connection of the platform (nodes to the controller, joining, the API and the `torngat` CLI, image
downloads) now offers a post-quantum key exchange first: X25519 combined with ML-KEM-768
(NIST FIPS 203). Traffic recorded today between two programs of this version cannot be decrypted later by a quantum
computer. Nothing to do: certificates, keys, join tokens and files on disk are as before. Certificates and signatures
stay classical: they protect against someone impersonating a node or a controller today, and are planned to change
separately.

What each connection uses while two versions run side by side (during an update, a node updated before its
controller, or an older CLI):

| Both ends | Key exchange |
|---|---|
| this version | X25519 + ML-KEM-768 |
| a client of the previous version, a server of this version | P-384 (classical) |
| a client of this version, a server of the previous version | X25519, as before (classical) |
| one end that speaks only TLS 1.2 | P-384 if the client offers it and the server runs this version; X25519, P-256 or P-384 as before otherwise (classical) |
| an image server on the Internet | what that server supports: many offer only classical exchanges |

Every mix connects. Only a connection whose two ends run this version gets the post-quantum protection, so update
every controller, node and copy of the CLI to get it on every connection. The first connection of a running program
to a peer that it last saw on the previous version, and that has been updated since, takes one more round trip; the
next ones do not. The same holds for a program of the previous version that connects to a peer of this version: its
first connection takes one more round trip (with the CLI of the previous version, every command:
each starts afresh).

TLS 1.2: `torngatd` (the controller's endpoints, the API, the node's connections and image downloads) accepts TLS 1.2
and 1.3, as before; the `torngat` CLI speaks TLS 1.3 only, as before. The post-quantum exchange exists in TLS 1.3
only.

The first message of each handshake is about 1.2 KB larger and can span two network packets. Firewalls or proxies
that inspect TLS must accept that; an image server behind a device that does not cannot be downloaded from, with no fallback
to a classical exchange.

## Deleting an instance takes two steps (breaking)

Until now `DELETE` on an instance removed it at once, whatever its node was doing. Now an instance that is on a node
stays, with the phase `deleting`, until its node has stopped it; only then does it disappear, its operation become
done, and its network address, memory and volumes get free (its boot disk is deleted then, unless it is set to be
kept). The call answers an operation. While an instance is `deleting` nothing can change it (`FAILED_PRECONDITION`,
"being deleted"), and a second delete answers the same operation. An instance that was never placed on a node is
removed at once, as before. A create still in progress ends `CANCELLED`.

What this means for you:

- An instance whose node is down, or does not answer, stays `deleting`, and keeps its address, its memory on the node
  and its volumes, until the node is back. **There is no way to force it yet**; it comes with the removal of a lost
  node. See [troubleshooting](troubleshooting.md).
- The node still counts the instance's memory until it is gone, and removing `compute` from a node is still refused
  while such an instance is on it.
- **Update the controller and every node together**, as for the [sync protocol](#controller-and-nodes-are-updated-together-the-sync-protocol-breaking):
  a node of the previous version never reports a `deleting` instance stopped, so its instances stay `deleting`.
  (That was for that release; from control protocol 1 on, see
  [Controllers and nodes of two releases work together](#controllers-and-nodes-of-two-releases-work-together).)
- **Every controller and every API server must run this version before any instance is deleted.** An API server
  of the previous version still removes an instance in one write, whatever its node does. A controller of the
  previous version can mark the delete's operation done while the instance still runs on its node, and a controller
  of this version then removes the instance and frees its address and volumes. Do not delete instances while
  controllers or API servers of two versions run together. Rolling upgrades are not supported yet; before they are,
  this will be made safe across versions.
- An instance whose stored object cannot be read (see the controller log, [troubleshooting](troubleshooting.md)) cannot
  be deleted through the API until it is restored from a [backup](backup.md) or removed from the store.
- `torngat instance delete` now says the instance is being deleted and names the operation (or that it was removed at
  once); `instance list` shows `deleting` as the phase.

## Controller and nodes are updated together: the sync protocol (breaking)

The controller and the nodes now talk another protocol. Before, the controller sent each node its whole wanted
state at every change. Now a node tells the controller what it holds, gets only the differences, then one message
per change. What a node does stays the same: once it has compared with the controller, it holds what the
controller wants there, with a few exceptions it keeps as they are and the controller's log names (an object the
node holds at a newer version than the controller's, one too large or one too many for a node, and, while the
controller cannot read some kind of object, what the node last received of that kind). An instance the controller does not want on a node (deleted, moved, or unknown to a
controller restored from an older backup) is stopped and removed there, with its console log and UEFI variables; its
disks stay. Volumes, pools and images the controller does not list are left on the node as they are: a volume is
deleted only while the controller lists it as being deleted.

**Update the controller and every node together.** A node of the previous version cannot follow the new
controller, and a node of this version cannot follow a controller of the previous version: until both run this
version, that node gets no changes at all: it registers, then its session ends (the other side does not offer
the stream it asks for, `controller session ended` in the node's log) and it tries again, over and over. Meanwhile
its instances keep running as they are and nothing new is started or stopped on it, but image imports on it stop and
the consoles of its instances cannot be opened; it catches up when both sides run this version. Going back to the
previous version means going back on the controller and every node, also together.
(That was for that release; from control protocol 1 on, see
[Controllers and nodes of two releases work together](#controllers-and-nodes-of-two-releases-work-together).)

What you see:

- In the controller's log, for each node that connects: `a node compared`, with how many objects it was sent
  (`puts`) and told to remove (`removes`). A node that was away a minute is sent what changed in that minute; after
  a controller restart, a node whose state did not change is sent nothing.
- In the node's log, for each instance it removes: `the controller does not want this instance here: it is stopped
  and removed, its disks stay`.
- `... it compares again` (a warning): the controller and a node found that they disagree, or the node fell behind;
  the node starts over at once. Once in a while is harmless; if it repeats for one node, look for an error line about
  that node just before it.
- A node is compared each time it connects (when `torngatd` starts there, after the controller restarts or changes
  leader, after a network cut: it tries again after 1 s, then up to every 20 s), and each time the controller asks it
  to start over (`... it compares again`). A change that does not reach a connected node makes the controller ask
  within a few heartbeats (they come every 2 s), or up to 10 minutes for a node that keeps disagreeing.
- After a [restore](backup.md#restore), each node is sent everything it should hold once (the restored store starts a
  new history), and the instances made since the backup are removed from it then.

Not changed yet: when `torngatd` itself restarts on a node, it starts from nothing and is sent everything it should
hold. The disks it no longer uses are not shown in the API yet: the pool's message counts them.

## A node that joins has no role (breaking)

Until now every node that joined got the role `compute` and instances were placed on it at once. Now a node that
joins has no role, and no instance is placed on it (it still receives image imports, and volumes and their keys on a
storage pool you created on it) until you run `torngat node set-roles <node> compute` (see
[Roles](nodes.md#roles)). Nodes already in the cluster keep their roles. `torngatd init` gives the first node
`controller` and `compute` unless you choose with `--roles`. Removing `compute` from a node is refused while
instances are assigned to it (draining does not exist yet).

Going back to the previous version: nodes that joined under this one keep no role, and that version has no command to
give one (remove and join them again, or upgrade again); a cluster made with `init --roles controller` cannot run
instances on its first node under the previous version.

## A node's target host version

A node's spec has a new optional field, `host_version`: the host image version the node is meant to run, set with
`torngat node set-host-version <node> <version>` (`none` clears it; see [Target host version](nodes.md#target-host-version)). In the API, a `PATCH` that
leaves `host_version` out keeps the target; `"host_version": null` (with the etag) clears it.
`torngat node list` has a new column, `TARGET`, beside `OS`. **In the version that added it, it had no effect beyond
being shown.** The command that writes a new image to a node and accepts only this version is described in the next
section.

Going back to the previous version: an older controller does not know the field and drops it from a node's record
the next time that node registers, so a target set under this version is lost and must be set again after the
return. Nothing acted on the target in that version, so there was nothing else to undo. The same happens while a
cluster is being updated: until every controller and API server runs this version, an older one can clear a target
without saying so. Set targets after the update is complete, and check them with `torngat node list`.

## Writing a new host image to a node

`torngatd host-update stage <directory>` writes a signed host image to the copy of the operating system the node did not
start from, and makes it the next start, once; `torngatd host-update status` and `cancel` show and undo it. It writes
only the version an administrator set as the node's target. `torngat node list` shows a new `HOST UPDATE` state,
`staged <version>`, and a new reason for `FAILED`, `write_interrupted`. See
[Updating a node's operating system](#updating-a-nodes-operating-system). A controller must be updated before its
nodes are: an older controller does not know `staged` and shows such a node's host status as `unknown: not_accepted`.
The image build now includes `sfdisk` (package `fdisk`); a node installed from an earlier image does not have it, and
`stage` fails there (the command says what is missing) until it runs an image built with it.

Going back to the previous version: the command is gone, a staged version stays in its copy (and is tried at the next
start), and the record `/var/lib/torngat/host-update.json` is ignored.

## A new host version is kept only once the node reaches its controller

On a node that is set up, a new version of the operating system is now kept (`confirmed`) only after the node's
`torngatd` has completed a first comparison with its controller (it has registered and received what the controller
wants of the node), in addition to what was already required. A node that boots while no controller answers is not
confirmed until one does. The boot check waits up to 15 minutes from the start of the new version for this; a node that
has not completed a comparison by then returns to the previous version and shows
`FAILED <version>`, even if the new version itself is good; stage it again once the controller is reachable. A node
that is not set up (it has not joined or been initialised) is not affected. Going back to the previous version
removes this requirement; a version that was kept stays kept.

## Two copies of the operating system

The system disk holds two copies of the operating system: the one that runs, and room for another
version next to it. A new version is tried once. If it does not come up healthy without asking for
anything (the disk unlocked by the TPM, the platform running, and on a node that is set up `torngatd`
running and in sync with its controller, that is, it has completed a first comparison with it), or has not finished starting in time (15 minutes to unlock the disk, then 20 minutes for
the rest), the node restarts into the previous version by itself, without the recovery key prompt.
A good version can also be sent back this way, when a disk check at boot or a slow start (many
disks, a slow network) takes longer than that.
A node also restarts by itself 30 seconds after a kernel crash, and, with a hardware watchdog, when
its kernel hangs.

To see whether a new version was kept, look at the node's last host update ([below](#a-nodes-host-image-and-last-update)):
after a fallback, `torngat node list` shows `FAILED <version>` in its `HOST UPDATE` column, and the node reports the
previous version as its `OS`. A new version is written to the other copy without erasing the node: see
[Updating a node's operating system](#updating-a-nodes-operating-system).

A node installed from an image of an earlier version has one copy only. Reinstall it once, which
erases it: back up first, and on a controller see [backups](backup.md).

## Updating the platform

The platform (`torngatd` and its services) is a file of its own on each node, the platform extension
`torngat-platform_<version>.raw`, separate from the operating system. Updating it needs no restart of the node. On the
node, as root, with the file of the new version ([check the download](#verify-a-download) first):

```sh
torngat-install-extension torngat-platform_2026.2.0.raw
```

It checks the file, installs it in place of the one the node runs, and restarts `torngatd`. It says
`installed <file> (version <version>)` when it is done.

Running instances keep running: they are processes of their own, not part of `torngatd`. Each keeps the hypervisor
process it was started with, and so the settings the previous platform started it with, until it is next restarted
(stopped and started, or the node restarted). Nothing restarts it for the update. Check with `torngat instance list`
that they still show `running`.

`torngat-install-extension` refuses, and changes nothing (the platform the node runs stays installed and running,
`torngatd` is not restarted), a file that:

- is not signed with the key of the node's own image (a release node takes release extensions, a lab node lab ones),
  or is damaged or changed;
- is older than the platform the node runs. Installing the same version again is accepted;
- has no version it can read (`year.release.revision`). It also refuses every file while the version of the platform
  the node runs cannot be read: a platform extension built by hand with another kind of version blocks every later
  update until its file is removed ([troubleshooting](troubleshooting.md)).

It also stops, changing nothing, when another `torngat-install-extension` is running on the node, and when it could not
do the check for another reason (the message says so: this is not a judgement on the file).

"The platform the node runs" is the one that is running, not merely the file in place. When none runs but a platform
file is in place (one that was refused when the node last started), that file's version is the one compared with. If
the check of that file fails, for any reason (it is not this image's, it is damaged, it has no release version, or the
check itself could not run), every install is refused until that file is removed: the message names it and gives the
`rm` command. Only when no platform runs and no platform file is in place is there nothing to compare with. If the new file passes these checks but does not start (it was made for another version of the
operating system), the previous one is put back (or the new one removed, if there was none); if even that fails, the
command says which file is where and the command to finish by hand.

If an install is cut short (a crash, a power cut) after the new file was put in place, the next run of the command
first sorts it out: it removes the copy it left when that copy is the same file as the one in place, and puts the
previous one back when no file is in place. When two different files are there, it stops, changes nothing, and prints
the two commands to choose by hand (each can be pasted as it is). Then it goes on. Do not
copy files into `/var/lib/extensions` yourself: a file that does not pass the checks there leaves the node without its
platform after its next start.

Updating the operating system does not change the platform: the node keeps the platform it ran. To update both,
install the platform extension of the new release first, then its operating system (below), unless the notes of the
release say otherwise: the new system's check at its first start may wait for a program that only the new extension has.
Update one controller at a time, and wait until it is back (`torngat node list` shows it connected, and `confirmed
<version>` after the operating system's update) before the next. Installing an extension is not a trial: the previous
one is not put back if a program of the new one fails once it is started. On a controller, check afterwards that
`systemctl is-active torngat-controller torngat-controller-serve torngat-controller-schedule torngat-controller-platform torngat-controller-tenant`
prints `active` five times, and still does a minute later.

Which platform version a node runs: `PLATFORM` in `torngat node list` (`status.host.platform_version` in
`torngat node get NAME`; `-` while none runs), or on the node `torngatd --version`.

## Updating a node's operating system

A node is updated one at a time, with these steps. You need the files of one version as the image build writes them
(the boot image `torngat_<version>.efi` and the three partition files `torngat_<version>.usr-x86-64.<uuid>.raw`,
`...usr-x86-64-verity.<uuid>.raw` and `...usr-x86-64-verity-sig.<uuid>.raw`), signed with the same keys as the image the
node runs: the same Secure Boot key and the same PCR policy key. An image signed with another PCR policy key is
refused, because the TPM would not unlock the node's disk for it.

1. Set the version the node is to get, with the CLI (see [Target host version](nodes.md#target-host-version)):
   `torngat node set-host-version n2 2026.2.0`.
2. Copy the files of that version into one directory on the node, for instance `/root/update`. The files need about
   3.5 GiB of free space on the node (the data partition file is 3 GiB, the hash file 256 MiB, the boot image about
   100 MB). The directory must be owned by root and not writable by anyone else (`chmod 700 /root/update`): the
   command reads the two large files straight from it, not from a copy, so whoever can change them while it runs
   could feed it other bytes. What it writes is read back and checked against the signed root hash, which catches a
   changed file, but keep the directory closed anyway.
3. On the node, as root: `torngatd host-update stage /root/update`.
4. When it says the version is staged, restart the node when you choose: `systemctl reboot`. The command never restarts
   the node. Its instances stop during the restart (they are not moved to another node): the node stops `torngatd`
   first, then asks the guest of each running instance to shut down (the ACPI power button) and waits up to 90 seconds
   for them, then stops those still running. After the restart `torngatd` starts again the instances that are meant to
   run (`torngat instance list` shows them `running` again). Tell their users, and make
   sure their guests shut down on the power button, or they are stopped without shutting down.
5. After the restart, check with `torngat node list` (from a machine with the CLI): the node's `OS` is the new version
   and `HOST UPDATE` is `trial <version>`, then `confirmed <version>` once it was kept; `FAILED <version>` means it was
   tried and not kept, and the node runs the previous version again. A version is kept only once the node has
   completed a comparison with its controller (registering alone is not enough): if the node cannot reach and
   synchronise with its controller within 15 minutes after it starts the new version, it returns to the previous version and shows `FAILED <version>` (reason `not_marked_good`). Make sure the
   controller and the node's network are up, and run `stage` again.

`torngatd host-update stage` refuses, and writes nothing, when:

- it cannot ask the controller what this node's target is (the controller does not answer, is too old to know targets,
  or the node is not in service), or no target is set;
- the version the files are signed for is not exactly the target. Only the version an administrator set is ever written;
  the version is asked again just before the new version is made the next boot, and if it changed meanwhile the write is
  abandoned;
- the files are not signed by the image key of the node's own image, are not all of one version, or do not pass the
  other checks (for instance the PCR policy key above);
- the version is older than the one the node runs. If it is the version the node runs, the command says so and does
  nothing (and succeeds);
- the other copy holds something that is not an image written by this command (see below);
- another `torngatd host-update stage` or `cancel` is running on the node ("another host-update command is running"):
  wait for it to end;
- the running version was never confirmed ("the running version was never confirmed"): the node runs a new version
  that is still on trial (`HOST UPDATE` shows `trial`), or it was started by hand from the boot menu from an entry
  that had no tries left. Wait until it shows `confirmed`, or restart the node into a confirmed version, then run the
  command again;
- the boot partition holds a boot image of another version ("a boot image of a version this command does not
  expect"): one that is not of the running version, of the version in the other copy or of the one being staged. It
  is named in the message and is not deleted: remove that file from the boot partition (`/efi/EFI/Linux/`), then run
  the command again;
- the boot partition holds a file ending in `.efi` that is not named `torngat_<version>.efi` (with or without a boot
  counter such as `+1`), empty or not, in capitals or not: a boot image must have that name, because the command
  decides from the names. The message names the file and says nothing was changed. If the file is a boot image of
  this system, rename it to its version's name on the boot partition (`/efi/EFI/Linux/`); if it is not, remove it.
  Then run the command again. The command's own temporary files (names starting with `.stage-`) are not refused: it
  removes them itself. A node installed from an image built before this naming rule has its first boot image under another name
  (`torngat-<kernel version>-<hash>.efi`): install the node again from a current image (that
  erases it: on a controller, [back up first](backup.md#before-you-install-a-controller-again)). Never rename onto a file that exists;
- the boot partition holds a temporary boot image file (`.stage-torngat_<version>….efi.tmp`) beside a boot image
  file of the same version (with any boot counter, or none) and the same size: after a power cut the two files can
  share their data, and removing either could destroy the other. The message says nothing was changed. Repair the
  boot partition from a rescue system (`fsck.vfat`), then run the command again. If the message still appears after
  the repair (the repair gives each file its own data and keeps both), remove the temporary file, whose name starts
  with `.stage-`, and run the command again. `torngatd host-update cancel` refuses for the same reason;
- the node cannot be written to: a partition of the other copy cannot be found, or the boot partition is read-only;
- a partition of the other copy is in use (mounted, or open in another program): the message names the partition
  and says nothing was changed. Close or unmount it, then run the command again;
- the boot partition is short of space ("the boot partition is short of space"): the message says how many MiB
  the new boot image needs (its size plus a margin) and how many are free. The old boot image of the other copy,
  which is removed first, counts as free. Nothing was changed. Space on the boot partition can be lost after a power
  cut during an update. If a previous `stage` was interrupted, first run `torngatd host-update cancel`: it removes
  the temporary files that update left on the boot partition. (`stage` counts them as free space too, so they are not
  the cause of this refusal.) The host image has no tool to repair the boot partition on the node: if that is not
  enough, check it (`fsck.vfat`) from a rescue system or free space by other means, then run the command again.

These checks run before the first write, so a refusal in this list changes nothing. The one exception is a target that
changes during the write (second item): that write is abandoned after it started.

It writes to the copy the node did not start from, never to the one that runs. That copy may be empty, hold the previous
version, or hold a newer version that was staged or failed: **all of these are overwritten**. After an update there is
no copy of the version before the one that runs, to go back to by hand; the automatic fallback of a failed new version
goes back to the version that was running, which is never touched. Writing takes a few minutes: the command prints
nothing until it ends, then `Staged <version>`. If it is interrupted (a power cut, `Ctrl-C`, an error), run it again
with the same files: the node keeps running as before, no boot entry points at a copy that was not completely
written, and `torngat node list` shows `FAILED <version>` (reason `write_interrupted`) until it is staged again.
After a power cut at the very end of an update, the boot partition can hold an empty file named like the new version's
boot entry. The node cannot start it and keeps starting the version it ran; `HOST UPDATE` shows `FAILED <version>`
(reason `write_interrupted`) and the empty file takes no part in any decision. Run `torngatd host-update stage` again,
or `torngatd host-update cancel`: both remove the file. The cut can also leave space on the boot partition unusable
until it is checked.

What `HOST UPDATE` shows through an update (`torngatd host-update status`, run as root on the node, shows the same):

| Shows | Meaning |
|---|---|
| `staged <version>` | written and checked, waiting: the next start tries it once. It shows until the node starts again: after that start it is `trial`, `confirmed` or `FAILED` |
| `trial <version>` | the node runs it for the first time and has not kept it yet |
| `confirmed <version>` | it came up healthy and was kept |
| `FAILED <version>` | it was not kept. Reason `not_marked_good`: it was tried and did not come up healthy, and the node runs the previous version again. Reason `write_interrupted`: writing it did not finish, so it was never tried |

To undo a staged version before restarting, run `torngatd host-update cancel` on the node. It removes the boot entry
and any half-written file, empties that copy and deletes the record; it needs no answer from the controller. It also
cleans up a `stage` that was cut short, whatever state it left, so that nothing of that version can be started:

- after an error or Ctrl-C at any point of `stage`, as long as the node has not restarted since;
- after the node has restarted (a power cut, for example), when the copy had not been completely written and marked
  with its version: it was never started;
- after the node has restarted, when the copy is complete and the update was not marked as installed, but the new
  version has no boot entry that could start (none at all, only an empty file, or only a half-written file left by a
  power cut while the boot entry was being written): it was interrupted before the new version could be started, so it
  cannot have been started;
- not when the new version's boot entry exists and the node has restarted since (or the update was marked as
  installed): the new version may have been started (and kept, or failed), `HOST UPDATE` says how it went, and the
  command refuses and changes nothing. Stage it again, or let the running version be.

If the other copy holds a complete older image whose boot entry is gone, `cancel` empties that copy too, because it can
no longer be started; one that still has its boot entry stays. Cancelling does not change the node's target: clear it
with `torngat node set-host-version n2 none` if the version is no longer wanted.

`stage` refuses while the version the node runs was never confirmed, that is, it is on trial and not yet kept, or it was
started by hand from an entry with no tries left ("the running version was never confirmed ... restart into a
confirmed version, or wait until this one is confirmed"): the other copy is then the only known-good image, and it is
not overwritten until the running version is kept. It also refuses when that state cannot be read. A node that runs a
version it has kept is never blocked by this. `stage` also refuses when the boot partition holds a boot image of a
version it does not expect, and names the file; remove it yourself. Nothing is written in either case.

`torngatd host-update status` only reads and prints; it changes nothing on the node.

The command needs `sfdisk` (package `fdisk`) and `veritysetup`, which the host image has. It logs, with the node's
name, each version it staged or refused (never the contents of the files). A node runs on the old version until it is
restarted: instances keep running while the files are written.

## Which version runs

Versions are `year.release-of-the-year.revision` (the first is `2026.1.0`), and each release has a name. Every
part of one build reports the same two values:

| What | How | Shows |
|---|---|---|
| The CLI | `torngat --version`, or `torngat version` | `2026.1.0 (unnamed)`, or a table |
| The controller's API | `torngat version`, or `torngat api GET /v1/version` | `{"version": "2026.1.0", "name": "..."}` |
| A node's daemon | `torngatd --version` on the node | `2026.1.0 (unnamed)` |
| A node's agent, as the controller knows it | `torngat node list` (`AGENT VERSION`), `torngat node get NAME` | the bare version |
| The control protocol number a node's agent speaks, as the controller knows it | `torngat node get NAME` (`status.control_protocol`) | a number (absent: a release before numbers); see [above](#controllers-and-nodes-of-two-releases-work-together) |
| A node's image and platform extension, as the controller knows them | `torngat node list` (`OS`, `PLATFORM`), `torngat node get NAME` (`status.host`) | the bare version (see [below](#a-nodes-host-image-and-last-update)) |
| A node's image | `hostnamectl`, or `/etc/os-release` on the node | `PRETTY_NAME="Torngat 2026.1.0 unnamed (Debian ...)"`, and `TORNGAT_RELEASE_NAME=` |

The release name is 1 to 32 ASCII characters: letters, digits, `.`, `_` or `-`, the first a letter or a digit
(no spaces, no accented letters). The build refuses any other, in the API crate and in the image build alike.

The image's version is also in the name of its file, `torngat_<version>.raw`. A node whose agent version differs
from the controller's has not been updated with it.

### A node's host image and last update

Each node reports what its system disk holds and how its last update of the operating system went. The controller
checks the form of what the node says and shows it; it never acts on it.

**What you may conclude from it.** These columns help you notice a node whose update failed, or one that runs another
version than its neighbours. They are what the node says about itself: they prove nothing about what it runs. Do not
use them to decide that a node is patched, up to date or trustworthy. Nothing establishes today which version a node
runs: its sealed root disk unlocks by itself only for an image signed with your keys (any such version), and the TPM
attestation done when it joins proves its key, not what it runs.

```sh
torngat node list
```

```
NAME  PHASE   REACHABLE  ROLES    AGENT VERSION  OS        TARGET    PLATFORM  HOST UPDATE               PLACEMENT  CERTIFICATE EXPIRES
n1    active  online     compute  2026.1.1       2026.1.0  -         2026.1.1  FAILED 2026.2.0           eligible   2027-11-30
n2    active  online     compute  2026.1.1       2026.2.0  2026.2.0  2026.1.1  confirmed 2026.2.0        eligible   2027-11-30
n3    active  online     compute  2026.1.1       2026.1.0  -         2026.1.1  unknown: boot_unreadable  eligible   2027-11-30
n4    active  online     compute  2026.1.1       2026.1.0  -         2026.1.1  none                      eligible   2027-11-30
```

- `OS`: the version of the operating system image the node reports running.
- `TARGET`: the version an administrator set for the node with `torngat node set-host-version` (`-`: none). It is what
  will be installed, not what the node runs: `torngatd host-update stage` on the node writes only this exact version.
  See [Target host version](nodes.md#target-host-version) and
  [Updating a node's operating system](#updating-a-nodes-operating-system).
- `PLATFORM`: the version of the platform extension merged on it (`-` while none is merged).
- `HOST UPDATE`:
  - `-`: the node reports no host status: it is not on the host image (a development machine), or has not said yet.
  - `none`: nothing to say: no other version on the disk, or nothing that tells how the last one went.
  - `staged <version>`: a new version is written to the other copy and waits for the next start, which tries it once
    ([Updating a node's operating system](#updating-a-nodes-operating-system)).
  - `trial <version>`: a new version runs for the first time and is not kept yet.
  - `confirmed <version>`: the node reports that this version passed its boot check and was kept.
  - `FAILED <version>`: the node runs an older version while this newer one is on its other copy: it was tried and
    not kept (or the older one was started by hand, see below), or writing it did not finish (`write_interrupted`).
  - `unknown: <reason>`: the node could not tell. `boot_unreadable`: it could not read how this start went (the boot
    loader's variables) for five minutes, or since it started; `slots_inconsistent`: what the two copies on its disk say does
    not match the version it runs, so they are left out; `update_inconsistent`: its last update did not match the
    versions, so it is left out; `not_accepted`: the controller could not accept the host status the node sent (too large, or a
    newer node's, for instance), so it keeps none of it (the controller's log says why, once per node). The
    versions the node could read are still shown, except with `not_accepted`. Look at the node itself
    (`journalctl -u torngatd` says which, once). A reason this version of `torngat` does not know is shown as
    `unknown: other`; `torngat node get NAME` shows it as the node sent it.

`FAILED` with `not_marked_good` is not a record kept by the node: it is inferred from what the two copies hold, a newer
version on the other copy that was started and is not the one that runs, outside a first start. It is also shown when
someone starts the older version by hand from the boot menu after the newer one was kept. `staged` and `write_interrupted`
come from a small record that `torngatd host-update stage` writes on the node before it touches the other copy and
deletes once the version is confirmed (or cancelled).

`torngat node get NAME` shows the details in `status.host`:

```json
"host": {
  "os_version": "2026.1.0",
  "platform_version": "2026.1.1",
  "slots": {
    "booted": "a",
    "a": {"contents": "image", "version": "2026.1.0"},
    "b": {"contents": "image", "version": "2026.2.0"}
  },
  "last_update": {"state": "failed", "version": "2026.2.0", "reason": "not_marked_good"}
}
```

- `slots`: the two copies of the operating system on the system disk (`a` and `b`), which one the node started from
  (`booted`), and what each holds: `empty`, an `image` of a version, or `unknown` (labels that are not one image's,
  such as a copy being written).
- `last_update.state`: `none`, `staged`, `trial`, `confirmed`, `failed` or `unknown`. `failed` and `unknown` have a
  `reason`. A failed one's is `not_marked_good`: the new version did not pass its first start (the disk not
  unlocked by the TPM, the platform or `torngatd` not running, too slow), whatever the cause. The node's journal of
  that start says which (`journalctl -b -1 -u torngat-boot-check` on the node, when the journal of the previous start
  was kept). Or it is `write_interrupted`: writing the version to the other copy did not finish.
- A node shows `confirmed` again after later restarts as long as the other copy holds an older version. It shows
  `none` when the other copy is empty, and also when the new version was started again by hand from the boot menu
  after its try was used (it was never kept).
- When the node cannot read how this start went for a moment, it keeps showing what it last read; after five looks
  in a row (about five minutes), it shows `unknown: boot_unreadable` until it can read it again.
- A part the node cannot read is left out rather than guessed: an image whose version is not
  `year.release.revision`, for example, shows no `OS`.
- The node looks at this every minute and sends it when it changed, so a version that was just kept shows
  `confirmed` within a minute or two.

## Release signing keys

A node trusts the certificate that is in its image, and boots only an image signed by the matching key.
The keys are never in the repository or on a developer's machine; they exist in clear only in the
owner's memory-backed directory while the owner makes them, in the release environment's secrets and in
the encrypted offline backup.

Development builds (`--dev`, for labs) use development keys of their own, which a release build refuses: lab nodes do
not boot a release image, and release nodes do not boot a development one. A release build takes only the
certificates pinned in the repository and never makes a key.

How the project makes, keeps and changes these keys is described in the source repository, in `docs/RELEASING.md`.

## Verify a download

Each release on the project's GitHub releases page has these files:

| File | What it is |
|---|---|
| `torngat_<version>_x86_64-linux-musl` | the `torngat` command-line tool, for any x86_64 Linux (rename it `torngat`, make it executable) |
| `torngat-platform_<version>.raw` | the platform extension, for nodes that run a release image; install it with `torngat-install-extension FILE` |
| `SHA256SUMS` | the SHA-256 checksum of each file above |

The host image is not among them yet: it has no way to log in until first-boot setup exists.

Download the files you need and `SHA256SUMS` into one directory, then:

```sh
sha256sum --check --ignore-missing SHA256SUMS
```

Every file you downloaded must say `OK`.

What this proves: the file is the one listed on the release page, not damaged on the way. What it
does not prove: who made it. `SHA256SUMS` comes from the same page as the files, so whoever could
change a file there could change its checksum too.

The three files also have a build attestation: one statement, signed while the project's release
workflow built the release, that ties each file's SHA-256 to that workflow, the project's
repository on GitHub and the version's tag. It is signed with a short-lived certificate issued to
that one run of the workflow, not with a key someone keeps. Check it with the GitHub command-line
tool, `gh`, version 2.102.0 or later (`gh --version`; earlier versions check `--signer-workflow`
less strictly), signed in to GitHub (`gh auth login`), since it fetches the attestations from
GitHub. For each file, with the release's version in place of `2026.1.0`:

```sh
gh attestation verify torngat-platform_2026.1.0.raw --repo nelsoon/torngat \
  --signer-workflow nelsoon/torngat/.github/workflows/release.yml \
  --source-ref refs/tags/v2026.1.0 --deny-self-hosted-runners
```

It must succeed (exit status 0). If it fails, do not use the file: either it is not what the
workflow built for that tag, or the check could not be made (no network, not signed in).
`--repo` alone would accept an attestation from any workflow of the repository;
`--signer-workflow` and `--source-ref` hold it to the release workflow and the version's tag.

What this proves: the file is byte for byte one that a run of the project's release workflow, on
GitHub's own runners, built and attested for that tag. It is not necessarily the one released: a
build of the same tag that was attested but never published passes too. The next check covers
that. What it does not prove: that the code is good or free of mistakes, or that the workflow and
the code it built were not changed by someone able to change the repository; it vouches for where
the file came from, not for what it does.

Then check each file against the published release, with the same version:

```sh
gh release verify-asset v2026.1.0 torngat-platform_2026.1.0.raw --repo nelsoon/torngat
```

It must succeed too. GitHub signs a statement of the release's files when the release is
published, and the project publishes its releases as immutable: their files cannot be replaced
afterwards. If this check fails on a file whose attestation passed, do not install the file:
it is not the one the project released. What this proves: the
file is the one attached to the published release of that version.

The platform extension also carries its own signature: a node merges it only if it was signed with
its image's own key, whatever other keys the machine's firmware trusts; otherwise
`torngat-install-extension` refuses it and keeps the previous one, and a file put in place by hand
is not merged at boot. The command-line tool has no such signature: its build attestation is what
ties it to the project.

## Retire a node

First [remove the node](nodes.md#remove-a-node) through the API, once nothing is left on it: that frees its name, and the
node can no longer connect or get any volume key. Nothing changes on the machine itself, so the keys already on it stay
there: erase its disks. For the root file system it is enough to erase the key slots, which **cannot be undone** and
destroys the running system (it asks for `YES`):

```sh
cryptsetup erase <root partition>
```
