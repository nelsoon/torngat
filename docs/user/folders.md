# Folders

A **folder** groups what belongs together in your organization: a department, a product, a team. A folder can be in another
one, up to four deep, and an organization has at most 256.

## What does not work yet

- A role on a folder, or access to one for a time, is all that can be put on one: no deny rule, no tag, no limit.

## Use folders

| Operation | Request |
|---|---|
| Create | `POST /v1/orgs/{org}/folders?folder_id={name}`, with `&parent={folder}` to create it in another |
| List | `GET /v1/orgs/{org}/folders` for all, `?parent={folder}` for those directly in one |
| Read | `GET /v1/orgs/{org}/folders/{name}` |
| Change | `PATCH /v1/orgs/{org}/folders/{name}` with what changes |
| Move | `POST /v1/orgs/{org}/folders/{name}:move` with `{"parent": "{folder}"}` |
| Delete | `DELETE /v1/orgs/{org}/folders/{name}?uid={uid}` |

With the command-line client:

```sh
torngat folder create acme/eng --display-name "Engineering"
torngat folder create acme/team --parent eng
torngat folder list --org acme
torngat folder show acme/team
torngat folder update acme/team --description "the team's own"
torngat folder move acme/team --parent ops
torngat folder delete acme/team
```

To create a [project](projects.md) in a folder, and to list the projects directly in it:

```sh
torngat project create acme/web --parent team
torngat project list --org acme --parent team
```

- The **name** is unique in your organization, not only in the folder it is in, and never changes. The rules for it, and for
  the display name, the description and the `uid`, are [those of a project](projects.md#name-display-name-uid).
- `spec.parent` is the folder that it is in, or `null` directly under the organization. When you create one, `parent` in the
  address decides; if `spec.parent` is in the body too, it must be the same.
- `status.ancestors`, in the answer when you read one folder, lists the folders above it, the nearest first. If it is
  missing, the platform could not read where the folders are: read the folder again, and tell the operator if it stays so.
- `409 ABORTED` with "the folders of orgs/... kept changing" means that others created, moved or deleted folders at the same moment: send
  it again.
- `400 FAILED_PRECONDITION` with "4 folders deep" means that the folder you named as `parent` can have none in it: create the new
  one higher up. In a move it says "with the folders in it, would be more than 4 folders deep there": move it higher up.

## Who may

A role can be given on the organization, or on one folder. There it counts in that folder, in the folders below it and in
all projects in them, those created or [moved](#move-a-folder-or-a-project) there later too: see [who may do what](access.md#give-list-and-take-back-a-role).

```sh
torngat access grant editor group:corp/3f0c9a4e-6d1b-4c55-9f1e-2f6a1b7c8d90 --folder acme/team
torngat access list --folder acme/team --inherited
```

| Role on the folder, on a folder above or on the organization | What it may do |
|---|---|
| `viewer`, `auditor` | list and read folders |
| `editor` | also create and change them |
| `admin` | also move and delete them |

A [role of your own](access.md) has what you add to it: `tenancy.folders.list`, `tenancy.folders.get`,
`tenancy.folders.create`, `tenancy.folders.update`, `tenancy.folders.delete`. A move is for `admin` only: the permissions
`tenancy.folders.move` and `tenancy.projects.move` cannot be in a role of your own.

- What is created directly under the organization needs a role on the organization. So does the list of all folders or projects:
  with a role on a folder alone, list what is in it, with `--parent`.
- An `admin` of a folder gives and takes back roles on it and on all below it, not above it or beside it. That includes the roles that
  an administrator of the organization gave there. A role that nobody in the folder is to take back is given on the organization.
- A role on a folder goes with the folder: one created later under the same name has none of its roles.
- A role on a folder can also be given [for a time](access.md#say-who-may-get-a-role-for-a-time): somebody asks for it, and somebody else
  approves. What is left of that on a deleted folder counts for no later one.

## Move a folder or a project

```sh
torngat project move acme/web --parent ops
torngat project move acme/web --no-parent
torngat folder move acme/team --parent ops
```

`--no-parent` moves it out of its folder: directly under the organization. The command shows first which roles no longer count in it and
which begin to count, then asks you to type the name; a script gives `--confirm NAME`. It moves the project or the folder only as it was
when the command read it.

Read what is shown with this in mind:

- A role is shown, not whether somebody has the same access by another one. A group stands for everybody in it, and a role with a condition
  counts only while the condition is true.
- Roles that count in both places are not shown, nor are those that do not count now, as of a disabled provider.
- Roles on a folder where you may not list them are not shown, and the command says which folder. If you may not read where it goes, no
  roles are shown.
- Between what is shown and the move, roles can be given or taken away. A folder above either place can also be moved, or the folder that
  it goes to deleted and created again elsewhere. The command does not see that: if others change folders at the same time, look again after
  the move, with `torngat access list --project acme/web --inherited`.

In the API:

```
POST /v1/orgs/acme/projects/web:move
{"parent": "ops"}
```

`parent` is the folder that it goes into, or `null` to have it directly under the organization; it must be in the request. The same
request on `/v1/orgs/acme/folders/team:move` moves a folder with all that is in it. The answer is the project or the folder where it
is now.

**A move changes who has access.** At once:

- the roles on the folders it was in, and on those above them, no longer count in it. Who had access only by one of those has none, and
  an open console of theirs closes after about a minute;
- the roles on the folders it comes into, and on those above them, count in it.

Who [may ask for a role](access.md#say-who-may-get-a-role-for-a-time) on a folder can then ask for it in what is moved in, and a request that
waits for the folder covers it too. The command does not show these: see `torngat access eligible list`.

All else stays: roles on the project or the folder itself and on what is in it (one that was approved for a time, until its end), deny
rules, tags, limits, service accounts and their keys, and every name and address. Running instances are not touched.

You need `admin` in three places: on what you move, on where it is and on where it goes. Where that is no folder, it is the
organization. A `403` says which of them you lack it on. A role that you have [for a time](access.md#approve-deny-or-end-it), or
under a [condition](access.md#conditions-when-a-role-or-a-deny-rule-counts), does not count for a move: you need one that does not end and has no
condition.

- If it is there already, nothing is changed, and the answer is as after a move.
- `409 ABORTED` means that somebody changed or moved it at the same moment: read it, and send the move again if it is still what you want. To
  move it only as you read it, send its `etag` too: `{"parent": "ops", "etag": "..."}`.
- `400 FAILED_PRECONDITION` says that the folder would be in itself, that folders would be more than four deep, or that one of them is being
  deleted.
- A deny rule on what is moved, or on the organization, can stop a move: with the permissions `tenancy.projects.move` and
  `tenancy.folders.move`. A move of a folder asks nothing of the projects in it, so a rule on one of them, or one with a condition on a
  tag of theirs, does not stop it; the rule holds in the project after it as before.
- A project that is [suspended](projects.md#when-the-operator-suspended-it) is not moved, and nothing is while the organization is suspended. A folder with a
  suspended project in it can be moved; the project stays suspended.

## Delete a folder

Delete what is in it first: while a folder or a project is directly in it, the delete is refused with `400 FAILED_PRECONDITION`, which says
what is left, and the folder stays as it was. Send its `uid`: `torngat folder delete` reads it for you, and prints it. If no
answer comes, or `503` without the name of a project, or an answer with a `cleanup` text, send the same delete again; `404 NOT_FOUND` then means that it was
done. A delete that was cut short can leave the folder in the phase `deleting`, and nothing can be created in it: sending the delete again
finishes it, or makes the folder `active` again when something is in it. A `503` that names a project says that the
platform cannot read that project, which may be in the folder: tell the operator, as no folder of your organization can be deleted until it is repaired. The name is free again, and a folder made with it is another one, with another `uid`.
