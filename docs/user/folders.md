# Folders

A **folder** groups what belongs together in your organization: a department, a product, a team. A folder can be in another
one, up to four deep, and an organization has at most 256.

## What does not work yet

- A role on a folder is all that can be put on one: no deny rule, no tag, no limit.
- A folder cannot be moved: delete it while it is empty, and create it where it should be. Nor can a project be moved into a
  folder or out of one: it stays where it was created.

## Use folders

| Operation | Request |
|---|---|
| Create | `POST /v1/orgs/{org}/folders?folder_id={name}`, with `&parent={folder}` to create it in another |
| List | `GET /v1/orgs/{org}/folders` for all, `?parent={folder}` for those directly in one |
| Read | `GET /v1/orgs/{org}/folders/{name}` |
| Change | `PATCH /v1/orgs/{org}/folders/{name}` with what changes |
| Delete | `DELETE /v1/orgs/{org}/folders/{name}?uid={uid}` |

With the command-line client:

```sh
torngat folder create acme/eng --display-name "Engineering"
torngat folder create acme/team --parent eng
torngat folder list --org acme
torngat folder show acme/team
torngat folder update acme/team --description "the team's own"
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
- `409 ABORTED` with "the folders of orgs/... kept changing" means that others made or deleted folders at the same moment: send
  it again.
- `400 FAILED_PRECONDITION` with "4 folders deep" means that the folder you named as `parent` can have none in it: create the new
  one higher up.

## Who may

A role can be given on the organization, or on one folder. There it counts in that folder, in the folders below it and in
all projects in them, those created later too: see [who may do what](access.md#give-list-and-take-back-a-role).

```sh
torngat access grant editor group:corp/3f0c9a4e-6d1b-4c55-9f1e-2f6a1b7c8d90 --folder acme/team
torngat access list --folder acme/team --inherited
```

| Role on the folder, on a folder above or on the organization | What it may do |
|---|---|
| `viewer`, `auditor` | list and read folders |
| `editor` | also create and change them |
| `admin` | also delete them |

A [role of your own](access.md) has what you add to it: `tenancy.folders.list`, `tenancy.folders.get`,
`tenancy.folders.create`, `tenancy.folders.update`, `tenancy.folders.delete`.

- What is created directly under the organization needs a role on the organization. So does the list of all folders or projects:
  with a role on a folder alone, list what is in it, with `--parent`.
- An `admin` of a folder gives and takes back roles on it and on all below it, not above it or beside it. That includes the roles that
  an administrator of the organization gave there. A role that nobody in the folder is to take back is given on the organization.
- A role on a folder goes with the folder: one created later under the same name has none of its roles.

## Delete a folder

Delete what is in it first: while a folder or a project is directly in it, the delete is refused with `400 FAILED_PRECONDITION`, which says
what is left, and the folder stays as it was. Send its `uid`: `torngat folder delete` reads it for you, and prints it. If no
answer comes, or `503` without the name of a project, or an answer with a `cleanup` text, send the same delete again; `404 NOT_FOUND` then means that it was
done. A delete that was cut short can leave the folder in the phase `deleting`, and nothing can be created in it: sending the delete again
finishes it, or makes the folder `active` again when something is in it. A `503` that names a project says that the
platform cannot read that project, which may be in the folder: tell the operator, as no folder of your organization can be deleted until it is repaired. The name is free again, and a folder made with it is another one, with another `uid`.
