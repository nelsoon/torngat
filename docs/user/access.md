# Who may do what

In your organization, a person can do what the **roles** given to them allow, and nothing else.

**Nobody can sign in yet.** Every request is made with a key the platform lets in (see [the user guide](README.md)), and
such a key can do everything. Roles can be given already: they count from the day people can sign in.

## The roles

| Role | What it allows |
|---|---|
| `viewer` | read the projects and what is in them; no console, and no console output |
| `editor` | all of that, and create projects; create, change and delete what is in them; use consoles |
| `admin` | all that an editor can do, and change and delete projects, manage the identity providers and the [tag](tags.md) keys, attach tags and take them off, and give and take back roles. An `admin` of one project alone can neither make tag keys nor attach tags |
| `auditor` | read the projects' settings, the identity providers and who has which role; not what is in the projects |

Every one of these roles, on the organization, also reads its tag keys and their descriptions; on a project, the tags that
count there.

Each of these is a fixed list of permissions, the same in every organization. `torngat role list --org acme` lists the
roles of your organization, and `torngat role show acme/viewer` shows every permission of one. Everyone in the
organization can read them. Your organization can also [make roles of its own](#roles-of-your-own).

A role is given in one of two places:

- **on a project**: it counts in that project;
- **on the organization**: it counts in the organization and in all of its projects, those made later too.

Roles only add up: a role given on a project takes nothing away of what the person has on the organization.

## Give, list and take back a role

```sh
torngat access grant editor user:corp/00u1ab2cd --project acme/web
torngat access grant viewer group:corp/3f0c9a4e-6d1b-4c55-9f1e-2f6a1b7c8d90 --org acme
torngat access list --project acme/web
torngat access list --project acme/web --inherited
torngat access revoke 0f8c2f0e-6c1d-4a55-8a53-0d8f0c7f9b11 --project acme/web
```

- `corp` is the name of an identity provider of your organization: the service where its people have their accounts. After the first `/`
  comes the **identifier** of the user or the group, exactly as the provider gives it. For a user it is never an e-mail
  address or a display name. Nothing can check it: with a mistake in it, the role is given to nobody.
- Give roles to groups when you can. An organization or a project can have 256 of these grants.
- Some providers name a group by a name, not by an id. A group deleted and made again under that name then gets the
  access of the first one. When the provider is marked so, `grant` says it and asks you to type the provider's name (in a
  script: `--confirm corp`). Who may not read the organization's identity providers, as the `admin` of one project alone,
  is not asked: `grant` prints a note that it cannot tell, and gives the role. Ask an `admin` of the organization first.
- `list` shows an ID for each: `revoke` takes it. `--inherited` adds those given on the organization, if you may list them
  there; if not, it says that they are not shown.
- **COUNTS** is `no` with a reason when a grant gives nothing: `provider_disabled` or `provider_gone` for its identity
  provider, `unreadable` when what is stored is damaged. Revoke a damaged one, and give the role again. `unknown` means
  that it cannot be told now.
- What you take back is gone from the next request on.

## Roles of your own

When none of the four roles fits, make one with exactly the permissions it needs. An `admin` of the organization can, and
whoever has the permissions `iam.roles.create`, `iam.roles.update` and `iam.roles.delete`.

```sh
torngat role show acme/admin
torngat role create acme/night-shift --title "Night shift" \
  --permission compute.instances.list,compute.instances.get,compute.instances.update
torngat access grant night-shift user:corp/00u1ab2cd --role-owner organization --project acme/web
torngat role update acme/night-shift --add compute.instances.openConsole
torngat access list --role night-shift --role-owner organization --project acme/web
torngat access revoke 5b1d7c34-2f0a-4c0e-9c59-7a4a0b8d2e61 --project acme/web
torngat role delete acme/night-shift
```

- `torngat role show acme/admin` lists the names of the permissions. A few of them are only in the roles above, as they
  would let a person take over others' access: managing the identity providers is one. The answer names the one that is.
- **`--role-owner organization` says that the role is one of yours.** Without it, `grant` gives the role above of that name,
  or is refused when there is none.
- A change counts at once for everyone who has the role, wherever it was given to them. Nobody is told.
- **`--permission` in an `update` is the whole new list.** It also undoes what somebody else changed in the list since you
  looked. `--add` and `--remove` change the list there is.
- An organization can have 64 of its own. A name is taken when one of them, or a role above, has it.
- Everyone in the organization can read a role with its title and description: put nothing secret there.
- A role that somebody has cannot be deleted: take it back from them first. The answer names the first ten grants, if you
  may list them. `torngat access list --org acme --role night-shift --role-owner organization` lists those on the
  organization, and with `--project acme/web` those on a project. With `--project acme/web --inherited` it lists everyone
  who has the role in the project, also from the organization. A grant that cannot be read is only in the whole list; one
  that gives nothing is shown, with `no` under COUNTS.
- `torngat role list --org acme --permission compute.instances.update` lists the roles that hold a permission.
- **When `list` says that a role cannot be read**, it gives nothing to anyone. Take back its grants, delete it, make it again
  and give it again.
- A permission can be shown under `inactive_permissions`: this version does not let a role of your own hold it, and it gives
  nothing. It stays there when you change only the title or the description, and counts again if a later version allows it.
  Any change of the permissions takes it out.

## What is refused

- **You can only give a role of which you hold everything yourself, in that place.** The answer names what you lack, and the
  roles that would do.
- **You can only make a role of what you hold yourself on the organization**, and add to one only what you hold there. What
  you hold on a project alone does not count.
- **The last `admin` of the organization cannot be taken away**: give `admin` to someone else first. With only one, `grant`
  and `revoke` warn you: if that person can no longer sign in, only the platform's operator can restore access. Have two,
  and at least one of them a person, not a group: a group that nobody is in still counts as one.
- **This does not protect the grants of a disabled identity provider**: they count for nothing, and the last `admin` among
  them goes without a refusal. Before you take them back, give `admin` to somebody of another provider.
- The same role given twice to the same user or group in one place (`ALREADY_EXISTS`, with the ID of the first).

## The API

| Operation | Request |
|---|---|
| Give a role | `POST /v1/orgs/{org}/roleBindings`, `POST /v1/orgs/{org}/projects/{project}/roleBindings` |
| List | `GET` on the same |
| Read, take back | `GET`, `DELETE .../roleBindings/{id}` |
| What was given there and above it, with whether it counts | `GET /v1/orgs/{org}/policy`, `GET /v1/orgs/{org}/projects/{project}/policy` |
| The roles of the organization | `GET /v1/orgs/{org}/roles`, `GET /v1/orgs/{org}/roles/{role}` |
| Make, change, delete one of its own | `POST /v1/orgs/{org}/roles?role_id=NAME`, `PATCH`, `DELETE /v1/orgs/{org}/roles/{role}` |

```json
{"spec": {"role": "editor", "principal": {"kind": "user", "provider": "corp", "id": "00u1ab2cd"}}}
```

For a role of your own, add `"role_owner": "organization"` beside `role`. To make one:

```json
{"title": "Night shift", "permissions": ["compute.instances.list", "compute.instances.get"]}
```

The list of roles takes `?permission=`. The list of grants takes `?role=`, and `&role_owner=organization` for a role of your
own: without it, the grants are those of the role above of that name. A page can have fewer than `page_size`, or none,
while there is a `next_page_token`.

A `PATCH` takes `title`, `description` and `permissions`, the whole list; what is left out stays. In an answer, a role with no
`owner` is one of the four above. When two have one name, `GET` of that name answers yours, and the list has both.

`kind` is `user` or `group`. A grant is never changed: take it back and give another. A `403 PERMISSION_DENIED` names, in
`error.details`, the permission that was missing, where, and the roles that hold it.
