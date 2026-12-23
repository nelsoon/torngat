# Who may do what

In your organization, a person can do what the **roles** given to them allow, and nothing else.

**Nobody can sign in yet.** Every request is made with a key the platform lets in (see [the user guide](README.md)), and
such a key can do everything. Roles can be given already: they count from the day people can sign in.

## The roles

| Role | What it allows |
|---|---|
| `viewer` | read the projects and what is in them; no console, and no console output |
| `editor` | all of that, and create projects; create, change and delete what is in them; use consoles |
| `admin` | all that an editor can do, and change and delete projects, manage the identity providers, and give and take back roles |
| `auditor` | read the projects' settings, the identity providers and who has which role; not what is in the projects |

Each role is a fixed list of permissions. With a key the platform lets in, `torngat role list` lists the roles and
`torngat role show viewer` shows every permission of one; people who sign in cannot use these two commands yet. The two
roles of that list that start with `platform.` are for those who run the platform: you cannot give them.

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

## What is refused

- **You can only give a role of which you hold everything yourself, in that place.** The answer names what you lack, and the
  roles that would do.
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
| The roles (with a key only) | `GET /v1/roles`, `GET /v1/roles/{role}` |

```json
{"spec": {"role": "editor", "principal": {"kind": "user", "provider": "corp", "id": "00u1ab2cd"}}}
```

`kind` is `user` or `group`. A grant is never changed: take it back and give another. A `403 PERMISSION_DENIED` names, in
`error.details`, the permission that was missing, where, and the roles that hold it.
