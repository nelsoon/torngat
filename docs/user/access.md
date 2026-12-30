# Who may do what

In your organization, a person can do what the **roles** given to them allow, and nothing else.

A person comes with their [sign-in](sign-in.md), a program with the key of a service account. The key of those who
run the platform opens nothing in your organization. [What they can do to it](#what-the-operator-can-do).

## What the operator can do

Those who run the platform cannot read or change what is in your organization with their administrator's key: its projects' settings,
people, roles, limits, consoles. They can:

- see which instances, volumes and images there are, to run the machines: the name, the project, the state, the size and the machine of each.
  Not what you wrote in them, such as labels, descriptions, user data or SSH keys. The platform's backups hold them too, encrypted; whoever
  has a backup and its recovery code can read them;
- [freeze](projects.md) it, which stops its instances or refuses changes, with a reason that you read; and delete it, once no project is
  in it;
- recover its [emergency account](#the-emergency-account): every passkey that you have for it stops, and whoever gets the new code
  is administrator. That is how a lost account comes back, and it is **the one way in they have**. You see it: your passkeys no longer
  sign in, `torngat org emergency ORG` shows another list, and the platform's log keeps who did it.

They run the machines that your instances and disks are on: this is about the platform's interface, not about its hardware.

## The roles

| Role | What it allows |
|---|---|
| `viewer` | read the projects and what is in them, and the [folders](folders.md); no console, and no console output |
| `editor` | all of that, and create projects, also in a [folder](folders.md); create and change folders; create, change and delete what is in projects; use consoles |
| `admin` | all that an editor can do, and change and delete projects, delete folders, manage the identity providers, the [local users](#local-users) and their [groups](users.md#groups), the [tag](tags.md) keys, attach tags and take them off, set the [limits](projects.md#limits-of-the-organization) of the organization, give and take back roles, and make and delete deny rules. An `admin` of one project alone can neither make tag keys nor attach tags |
| `auditor` | read the projects' settings, the folders, the identity providers, the [local users](#local-users) and their groups, who has which role and [why](#why-somebody-may-do-something-or-may-not), who may ask for one, the deny rules, and the organization's emergency account; not what is in the projects |
| `service-account-key-admin` | read the [service accounts](service-accounts.md), and make and delete their keys; nothing else |

**Whoever has `service-account-key-admin` can act as any service account of the organization**, one that is `admin` too: they
make a key of it and use it. It is given on the organization only, to a user or a group, not to a service account.

Every other of these roles, on the organization, also reads its tag keys and their descriptions; on a project, the tags that
count there.

Each of these is a fixed list of permissions, the same in every organization. `torngat role list --org acme` lists the
roles of your organization, and `torngat role show acme/viewer` shows every permission of one. Everyone in the
organization can read them. Your organization can also [make roles of its own](#roles-of-your-own).

A role is given in one of three places:

- **on a project**: it counts in that project;
- **on a [folder](folders.md)**: it counts in that folder, and in every folder and project below it, those created or [moved](folders.md#move-a-folder-or-a-project) there later too;
- **on the organization**: it counts in the organization and in all of its projects, those made later too.

Roles only add up: a role given on a project takes nothing away of what the person has on a folder above it or on the
organization.

## Give, list and take back a role

```sh
torngat access grant editor user:corp/00u1ab2cd --project acme/web
torngat access grant viewer group:corp/3f0c9a4e-6d1b-4c55-9f1e-2f6a1b7c8d90 --org acme
torngat access grant viewer group:corp/3f0c9a4e-6d1b-4c55-9f1e-2f6a1b7c8d90 --folder acme/team
torngat access list --project acme/web
torngat access list --project acme/web --inherited
torngat access revoke 0f8c2f0e-6c1d-4a55-8a53-0d8f0c7f9b11 --project acme/web
```

- `corp` is the name of an identity provider of your organization: the service where its people have their accounts. After the first `/`
  comes the **identifier** of the user or the group, exactly as the provider gives it. For a user it is never an e-mail
  address or a display name. Nothing can check it: with a mistake in it, the role is given to nobody.
- A [service account](service-accounts.md) of your organization is written with its full name:
  `torngat access grant editor orgs/acme/serviceAccounts/deploy --project acme/web`.
- Give roles to groups when you can. An organization, a folder or a project can have 256 of these grants.
- Some providers name a group by a name, not by an id. A group deleted and made again under that name then gets the
  access of the first one. When the provider is marked so, `grant` says it and asks you to type the provider's name (in a
  script: `--confirm corp`). Who may not read the organization's identity providers, as the `admin` of one project alone,
  is not asked: `grant` prints a note that it cannot tell, and gives the role. Ask an `admin` of the organization first.
- `list` shows an ID for each: `revoke` takes it. `--inherited` adds those given on the organization and on the folders
  above, if you may list them there; if not, it says that they are not shown.
- **COUNTS** is `no` with a reason when a grant gives nothing: `provider_disabled` or `provider_gone` for its identity
  provider, `account_gone` for a service account that was deleted, `user_gone` or `user_disabled` for a local user of your
  organization, `group_gone` for a group of them, `unreadable` when what is stored is
  damaged. Revoke a damaged one, and give the role again. `unknown` means that it cannot be told now, and `conditional`
  that it has a [condition](#conditions-when-a-role-or-a-deny-rule-counts): it gives its role at most while that is true.
- What you take back is gone from the next request on.

## Roles of your own

When none of these roles fits, make one with exactly the permissions it needs. An `admin` of the organization can, and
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
  would let a person take over others' access, or lift what holds for everybody: managing the identity providers is one, and
  setting the limits of the organization another. The answer names the one that is.
- **`--role-owner organization` says that the role is one of yours.** Without it, `grant` gives the role above of that name,
  or is refused when there is none.
- A change counts at once for everyone who has the role, wherever it was given to them. Nobody is told.
- **`--permission` in an `update` is the whole new list.** It also undoes what somebody else changed in the list since you
  looked. `--add` and `--remove` change the list there is.
- An organization can have 64 of its own. A name is taken when one of them, or a role above, has it.
- Everyone in the organization can read a role with its title and description: put nothing secret there.
- A role that somebody has cannot be deleted: take it back from them first. The answer names the first ten grants, if you
  may list them. `torngat access list --org acme --role night-shift --role-owner organization` lists those on the
  organization, with `--folder acme/team` those on a folder and with `--project acme/web` those on a project. With
  `--project acme/web --inherited` it lists everyone who has the role in the project, also from a folder or the organization. A grant that cannot be read is only in the whole list; one
  that gives nothing is shown, with `no` under COUNTS.
- `torngat role list --org acme --permission compute.instances.update` lists the roles that hold a permission.
- **When `list` says that a role cannot be read**, it gives nothing to anyone. Take back its grants, delete it, make it again
  and give it again.
- A permission can be shown under `inactive_permissions`: this version does not let a role of your own hold it, and it gives
  nothing. It stays there when you change only the title or the description, and counts again if a later version allows it.
  A change of the permissions takes it out, unless you send `inactive_permissions` with it, as it was read.

## People of another organization

A role can be for a person or a group of another organization that you let in, written `user:ORG:PROVIDER/ID` or
`group:ORG:PROVIDER/ID`. Read [people of other organizations](other-organizations.md#give-them-a-role) first: such a role gives
them all that it gives your own.

## What is refused

- **You can only give a role of which you hold everything yourself, in that place.** The answer names what you lack, and the
  roles that would do.
- **What you hold only for a time, you give to others and not to yourself**: [what that means](#approve-deny-or-end-it). This also holds for
  a role that you have for good, when you may give roles only for a time. What you hold under a condition of another kind, you give to nobody.
- **You can only make a role of what you hold yourself on the organization**, and add to one only what you hold there. What
  you hold on a project alone does not count.
- **The last `admin` of the organization cannot be taken away while its [emergency account](#the-emergency-account) does not open**: give
  `admin` to someone else first. While the account opens, the last one goes too, and the account can give `admin` again
  ([before you do that](#without-an-admin-for-good)).
- With one `admin` or none, `grant` and `revoke` warn you, and say who can help when nobody can sign in: the emergency account, or, without one
  that opens, the platform's operator alone. The operator can always recover the account. Without it have two, and at least one of them a person, not a group: a group that nobody is in
  still counts as one.
- **This does not protect the grants of a disabled identity provider**: they count for nothing, and the last `admin` among
  them goes without a refusal. Before you take them back, give `admin` to somebody of another provider.
- **A role with `metadata.origin` `recovery` is of an earlier version**, in which the platform's operator had a command to name an
  `admin`: you can take it back as any other. They give nobody a role in your organization any more.
- The same role given twice to the same user or group in one place, under the same formula or both without one (`ALREADY_EXISTS`, with the ID of the first).

## Why somebody may do something, or may not

An `admin` or an `auditor` of the organization can ask why a user or a service account has a permission in a place, or does not. The
permission is the one that the refusal names:

```sh
torngat access troubleshoot --principal user:corp/00u1ab2cd --permission compute.instances.create \
  --project acme/web --group 3f0c9a4e-6d1b-4c55-9f1e-2f6a1b7c8d90
```

```
denied: compute.instances.create on orgs/acme/projects/web for user:corp/00u1ab2cd
deny rule no-changes: denies it
role binding 5b1d7c34-2f0a-4c0e-9c59-7a4a0b8d2e61, editor to group:corp/3f0c9a4e-6d1b-4c55-9f1e-2f6a1b7c8d90 on orgs/acme: gives it
Not checked: their sign-in or key; constraints and quotas; the resource itself; what giving a role takes too; any other permission that a request needs
```

The first line is what a request of theirs would get now. Then comes what it is made of: whether they belong to the organization, a freeze,
each deny rule about them, and each role binding about them there and above, with why it gives the permission or not. When a role would help,
the last lines name those that would do. It changes nothing.

- **Say the user's groups with `--group`**, once for each. Only the user's own sign-in says them: they see them with `torngat whoami`.
  Without them the answer can be that it depends on their groups.
- **`--no-groups` is only for somebody whose `torngat whoami` shows an empty list**, `"groups": []`. Where it shows `null`, their
  sign-in did not say their groups: a deny rule about a group then holds for them, and a role given to a group does not. Leave out both
  options for them. When the answer is that it depends on their groups, a request of theirs is refused.
- When your identity provider is set up to say no groups at all, the answer takes that into account, and `--group` is refused.
- **Ask about the place where the permission is used**: `compute.instances.create` on a project, `iam.tagKeys.create` on the organization. On
  another kind of place the question is refused, and the refusal says where to ask.
  `tenancy.projectQuotas.update` and `iam.eligibilities.create` are asked on the organization, and then on the project too (the second one on a folder
  too): ask on the organization. A deny rule on the project can still refuse them, and the refusal names that rule.
- **It says nothing of people and service accounts of another organization**: ask an administrator of theirs about the account itself, and
  look at the role bindings here with `torngat access list`.
- **A [local user](#local-users)** is asked about as `user:local/marie`. Leave out their
  groups: your organization knows them. One who is disabled is told as the people of a disabled identity provider are: `denied`, on a line of its own, with no role named.
- `allowed` for `iam.users.resetPasskeys` does not cover the passkeys of another `admin`, or of one whom an
  eligibility names for it: only the [emergency account](#the-emergency-account) resets those.
- `iam.groups.addMember` is `allowed` for an `admin` whose role has a condition, who can add nobody to a [group](users.md#groups), and for one
  who has the role [for a time](#say-who-may-get-a-role-for-a-time), who cannot add themself.
- **The [platform's support](#let-the-platforms-support-in)** is asked about as `platform_support`. The roles named for it are those that you can approve.
- For a service account no role of the organization's own is named among those that would do.
- **A service account that is disabled** is said on a line of its own. The first line is then what it would get once it is enabled: until then every
  request of it is refused, also where the answer is `allowed`.
- **An identity provider that is disabled** is said on a line of its own too. Its people do not belong to the organization while it is, so
  the answer is `denied`, and no role is named: none counts until the provider is enabled.
- A project or a folder that is being deleted cannot be asked about.
- While a freeze holds the organization or the project, a request that only takes access away can still go through where the answer is
  `refused by a freeze`.
- A role for a time whose time is over is shown as a condition that is false, with its end. That somebody may *ask* for a role is not shown:
  see `torngat access eligible list`.
- **When a deny rule cannot be read**, everybody's requests are refused, this one too. The [emergency account](#the-emergency-account) can still ask, and
  delete the rule.
- To let somebody else ask, give them a [role of your own](#roles-of-your-own) with `iam.policyTroubleshooter.get`, on the organization. It shows them
  the role bindings and the deny rules about whoever they ask about, the reason of a freeze, and the names of tags that a condition needs, also when
  they may not list those. A deny rule on reading role
  bindings does not stop it: to keep somebody from being told, name `iam.policyTroubleshooter.get` in the rule, on the organization.

## Deny rules: what nobody may do, whatever their roles

A role only ever gives. To keep something from people who have a role that allows it, an `admin` of the organization makes a **deny
rule**. It wins over every role, `admin` too.

Say that only the group of your operations team may delete disks and instances in the project `prod`:

```sh
torngat deny-rule create acme/no-prod-deletes --project acme/prod --for all \
  --except group:corp/3f0c9a4e-6d1b-4c55-9f1e-2f6a1b7c8d90 \
  --permission storage.volumes.delete --permission compute.instances.delete
torngat deny-rule list --org acme
```

Everybody else in your organization is refused from the next request on, an `admin` too. The group still needs a role that
allows it: the rule only lets them through. When you no longer want it:

```sh
torngat deny-rule delete acme/no-prod-deletes
```

`show` it first and keep the output if you may want it again.

- **Where**: `--project ORG/PROJECT`, on that project; or `--whole-org`, on the organization, and it counts in all of its projects. One of
  the two is needed: the project is never taken from `TORNGAT_PROJECT`. Nothing in a project lifts a rule.
  To hold the [tags](tags.md) of a project, put the rule on the organization: tags are changed with a permission there, so a rule on the
  project does not hold them.
- **Who** (`--for`, 1 to 4 times): `all`, `users`, `service_accounts`, or one `user:PROVIDER/ID`, `group:PROVIDER/ID` or
  `orgs/ORG/serviceAccounts/ACCOUNT` (a service account of your organization), written as in a role. `--except` lets up to 4 of them through.
- **People of another organization** that you [let in](other-organizations.md) are held by `all` and `users`. `outside:ORG` is everybody who
  comes from one, and `user:ORG:PROVIDER/ID` or `group:ORG:PROVIDER/ID` one of them. A rule can name them once both organizations have
  agreed. An exception lets them through only when it names them or their organization: `--except users` is your own people alone.
- **What**: `--permission`, up to 16 by name, or `--changes`: everything that is more than reading, consoles too.
- **Your [emergency account](#the-emergency-account) passes every rule**: `all` is everybody else of your organization, people and service
  accounts. Do not try a rule with it: the disk is deleted.
- A rule counts from the next request on. An organization can have 32, those of deleted projects (`node_gone`) included.
- **To replace a rule, make the new one under another name first, then delete the old one**: a rule is never changed. When
  that cannot be done, as the old one keeps you from making rules or there are 32 already, delete first and make the new one at once:
  between the two, nothing is kept from anybody.
- **You can always take a rule back.** No rule can keep an `admin` of the organization from listing and deleting the rules.
  A rule that denies every change to everyone also keeps you from making another rule until you delete it.
- No rule hides that the platform's operator [froze](projects.md#when-the-operator-froze-it) your organization or a project,
  nor stops the operator from doing it.
- **Who is refused by a rule sees its name**: do not put anything secret in it.
- **What a rule keeps from you, you cannot give**: a role that allows it, there, is refused.
- Some providers name a group by a name, not by an id: a group deleted and made again under the name of an exception is let through too.
  `create` warns of it, if you may read the identity providers.
- When your provider does not say which groups a person is in, a rule about a group of that provider is about them, and an exception for a
  group does not let them through.
- A rule names a person as one identity provider knows them. The same person signed in through another provider is not named by it, nor is a
  service account that they can use.
- A service account that a rule is about cannot be deleted: delete the rule first. An exception for an account that was deleted
  since lets nobody through. In the API an account is
  `{"kind": "service_account", "owner": {"kind": "organization", "org": "acme"}, "account": "app"}`.
- An exception for somebody of an identity provider that was deleted since lets nobody through. The rule still says `active`.
- **A rule can hold back the emergency stop of an identity provider**, when it denies you every change or `iam.identityProviders.update`.
  Delete the rule first, or use the [emergency account](#the-emergency-account), which no rule holds back.
- **Who disables the identity provider that they signed in with locks themselves out**, and everybody else of it. So you
  are refused that (`409 WOULD_LOCK_OUT`, the provider is NOT stopped) until you say that you know it:
  `torngat provider disable acme/corp --acknowledge-lock-out`. When the provider's signing key is stolen, do say it. An `admin` of
  another provider, or the emergency account, enables it again.
- **When everything you ask answers `503`**, what is stored of one of your identity providers can be damaged: your organization's
  [emergency account](#the-emergency-account) deletes that provider, and it is recorded again. If you are an `admin` signed in with another one, you can still disable a provider meanwhile, by its name:
  `torngat provider disable acme/corp`. So can a service account that is `admin`. Nobody can sign in with a provider until it is
  repaired; the emergency account is not held back by it.

`torngat deny-rule list` is for an `admin` and an `auditor` of the organization. **STATE** (`status.state` in the API) says what each does:

| State | It means |
|---|---|
| `active` | it counts |
| `node_gone` | its project was deleted. It stops nobody, also in a new project of that name: delete it |
| `unreadable` | what is stored is damaged, or names a permission that was renamed. **Nobody in the organization can do anything until it is deleted**, but list and delete rules |
| `unknown` (in the API: not there) | what the project's state is cannot be read now: ask again |

A request that is refused for such a damaged rule answers `503` with the reason `DENY_RULES_UNREADABLE`. An `admin` deletes the one that is
`unreadable`, by its name (`torngat deny-rule delete`), and makes it again. Nothing of what it said is shown: keep a copy of your rules. The same answer comes when there are more than 32: delete some.

## Conditions: when a role or a deny rule counts

A role that you give, and a deny rule, can have a **condition**: a formula that is asked at each request. It can read two things: the
[tags](tags.md) of the project (or organization) that the request is about, and the time.

- **A role with a condition is given only while the formula is true.**
- **A deny rule with a condition refuses unless the formula is false.**

Ann can change what is in the projects with the tag `env=dev`, until the end of March:

```sh
torngat access grant editor user:corp/00u1ab2cd --org acme \
  --condition "resource.tags['env'] == 'dev' && request.time < timestamp('2027-04-01T00:00:00Z')" \
  --condition-title "Development, until March"
```

What Ann asks of the organization itself, as the list of its projects, reads the organization's own tags, not those of a project: without
`env=dev` there, she is refused it. She opens a project by its name.

Nobody but the operations team deletes disks and instances in a project with the tag `env=prod`, or with no tag `env`:

```sh
torngat deny-rule create acme/no-prod-deletes --whole-org --for all \
  --except group:corp/3f0c9a4e-6d1b-4c55-9f1e-2f6a1b7c8d90 \
  --permission storage.volumes.delete --permission compute.instances.delete \
  --condition "resource.tags['env'] == 'prod'"
```

An instance's delete takes its boot disk with it, so the rule has both permissions. In a shell, put single quotes around a formula that
has a `!`, and write its texts in double quotes: `--condition 'resource.tags["env"] != "prod"'`.

What a formula can say, in the language CEL:

| Formula | It is true when |
|---|---|
| `resource.tags['env'] == 'prod'`, or `resource.tags.env == 'prod'` | the tag `env` has this value |
| `resource.tags['env'] != 'prod'` | it has another value |
| `resource.tags['env'] in ['dev', 'test']` | it has one of these |
| `has(resource.tags.env)`, or `'env' in resource.tags` | there is a tag `env`, with any value |
| `request.time < timestamp('2027-04-01T00:00:00Z')` | it is before that time, here in UTC |

Join them with `&&` (and), `||` (or), `!` (not) and brackets. Nothing else can be used: no part of a name, no name of a person or of an object.

- **A project without the tag is on the safe side.** `resource.tags['env'] == 'prod'`, and `!=` too, has no answer there: a role with
  it gives nothing, and a deny rule with it refuses. The answer is `403`, and names the missing tag to who may read the tags. A project that is
  deleted and made again starts without tags.
- **So do not ask whether the tag is there to protect something.** `has(resource.tags.env) && resource.tags.env == 'prod'` is false in a
  project without the tag, and a deny rule with it lets everybody through. `'env' in resource.tags && ...` does the same. In the same way, `!has(resource.tags.env)`
  and `!('env' in resource.tags)` give a role in every project that nobody has tagged yet.
- To say what holds for projects that have no tag of their own, attach one to the organization: `torngat tag attach env=dev --org acme`.
- **You cannot change a condition**, as nothing else of a grant or a rule: make another one, then delete the first.
- A role that somebody has without a condition is theirs, whatever the conditions of the same role say. Revoke it first.
- **A role with a condition never counts as the last `admin` of the organization, nor for giving a role to others, nor for
  [moving](folders.md#move-a-folder-or-a-project) a folder or a project.** The one exception, for giving, is a role that [was approved for a time](#approve-deny-or-end-it).
- Access that ends at a time ends from the next request on. A change that was on its way can still be made in the first seconds, and an open
  console closes about a minute later.
- A key or a value that a formula names must be there, and cannot be deleted while the formula names it.
- The title is only a name, and decides nothing. Everybody who may list the roles or the rules reads it and the formula: put nothing secret there.
- A formula has 1,024 bytes at most and is on one line. An organization, a folder or a project can have 32 grants with a condition,
  and 16 KiB of conditions. One condition, or a deny rule with its condition, takes 8 KiB at most with the tag values that it names: about a hundred values.
- The conditions on the organization and those of deny rules are asked first, then those on each folder from the top one down, and those on the project last. All
  of them share the time of one request, half a second: when those above take it all, those below have no answer.
- `503` with the reason `CONDITION_UNANSWERED` means that a condition could not be asked now: it is not taken as true or as false. Send the
  request again. When making a condition is refused with `503`, nothing was made: send it again too.
- **When the `503` goes on**, one of the formulas may be too slow: an `admin` deletes that grant or rule, and makes it again with a
  shorter formula. When you do not know which one it is, ask the platform's operator: their log names it.

`torngat access list` and `torngat deny-rule list` have a column CONDITION when something they list has one: the formula, after its title in
quotes. `-` is no condition; `unknown` means that it cannot be told, which is not the same. For a role, COUNTS says `conditional`, or `until`
and a time for one [that was approved for a time](#approve-deny-or-end-it), also when it
cannot be told now whether the rest of it counts; `no` with a reason means that it gives nothing, whatever the formula says. For a deny rule,
STATE says `active`. **An older `torngat` shows a deny rule with a condition as one that always refuses, and can miss that the only `admin` left has one**: update every one that you use first.

To make one in the API, add it to `spec`; the title can be left out:

```json
{
  "spec": {
    "role": "editor", "principal": {"kind": "user", "provider": "corp", "id": "00u1ab2cd"},
    "condition": {"title": "Development", "formula": "resource.tags['env'] == 'dev'"}
  }
}
```

An answer has it in `spec.condition` too; without the field, there is no condition. When `spec` itself is not there, what is stored is damaged,
and nothing is known of a condition. A role with a condition has no `status.applies`, unless that is `false`.

```json
{
  "title": "In production",
  "formula": "resource.tags['env'] == 'prod'",
  "tags": [
    {
      "key": "env", "key_uid": "0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6b",
      "values": [{"name": "prod", "uid": "0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6c"}]
    }
  ]
}
```

`tags` are the [tag](tags.md) keys and values that the formula names, with the identifiers they had when the condition was saved: one
deleted and made again under the same name has another. They are set for you: a request that has `tags` is refused.

## Say who may get a role for a time

Instead of an `admin` all the time, a person can be **eligible**: they may ask for the role when they need it, for an hour for
example, and somebody whom you named before approves. The role then ends by itself.

```sh
torngat access eligible add --org acme --role admin --user corp/00u1ab2cd \
  --approver user:corp/00u9xy8zw --approver group:corp/3f0c9a4e-6d1b-4c55-9f1e-2f6a1b7c8d90 --for-at-most 1h
torngat access eligible list --org acme
torngat access eligible remove 0f8c2f0e-6c1d-4a55-8a53-0d8f0c7f9b11 --org acme
```

- **An eligibility is as strong as its weakest approver.** Any one of them is enough to let the person have the role, and they
  need no role for that themselves. Name people whom you would let give it.
- **Name two approvers or more**, up to 8. With one, nobody can approve while they are away.
  Nobody approves what they ask for themself, so the person who may ask cannot be the only approver: that is refused.
- You can only make one for a role of which you hold everything yourself, in that place, as when you give it. An `admin` of the
  organization can; the `admin` of one project alone cannot. A deny rule that keeps you from giving roles there
  (`iam.roleBindings.create`) keeps you from this too. You are asked when you make it, and not again: it stays when you lose the role
  later.
- With `--project acme/web` the role is for that project. With `--folder acme/team` it is for that [folder](folders.md), and so for every
  folder and project in it. Only an `admin` of the organization can make one there too: the `admin` of the folder alone cannot. With `--group` in place of `--user`, each person of the group may ask, for
  themselves alone. All of them are people of your own organization: no service account, and nobody of another organization.
- A [local user](#local-users) of your organization is named by `local` and their `uid`, not their name:
  `--user local/0f8c2f0e-6c1d-4a55-8a53-0d8f0c7f9b11`, or `--approver user:local/0f8c2f0e-6c1d-4a55-8a53-0d8f0c7f9b11`. A [group](#groups-of-local-users) of them is named
  by `local` and its `uid` too: `--group local/...`.
- The time is 5 minutes (`5m`) to 24 hours (`24h`) at most.
- An `admin` and an `auditor` see all of them, also one from another organization to whom you gave that role. Everybody else in your
  organization sees those that name them, as who may ask or as an approver, with the others whom they name.
- `(no: provider_disabled)` or `(no: provider_gone)` beside a name in the list says that the person or the group no longer counts, and why.
  Whether somebody has left, only your identity provider knows: look at the list now and then. Of a local user it says `(no: user_disabled)`:
  they neither ask nor approve until they are enabled.
- Beside who may ask, the reason can also be the role or the place: `unknown_role` (the role was deleted), `role_replaced` (deleted, and
  another made with its name) or `another_incarnation` (the folder or the project was deleted, also when another has its name now). Such an eligibility never counts again: remove it, and make
  another if you still want one.
- An eligibility cannot be changed: remove it, and make another. A second one for the same person or group, role and place is refused.
- An organization can have 256, those on its folders and projects included. One whose folder or project was deleted stays in the list, and
  counts, until you remove it.

### Ask for the role

```sh
torngat access eligible list --org acme
torngat access request create 0f8c2f0e-6c1d-4a55-8a53-0d8f0c7f9b11 --org acme --for 30m --reason "the disk of web is full" --reference T-1
torngat access request list --org acme
torngat access request cancel 0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6b --org acme
```

- **You need no role to ask**, only an eligibility that names you or a group that your sign-in states. Give its ID: the first line lists
  yours. Your colleagues who approve read the reason, so write what you need the role for.
- You ask for the eligibility's role, where the eligibility is and for as long as it allows. For less, add `--for`, or
  `--project acme/web` or `--folder acme/team` for that project or folder alone when the eligibility is on the organization or on a folder
  that it is in.
- **A request gives you nothing until somebody approves it.** Without an answer it is over after 24 hours: ask again.
- When it is approved you have the role at once, without a new sign-in, until the time that the list shows as UNTIL. It then ends by itself. To
  go on, ask again.
- You are the only one who has it, also when a group of yours let you ask.
- You see your own requests, and an approver those that they can answer. An `admin` and an `auditor` see all of them.
- `cancel` takes a request back. The person who asked can, an approver, and an `admin`. It also works while the operator has frozen the
  organization; asking does not.
- You can have 4 requests that are pending or active, and an organization 64. When it is full, cancel one.
- When the eligibility was removed, a request by it stays open, and counts among the 64, until its day is over or somebody cancels it.
- A request that cannot be read is shown as `unreadable`, and counts as open: an `admin` removes it with `cancel`.
- 512 requests that are over stay in the list. When new ones are made, the oldest that nobody approved go first, and one that was
  approved only when no other is left.

### Approve, deny, or end it

```sh
torngat access request approve 0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6b --org acme
torngat access request approve 0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6b --project acme/web --for 10m
torngat access request deny 0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6b --org acme
torngat access request revoke 0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6b --org acme
```

- **Only an approver whom the eligibility names can approve or deny**, themself or by a group. An `admin` who is not named cannot, and nobody
  answers their own request. One approval is enough. An approver needs no role.
- When a group may ask, look whether the person is still in it before you approve: somebody who left it after they asked can still be
  approved.
- **An hour of `admin` is `admin`.** Approve it as you would give `admin`, or make an eligibility for a role that can do less.
- **Who has a role for a time can give it to others, and those keep it** when the time is over: a role, an eligibility, or a new role of your
  own. They cannot give it to themselves. Refused is what names them or a group that they are in, also as an approver, and a permission added
  to a role of your own that is there: they make a new role and give that to others. When their sign-in does not say which groups they are in, they
  cannot name any group of their identity provider: they name users, or sign in again so that it says them.
  This also holds for a role that they have for good, when they may give roles only for a time.
- **Who has `admin` for a time moves no folder and no project.** A move changes who has access, them included, so it needs `admin` that does not
  end [in three places](folders.md#move-a-folder-or-a-project). `admin` under a [condition](#conditions-when-a-role-or-a-deny-rule-counts) of
  your own does not count either.
- Some of what an `admin` does for an hour stays, and can let them in again:
  - a **service account** that they give a role: with a **key** of it, for 366 days at most, or a **trust**, with no end, by which an account of
    another organization acts as it. The same with a service account that has a role already. **An account with `admin` can then give them a
    role that does not end**: see [below](#keys-and-trusts-stay-after-the-hour);
  - an **identity provider** that they add, change or enable again: whoever controls it can later sign in as anybody of it, a permanent `admin`
    or an approver included;
  - a **[local user](#local-users)** that they create, with whatever role they give them, or a disabled one that they let in again: they hold the
    code, and can be that user later. With a **reset** they get one with which they can sign in as a user who is there and is no `admin`, nor may ask for
    it or approve it. If they take the role, or the eligibility for it, away from such a user, reset them and give it back, they hold the account of somebody who is `admin` or can become it. You see only that the role
    binding or the eligibility is new, with who made it and when, and that the user is `reset` until the code is used;
  - a **deny rule** that they remove, which held them or somebody else;
  - a **tag** that they change, so that a condition on a role of theirs becomes true;
  - an agreement with **another organization**: a new one with an organization of theirs, and a role for their account there; or one that they
    make again, so that the roles that its people had come back;
  - a **[group of local users](#groups-of-local-users)** to which they add a local user: that user has what the group has. Themself they cannot
    add;
  - a **group** that they join later, or had joined after they signed in, when they gave it a role or named it in an eligibility as who may ask
    or who approves;
  - a **project** or a **folder** that they create in a folder where they have a role that does not end: they have that role in it too;
  - an access of the [platform's support](#let-the-platforms-support-in) that they approved, for 24 hours at most;
  - **somebody else** to whom they gave a role, who can give them one.

  What they made or changed on **resources** stays too: an instance with their SSH key or their user data keeps running. That lets them into
  the instance, not into the API.

  Afterwards look at the organization's role bindings, eligibilities, own roles, service accounts with their keys and trusts, identity
  providers, local users, tags, other organizations and deny rules, at who is in the groups named there, at the projects and folders created in that time in
  a folder where they have a role that does not end, and at the instances made in that time.
- A person with an account at two of your identity providers, or with one at a provider and a [local user](#local-users), is two people here:
  nobody can tell that they approve their own request. Choose approvers who sign in the same way as who asks.
- You can give less than was asked: a shorter time with `--for`, one project or one folder of the place with `--project` or `--folder`.
  Never more.
- An approval makes a role binding for that person, which `torngat access list` shows with the others; COUNTS says `until` and the time
  when it ends. It goes some time after that, when another request there is approved. Until then it counts among the role bindings
  of its place, and among the 32 there that can have a condition, which it shares with your own. When there are 32, nothing more is
  approved there: remove one.
- `revoke` ends the role before its time. The person who has it can, an approver, and an `admin`. Removing the role binding with
  `torngat access revoke` does the same, but not while the organization is frozen.
- Removing the eligibility ends no role that was approved: revoke that too.
- A deny rule about giving roles (`iam.roleBindings.create`) stops no approval: who approves gives by the eligibility. Remove the
  eligibility too.
- The end is as exact as the clocks of the platform's servers. A role of your own that was changed after the request is given as it is
  when it is approved. When the operator restores a backup, a role that was revoked after it is there again, until its time.
- When a request that was approved cannot be read any more, `cancel` by an `admin` removes it and ends the role that it gave.
- A request of a local user who was disabled since cannot be approved, unless they are enabled again. A role that was approved for them gives
  nothing from the moment they are disabled, and works again if they are enabled before its end: `revoke` it too. A reset does not end it.
- A request of a local user who was taken out of the [group](#groups-of-local-users) that may ask cannot be approved: deny it. A role that was
  approved before is theirs until its time: `revoke` it.
- A request for a folder or a project that was deleted, or made again, cannot be approved: deny it. Nor can one for what was
  [moved](folders.md#move-a-folder-or-a-project) out of the eligibility's folder since. When a folder or a project is deleted while a role
  on it runs, the role gives nothing, and its request is shown as `active` until its time is over.
- When something is moved into or out of a folder while a role on that folder runs, the role counts in what is in the folder now. A role
  that runs on what is moved stays on it. Who may ask for a role on the folder can then ask for it in what is moved in, and a request that waits
  for the folder covers it too.
- **When you approve on a folder, you approve for what is in it at each moment** until the end, also for what is moved in after you looked. To
  give less, name one project with `--project`.
- While the operator has frozen the organization nothing is approved. `deny`, `cancel` and `revoke` work.

### Keys and trusts stay after the hour

**A key of a service account, and a trust, that somebody made with `admin` for an hour do not end with the hour.** A key works until its own end, 366 days
at most, and a trust until somebody deletes it. Nothing stops this, and nothing tells you of it. So look afterwards:

```sh
torngat service-account list --org acme                             # an account that nobody knows?
torngat service-account get acme/deploy                             # of each: its keys, and its trusts
torngat service-account disable acme/deploy                         # stops every key and every trust of it at once
torngat service-account key delete acme/deploy ci                   # a key that nobody needs
torngat service-account trust delete acme/deploy vendor/agent       # a trust that nobody needs
torngat access list --org acme                                      # the roles of these accounts; with -o json, who gave each
torngat access revoke 0f8c2f0e-6c1d-4a55-8a53-0d8f0c7f9b11 --org acme
```

`created_by` says who made a key or a trust, and `create_time` when. Do the same after somebody whom you no longer trust had `admin` for good.

**A [deny rule](#deny-rules-what-nobody-may-do-whatever-their-roles) keeps it from happening by mistake, not from somebody who wants to.** This one lets only one
group make keys and trusts:

```sh
torngat deny-rule create acme/no-lasting-access --whole-org --for all \
  --except group:corp/3f0c9a4e-6d1b-4c55-9f1e-2f6a1b7c8d90 \
  --permission iam.serviceAccountKeys.create --permission iam.serviceAccounts.trust
```

- **An `admin` for an hour can delete the rule**, as any `admin` can: no rule keeps that from them. So look at `torngat deny-rule list --org acme` too: is it still
  there, and made when you made it?
- A rule cannot be about "whoever has `admin` for a time". It is about everybody but those whom you name, as above, or about people or a group that you name:
  `--for group:...` for the group that may ask for `admin`. Such a group is then held all the time.
- Whom the rule holds cannot give `admin` to anybody either, as `admin` has these two permissions. In the exception, name somebody who has `admin` for good.
- It does not stop keys and trusts that are there already.

## Let the platform's support in

The platform's operator sees nothing of what is in your organization, and can change nothing there. When you want their help, they
ask for access, and you decide:

```sh
torngat access request list --org acme
torngat access request approve 0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6b --org acme
torngat access request approve 0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6b --project acme/web --role viewer --for 30m
torngat access request deny 0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6b --org acme
torngat access request revoke 0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6b --org acme
```

- Their request is in the list with the others, and WHO says `the platform`. Nothing tells you when one comes: agree with support, by phone
  or by ticket, before you look. **Deny one that you do not expect.**
- **It gives nothing until you approve it**, and it is over after 4 days without an answer. An approval ends by itself, after 24 hours at
  most.
- Support asks for `viewer` or `editor`, never for `admin`. `viewer` reads what is in the place, **the `user_data` of instances too: a
  password or a token in it is read with it**. **`editor` also changes and deletes there, disks and what they hold included, and opens the
  consoles of instances**, where it sees what is on the screen; the list says so again. When reading is enough, approve with
  `--role viewer`.
- `approve` shows the request that it approves. When the request is changed at that moment, nothing is approved and you are told to read it
  again. Through the API, send the `etag` that you read.
- Give less with `--project` for one project, `--for` for a shorter time, and `--role viewer`. Never more than was asked. Support is given
  no folder.
- **An `admin` of the organization answers, or its [emergency account](#the-emergency-account)**: so support can be let in also when nobody can
  sign in. In a role of your own the permission is `iam.accessRequests.approveSupport`, with `iam.accessRequests.list` and
  `iam.accessRequests.get` to see the requests, and you can only approve what you hold yourself. Someone of another organization and a
  service account cannot answer.
- While it runs, all administrators of the platform have the access. You read that it was the platform; which of them asked is in the
  operator's records, so ask them.
- An approval makes a role binding for the platform's support, which `torngat access list` shows with the others. Support can give nobody a role.
- `revoke` ends it at once. An `admin` can, who approved it, and support itself.
- **What support made or changed stays after the end.** `editor` creates and changes instances, images, volumes and networks, and
  folders and projects when the access is on the organization. Look at these afterwards, and delete what you do not know.
- **What counts is the role binding, not what the request says.** If a request says that it is over and `torngat access list` still shows one for
  the platform's support, revoke the request, or remove the role binding.
- A deny rule does not hold support, and one on `iam.roleBindings.create` does not keep anybody from letting it in. To keep people
  from it, deny `iam.accessRequests.approveSupport`.
- While the operator has frozen the organization you cannot let support in. You can deny and end it.

## The emergency account

The first account of your organization needs no identity provider. You begin with it, and after that it is for the day when nobody can sign in the usual way:
the provider is down, was set up wrongly, or a deny rule keeps everybody out. It signs in with a **passkey**: a security key, or
the passkey of a phone or a computer.

- **Whoever has the passkey is `admin` of the whole organization.** No deny rule holds the account, and it needs no role. Keep the
  passkey in a safe place, and its PIN somewhere else.
- **It starts with a code of the platform's operator.** This comes before anything else: **no identity provider can be
  recorded until the account opens**. The code is used once, on the sign-in's pages, and makes your passkey the account's:
  [step by step](sign-in.md#the-emergency-account). Give the passkey a name that says where it is kept, not whose it is.
- **It does its work with the command-line client**, for an hour at a time: `torngat login --emergency`
  ([how](sign-in.md#the-emergency-account)). Try it once before you need it. The pages of the sign-in only add passkeys.
- An `admin` and an `auditor` can see whether it opens, its passkeys by name, and how often it was used:
  `torngat org emergency ORG`, or `GET /v1/orgs/ORG/emergency`. Look at it now and then: a use that nobody can explain is a reason to call the operator. So is an
  account that none of you made: the operator can make one for an organization that has none, and nothing else tells you.
- **Have a second passkey, kept in another place.** The account can have four. On the sign-in's page, use the one that you have, then
  add the other. While the platform's operator has frozen the organization, none can be added.
- When the platform changes the controller that leads just while you sign in, the page asks you to touch your key once more.
- **When one is lost and you have another**, an `admin` takes it away by its name, and the account's session ends:
  `torngat org remove-emergency-passkey ORG NAME`, or `POST /v1/orgs/ORG/emergency:removePasskey`. The last one stays.
- **When one was stolen, look at the whole list**: whoever has a passkey can add another.
- **When you have none left, or do not know which are yours**, ask the operator for a recovery. From then on no passkey of the account signs in, and their
  new code makes one new passkey its only one. Until it is used you cannot record another identity provider; those that you have go
  on working.

### Without an `admin` for good

While the account opens, everybody can have `admin` only [for a time](#approve-deny-or-end-it), and nobody for good. Before you take away
the last `admin`:

1. **Sign in with the account once**, and see that a second passkey is where it should be. The platform knows that a passkey was recorded, not that somebody
   still has it.
2. Make the eligibilities for `admin`, each with two approvers, so that one who is away stops nobody. See that one request is approved. Who
   approves needs no role.
3. Take it away. If it is your own, or your group's, the command says so and asks for the organization's name (`--confirm acme` in a script). It
   warns you of nothing afterwards: you may not see the role bindings then.

- **Whoever has `admin` in another way can take away every `admin` that is for good, the last too**: for a time, as a person of another organization, or as a
  service account. So can anybody with the permission `iam.roleBindings.delete`. The emergency account can undo it while somebody has a passkey of it.
- **A hostile `admin`, also for an hour, can take that away too**: they remove the passkeys of the account but one that is lost, and then the last
  `admin`. Then nobody in the organization gets in, and only the operator can help, by a recovery. Nobody in the organization can prevent that one. So
  remove a passkey from the account on the day it is lost, and approve an hour of `admin` as you would give it for good.
- A [recovery](#the-emergency-account) that the operator begins closes the account until its code is used. With no `admin` left, nobody
  administers the organization in between but who has `admin` for a time.
- The last passkey cannot be taken away, with an `admin` or without.

## Local users

A **local user** is a person whose account your organization keeps here, with no identity provider: a contractor, or everybody in an
organization that has no provider. They [sign in with a passkey](sign-in.md#sign-in-with-a-passkey), in a browser. There is no
command for them yet: an `admin` creates one in the API.

```
POST /v1/orgs/acme/users?user_id=marie
{"spec": {"display_name": "Marie Tremblay"}}
```

- The answer has the user, with a `metadata.uid`, and a **code**, which is shown this once. With it Marie makes her first passkey, on the
  [sign-in page](sign-in.md#sign-in-with-a-passkey). Give her four things: the page's address, your organization's name, her user name and the code, the
  code in a way that nobody else can read: whoever uses it is Marie. It can be used for a day, or for `code_ttl_seconds`, a minute
  to a week.
- **If the answer is lost, so is the code.** The user was created: they keep the name, and one of the 256 places. Make a new code with
  `:resetPasskeys`, or delete the user.
- A new user has no role. Give one, make a deny rule, or say that they
  [may ask for a role or approve one](#say-who-may-get-a-role-for-a-time), with the provider `local` and the `uid`, not the name:
  `torngat access grant viewer user:local/0f8c2f0e-6c1d-4a55-8a53-0d8f0c7f9b11 --org acme`.
- `POST .../users/marie:disable` keeps her out from the next request on, and ends her sessions. It works while the operator has frozen
  the organization. If it is yourself, or the only one left who is `admin` of the organization, it is refused (`WOULD_LOCK_OUT`)
  unless you send `{"acknowledge_lock_out": true}`. Look first whether your [emergency account](#the-emergency-account) opens: when it does
  not, only the operator can let somebody in again, by a recovery of it.
- `:disable` also ends a code that was not used yet. After `:enable` such a user needs a new one.
  Sent again for a user who is disabled already, it ends a code that a reset made since then.
- `:enable` lets her in again, **with all the passkeys that she had**, a stolen one too: remove that
  one, or reset, before you enable. Send the `metadata.etag` that you read. No session
  comes back: she signs in again.
- `:revokeSessions` ends her sessions and nothing else: for a lost laptop, for example. While your organization is frozen, use `:disable`.
- `POST .../users/marie:resetPasskeys` is for who lost every passkey. The answer has a new code, once, as when she was created, and
  `code_ttl_seconds` is the same. **None of her passkeys signs in from then on**, also if the code is never used, and her sessions end. The passkey
  that she makes with it replaces them all. For yourself, or the last `admin`, it asks for `acknowledge_lock_out` as `:disable` does.
- **Another `admin` is reset by the [emergency account](#the-emergency-account) alone.** If Marie has the role `admin` on the organization,
  under a condition too, everybody else is refused with the reason `EMERGENCY_ACCOUNT_ONLY`: sign in with the emergency account and send the
  same request. The same holds when an [eligibility](#say-who-may-get-a-role-for-a-time) on the organization lets her ask for `admin` or approve
  it: whoever were her could become an `admin`, or make one. She can reset herself. The same refusal for any other user means that a role binding
  on the organization, or an eligibility, cannot be read: remove that one, or use the emergency account. A role of your own does not count,
  whatever it allows, nor does `admin` on a folder or a project.
- **This can be got around**: another `admin` takes the role or the eligibility away, resets her, and gives it back. And whoever left the emergency account
  [only a passkey that is lost](#without-an-admin-for-good) keeps every reset of an `admin` from you, until the operator recovers the account.
- **Whoever has the code is Marie**, with all her roles, and every `admin` can make one for every user who is no `admin` and
  cannot become or approve one. So **give the role `admin`, or such an eligibility, once she has made her passkey**: a code that was made before
  is still good after either. If she has the role already and lost her first code, the
  emergency account makes another, or you take the role away first. Nobody in your
  organization is told: until the code is used she shows as `reset`, and afterwards only the `create_time` of her passkey says that it is
  new. She finds that her own passkey no longer works.
- `:removePasskey` with `{"name": "phone"}` takes one passkey away, for a phone that was stolen, and ends her sessions. It works while your
  organization is frozen. The last one is never taken away: use `:resetPasskeys` or `:disable`.
  **If somebody uses the stolen passkey now, `:disable` her first**, then take it away, then `:enable`: who signs in again and
  again can make `:removePasskey` fail, but not `:disable`.
- `PATCH .../users/marie` changes the display name. `:rename` with `{"name": "marie-t"}` gives her another name to sign in with. She is the same
  user: her roles, passkeys and sessions stay. The earlier name is free, and somebody else can get it.
- `DELETE .../users/marie` deletes her, for good: disable her first, and remove the role bindings, the deny rules and the
  eligibilities that name her, as who may ask or as an approver. The refusal says which they are. An exception of a deny rule does not count: a deleted user is let through no more. Somebody created later under the
  name is another person, with none of her roles.
- A deny rule says in `status.local_users` which of your local users that it names are `disabled` or `gone`.
- `status.state` is `invited` (no passkey yet), `active`, `disabled`, `reset` (no passkey signs in until a new code is used) or `unreadable`
  (what is stored is damaged: she cannot sign in, and all that can be done is to delete her and create her again).
- An `admin` and an `auditor` see them all. An organization can have 256, disabled ones included. Service
  accounts are not among them.
- **To have no local users**, make a deny rule for everyone on the three permissions that create one, let one in again and make a new code:

  ```sh
  torngat deny-rule create acme/no-local-users --whole-org --for all --permission iam.users.create --permission iam.users.update \
    --permission iam.users.resetPasskeys
  ```

  Those who are there stay until you disable them. Any `admin` can delete the rule, and the emergency account passes it.
- **An organization that you [let in](other-organizations.md) brings its local users too**, as it does the people of its identity
  provider: a role that you give to one of them counts.

### Groups of local users

Local users can be in **groups**, which an `admin` makes in the API. A group of your identity provider is another thing: that one is
managed there.

```
POST /v1/orgs/acme/groups?group_id=network-team
{"spec": {"display_name": "Network team"}}

POST /v1/orgs/acme/groups/network-team:addMember
{"user": "marie"}
```

- **Whoever is added or removed is signed out**, and has the groups of now once they sign in again. To add somebody who is in the group
  already changes nothing, and so does to remove somebody who is not.
- `:removeMember`, with the same body, takes somebody out. `GET .../groups/network-team/members` says who is in it, and
  `status.groups` of a user which groups they are in, by the groups' `uid`.
- `PATCH` changes the display name, and `:rename` with `{"name": "net"}` the name. It is the same group, with the same members.
- **A role, a deny rule or an eligibility names a group by `local` and its `uid`**, never by its name:
  `torngat access grant viewer group:local/0f8c2f0e-6c1d-4a55-8a53-0d8f0c7f9b11 --project acme/web`. In the API it is a `principal` of the kind
  `group`, with `"provider": "local"`.
- **To add somebody to a group gives them all that the group has.** A deny rule that keeps somebody from giving roles
  (`iam.roleBindings.create`) does not keep them from this: name `iam.groups.addMember` in it too. A group with the role `admin` makes
  everybody in it an administrator: then only the emergency account [makes a new code](#local-users) for them.
- The last one who administers your organization by a group is taken out of it only when the request says `"acknowledge_lock_out": true`.
- `DELETE` deletes a group that has no members and that nothing names. The refusal says how many members are to be removed, and which role
  bindings, deny rules and eligibilities. An exception of a deny rule does not count: it then lets nobody through. A group that is made
  later under the name is another.
- An organization can have 64 groups, and a user can be in 32. An `admin` and an `auditor` see them all.
- An `admin` whose role ends (it was [asked for](#say-who-may-get-a-role-for-a-time)) adds others and not themself. One whose role has a
  condition adds nobody.
- While the operator has frozen your organization no group changes. To keep somebody out then, `:disable` them.

## Keep access small

- **Have few people with `admin` on the organization.** They can do everything in it, and lift every deny rule. Give a role on a project when
  that is enough.
- **Who only adds people needs no `admin`.** You can give only what you hold yourself. So with a role of your own that has the permissions of
  `viewer` and `iam.roleBindings.create`, a person can give `viewer`, or that same role, and cannot give `editor`.
- **To protect a project, make the rule for everyone, except the people who may change it**, as in the example above. Whoever gets a role
  later is then kept out too. `--for all` is people and service accounts; `--for users` leaves the service accounts out.
- **A rule that names one person is weak when that person may give roles.** Stopped in one project, they can still give a role on the whole
  organization, if they hold it there, to somebody else whom the rule does not name.
- **To protect production with a condition, write the rule for everyone, except the people who may change it.** A rule with a condition that
  names one person can be got around when that person may give roles: they give one where, or while, the condition does not hold them.
- **When tags decide, protect the tags too.** Who may change a tag, or delete a rule, is not held by a rule that reads the tag. Make a second
  rule, without a condition, on the changes of tags, for everyone except those who manage them:
  `torngat deny-rule create acme/tags --whole-org --for all --except group:corp/... --permission iam.tagBindings.create --permission
  iam.tagBindings.delete --permission iam.tagKeys.delete`. An `admin` can still delete the rules.
- **Do not give `admin` on the organization under a condition on tags.** Who has it can change the tags, and so where they are `admin`.
- **When access ends at a date, look at the keys.** A [service account](service-accounts.md)'s key that somebody made before the date works
  after it, with the roles of the account. Delete those that are not needed. Look at the [local users](#local-users) too: one that they created is
  still there, with a passkey that they may have made themselves. `created_by` says who created each. Do the same when the key of a service
  account with `admin` was stolen: to delete the key does not undo what was done with it.

## The API

| Operation | Request |
|---|---|
| Who may ask for a role for a time: make, list | `POST /v1/orgs/{org}/eligibilities`, `GET` on the same |
| Read, remove one | `GET`, `DELETE /v1/orgs/{org}/eligibilities/{id}` |
| Ask for a role for a time; list the requests | `POST /v1/orgs/{org}/accessRequests`, `GET` on the same |
| Read one; take it back | `GET /v1/orgs/{org}/accessRequests/{id}`, `POST /v1/orgs/{org}/accessRequests/{id}:cancel` |
| Approve a request, of the platform's support too; deny it; end the role | `POST /v1/orgs/{org}/accessRequests/{id}:approve`, `:deny`, `:revoke` |
| Give a role | `POST /v1/orgs/{org}/roleBindings`, `POST /v1/orgs/{org}/projects/{project}/roleBindings` |
| List | `GET` on the same |
| Read, take back | `GET`, `DELETE .../roleBindings/{id}` |
| What was given there and above it, with whether it counts | `GET /v1/orgs/{org}/policy`, `GET /v1/orgs/{org}/projects/{project}/policy` |
| Why somebody has a permission in a place, or not | `POST /v1/orgs/{org}/policy:troubleshoot` |
| Local users | [see there](users.md#in-the-api) |
| The roles of the organization | `GET /v1/orgs/{org}/roles`, `GET /v1/orgs/{org}/roles/{role}` |
| Make, change, delete one of its own | `POST /v1/orgs/{org}/roles?role_id=NAME`, `PATCH`, `DELETE /v1/orgs/{org}/roles/{role}` |
| Deny rules: make, list | `POST /v1/orgs/{org}/denyRules?deny_rule_id=<name>`, `GET` on the same |
| Read, delete one | `GET`, `DELETE /v1/orgs/{org}/denyRules/{name}` |

```json
{"spec": {"role": "editor", "principal": {"kind": "user", "provider": "corp", "id": "00u1ab2cd"}}}
```

To ask for a role for a time, with the time in seconds; `node`, `seconds` and `reference` can be left out:

```json
{
  "eligibility": "0f8c2f0e-6c1d-4a55-8a53-0d8f0c7f9b11",
  "node": {"kind": "project", "org": "acme", "project": "web"},
  "seconds": 1800,
  "reason": "the disk of web is full",
  "reference": "T-1"
}
```

To ask why somebody has a permission or not. `node` is the organization, or a folder or a project of it; `groups` can be left out:

```json
{
  "principal": {"kind": "user", "provider": "corp", "id": "00u1ab2cd"},
  "permission": "compute.instances.create",
  "node": {"kind": "project", "org": "acme", "project": "web"},
  "groups": ["3f0c9a4e-6d1b-4c55-9f1e-2f6a1b7c8d90"]
}
```

Leave `groups` out for a person whose `whoami` has `"groups": null`; `[]` is for one whose has `[]`. `access` in the answer is `allowed`, `denied`, `frozen`, `depends_on_groups` or `undecided`; each entry of `role_bindings` and `deny_rules` has its `effect`.

The body of `:approve` is `{}` for all that was asked, or less of it: `{"seconds": 600, "node": {"kind": "project", "org": "acme",
"project": "web"}}`. Add the `"etag"` of the request as you read it: when it was changed since, it is not approved (`409`).

For a role of your own, add `"role_owner": "organization"` beside `role`. To make one:

```json
{"title": "Night shift", "permissions": ["compute.instances.list", "compute.instances.get"]}
```

The list of roles takes `?permission=`. The list of grants takes `?role=`, and `&role_owner=organization` for a role of your
own: without it, the grants are those of the role above of that name. A page can have fewer than `page_size`, or none,
while there is a `next_page_token`: only an answer without one is the last.

A `PATCH` takes `title`, `description` and `permissions`, the whole list; what is left out stays. You can also send the
role back as you read it: its other fields are ignored when they are what the role has now, and refuse the change with
`400` when they are not. In an answer, a role with no
`owner` is one of the four above. When two have one name, `GET` of that name answers yours, and the list has both.

The deny rule above, as the API takes it (`--changes` is `"sets": ["changes"]`):

```json
{
  "node": {"kind": "project", "org": "acme", "project": "prod"},
  "spec": {
    "principals": [{"kind": "all"}],
    "except": [{"kind": "group", "provider": "corp", "id": "3f0c9a4e-6d1b-4c55-9f1e-2f6a1b7c8d90"}],
    "permissions": ["storage.volumes.delete", "compute.instances.delete"]
  }
}
```

In a role, `kind` is `user`, `group` or `service_account`, and `organization` beside it names people
[of another organization](other-organizations.md#give-them-a-role). A grant is never changed: take it back and give another. A `403 PERMISSION_DENIED` names, in
`error.details`, the permission that was missing, where, and the roles that hold it. When a deny rule refused it, `reason` is
`DENIED_BY_RULE` and `decided_by` names the rules, four at most: no role would do.
