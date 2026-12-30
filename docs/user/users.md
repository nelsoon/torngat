# Local users

A **local user** is a person whose account your organization keeps here, with no identity provider: a contractor, or everybody in an
organization that has no provider. They [sign in with a passkey](sign-in.md#sign-in-with-a-passkey), in a browser and with the command-line
client. An `admin` manages them, and an `auditor` sees them. The [emergency account](access.md#the-emergency-account) can do it too, so it can make
the first one.

## Add a user

```sh
torngat user create acme/marie --display-name "Marie Tremblay" --out marie-code
```

The answer has the user, with a `metadata.uid`. The file has a **code**, which is shown nowhere else. With it Marie makes her first passkey.

1. Give her four things: the address of the [sign-in page](sign-in.md#sign-in-with-a-passkey), your organization's name, her user name and the
   code, the code in a way that nobody else can read. **Whoever uses it is Marie.** Then delete the file.
2. She makes her passkey. The code can be used once, for a day, or for `--ttl-seconds`, a minute to a week. `torngat user get acme/marie` then
   says `active`.
3. A new user has no role. Give her one: `torngat access grant viewer user:local/marie --org acme`.

- **Give the role `admin`, or an [eligibility](access.md#say-who-may-get-a-role-for-a-time) for it, once she has made her passkey.** A code that was
  made before is still good after either, and whoever has it is then an `admin`, or can become one. The client
  warns you, before it asks for the role, when a code of hers can still be used. If somebody else can have the code, take the role or the
  eligibility away first, then run `torngat user reset-passkeys acme/marie --out marie-code`: once she has `admin`, only the emergency account can make her next code.
- **If the file is lost, or the client says that the code may be lost**, the user can be there all the same: they keep the name, and one of the 256 places.
  Make a new code with `torngat user reset-passkeys acme/marie --out marie-code`, or delete the user.
- An organization can have 256 local users, disabled ones included. Service accounts are not among them.

## Name a user

Commands take the name, `user:local/marie`, and find her `uid`: that is what a role, a deny rule or an eligibility keeps. For that you must be
allowed to read users. With `user:local/UID` nobody is looked for: a program that uses the API sends the `uid`.

- A role stays hers when she is renamed, and somebody created later under her name gets none of it.
- What names her shows the name that she has now, beside the `uid`: a role binding in `status.user_name`, an eligibility in the
  `user_name` of `status.principal` and of each of `status.approvers`, and a deny rule in `status.local_users`, which also says whether she is
  `active`, `disabled` or `gone`. A request for a role for a time says the same in `local_users`, of who asked, approved and ended it. The answer to
  [why somebody has access](access.md#why-somebody-may-do-something-or-may-not) shows it in the role bindings. Whoever can read one of these sees the names in
  it. `torngat whoami` tells Marie her own, and `GET /v1/orgs/acme/whoami` in `user_name`.

## Keep somebody out

```sh
torngat user disable acme/marie
```

She is out from the next request on, and her sessions end. A code that was not used yet is gone. It works while the operator has frozen the
organization.

- If it is yourself, or the only one left who is `admin` of the organization, it is refused (`WOULD_LOCK_OUT`) unless you add
  `--acknowledge-lock-out`. Look first whether your [emergency account](access.md#the-emergency-account) opens: when it does
  not, only the operator can let somebody in again, by a recovery of it.
- Sent again for a user who is disabled already, it ends a code that a reset made since then.
- `torngat user enable acme/marie` lets her in again, **with all the passkeys that she had**, a stolen one too: remove that
  one, or reset, before you enable. No session comes back: she signs in again. If she had no passkey yet, make a new code.
- `torngat user revoke-sessions acme/marie` ends her sessions and nothing else: for a lost laptop, for example. While your
  organization is frozen, use `disable`.

## A passkey is lost or stolen

**She has another one**: take the lost one away. Her sessions end too.

```sh
torngat user remove-passkey acme/marie phone
```

It works while your organization is frozen. The last one is never taken away: use `reset-passkeys` or `disable`.
**If somebody uses the stolen passkey now, disable her first**, then take it away, then enable: who signs in again and
again can make `remove-passkey` fail, but not `disable`.

**She lost every passkey**: reset her.

```sh
torngat user reset-passkeys acme/marie --out marie-code
```

The file has a new code; `--ttl-seconds` says how long it can be used, as at `create`. **None of her passkeys signs in from then on**, also if the code is never used, and her
sessions end. The passkey that she makes with it replaces them all. For yourself, or the last `admin`, it asks for `--acknowledge-lock-out` too.

- The client shows her `uid` and her display name, and asks for her name again (`--confirm marie` without a terminal). If the name went to
  somebody else meanwhile, it is their passkeys that stop: the client says whose, and deletes the file with their code. Tell them, and reset them for a code of their own.
- **Be sure that it is Marie who asks.** Whoever has the code is Marie, with all her roles, and every `admin` can make one for every user
  who is no `admin` and cannot become or approve one. Nobody in your organization is told: until the code is used she shows as `reset`, and
  afterwards only the `create_time` of her passkey says that it is new. She finds that her own passkey no longer works.
- **Another `admin` is reset by the [emergency account](access.md#the-emergency-account) alone.** If Marie has the role `admin` on the
  organization, herself or by a [group](#groups), under a condition too, everybody else is refused with the reason `EMERGENCY_ACCOUNT_ONLY`: sign in with the emergency account and
  run the same command with `--session acme-emergency`. The same holds when an [eligibility](access.md#say-who-may-get-a-role-for-a-time) on the
  organization lets her ask for `admin` or approve it, herself or by a group: whoever were her could become an `admin`, or make one. She can reset herself. The same refusal
  for any other user means that a role binding on the organization, or an eligibility, cannot be read: remove that one, or use the emergency
  account. A role of your own does not count, whatever it allows, nor does `admin` on a folder or a project.
- **This can be got around**: another `admin` takes the role or the eligibility away, resets her, and gives it back. And whoever left the
  emergency account [only a passkey that is lost](access.md#without-an-admin-for-good) keeps every reset of an `admin` from you, until the operator
  recovers the account.
- If she is `admin` already and lost her first code, the emergency account makes another, or you take the role away first.

## Rename and delete

- `torngat user update acme/marie --display-name "Marie T."` changes the name for people to read.
- `torngat user rename acme/marie marie-t` gives her another name to sign in with. She is the same
  user: her roles, passkeys and sessions stay. The earlier name is free, and somebody else can get it.
- `torngat user delete acme/marie` deletes her, for good: disable her first, and remove the role bindings, the deny rules and the
  eligibilities that name her, as who may ask or as an approver. The refusal says which they are. An exception of a deny rule does not count: a
  deleted user is let through no more. Somebody created later under the name is another person, with none of her roles.

## Groups

Local users can be in **groups**, which an `admin` makes. A group of your identity provider is another thing: that one is
managed there.

```sh
torngat group create acme/network-team --display-name "Network team"
torngat group add-member acme/network-team marie
torngat access grant viewer group:local/network-team --project acme/web
```

- **Whoever is added or removed is signed out**, and has the groups of now once they sign in again. To add somebody who is in the group
  already changes nothing, and so does to remove somebody who is not.
- `torngat group remove-member acme/network-team marie` takes her out. `torngat group list-members acme/network-team` says who is in it, and
  `torngat user get acme/marie` which groups she is in, by their `uid`.
- `torngat group update` changes the display name (`--display-name`), and `torngat group rename acme/network-team net` the name. It is the same
  group, with the same members and roles.
- **A role, an eligibility and a deny rule take `group:local/network-team`**: the client finds its `uid`, which is what they keep. With
  `group:local/UID` no group is looked for. The lists show the `uid` alone: `torngat group list --org acme` says which group it is.
- **To add somebody to a group gives them all that the group has**, also what [another organization](other-organizations.md) gave it. You do
  not see that here: ask them. A deny rule that keeps somebody from giving roles
  (`iam.roleBindings.create`) does not keep them from this: name `iam.groups.addMember` in it too. A group with the role `admin` makes
  everybody in it an administrator: then only the emergency account [makes a new code](#a-passkey-is-lost-or-stolen) for them.
  So add Marie to such a group once she has made her passkey, as with the role itself. When you give a group the role `admin`, or an eligibility
  for it, the client [warns you](#add-a-user) of each member whose code can still be used, and so it does when you add somebody to such a group. It does not know
  what another organization gave the group.
- **A deny rule on a group holds who is in it.** It does not hold an `admin` of the organization: they can take themself
  out, or delete the rule, which no rule can keep them from.
- The last one who administers your organization by a group is taken out of it only with `--acknowledge-lock-out`.
- `torngat group delete` deletes a group that has no members and that nothing in your organization names. The refusal says how many members are to be removed, and which role
  bindings, deny rules and eligibilities. An exception of a deny rule does not count: it then lets nobody through. A group that is made
  later under the name is another. A role that another organization gave the group does not hold back the delete. It stays there, for nobody,
  until they remove it.
- An organization can have 64 groups, and a user can be in 32. An `admin` and an `auditor` see them all.
- An `admin` whose role ends (it was [asked for](access.md#say-who-may-get-a-role-for-a-time)) adds others and not themself. One whose role has a
  condition adds nobody.
- While the operator has frozen your organization no group changes. To keep somebody out then, use `torngat user disable`.

## What the list shows

`torngat user list --org acme` has the name, the `uid`, the state, the passkeys and until when a code can be used.

| State | It means |
|---|---|
| `invited` | No passkey yet: the first code was not used |
| `active` | Their passkeys sign in |
| `disabled` | Nothing signs in until you enable them |
| `reset` | No passkey signs in until the new code is used |
| `unreadable` | What is stored is damaged: they cannot sign in, and all that can be done is to delete them and create them again |

## Without local users

Make a deny rule for everyone on the three permissions that create one, let one in again and make a new code:

```sh
torngat deny-rule create acme/no-local-users --whole-org --for all --permission iam.users.create --permission iam.users.update \
  --permission iam.users.resetPasskeys
```

Those who are there stay until you disable them. Any `admin` can delete the rule, and the emergency account passes it.

**An organization that you [let in](other-organizations.md) brings its local users too**, as it does the people of its identity
provider: a role that you give to one of them counts.

## In the API

| To | Send |
|---|---|
| Create one, with `{"spec": {"display_name": "Marie Tremblay"}}` | `POST /v1/orgs/{org}/users?user_id=NAME` |
| List, read | `GET /v1/orgs/{org}/users`, `GET /v1/orgs/{org}/users/{user}` |
| Keep one out, or make a new code | `POST /v1/orgs/{org}/users/{user}:disable`, `:resetPasskeys`: `{"acknowledge_lock_out": true}` for yourself or the last `admin` |
| Let one in again | `POST /v1/orgs/{org}/users/{user}:enable` with the `metadata.etag` that you read |
| End the sessions; take a passkey away; rename | `POST /v1/orgs/{org}/users/{user}:revokeSessions`; `:removePasskey` with `{"name": "phone"}`; `:rename` with `{"name": "marie-t"}` |
| Change the display name; delete one | `PATCH`, `DELETE /v1/orgs/{org}/users/{user}` |
| Groups of local users: create, list, read | `POST /v1/orgs/{org}/groups?group_id=NAME`, `GET` on the same, `GET /v1/orgs/{org}/groups/{group}` |
| Who is in one; add a user; remove one | `GET /v1/orgs/{org}/groups/{group}/members`, `POST /v1/orgs/{org}/groups/{group}:addMember` with `{"user": "marie"}`, `:removeMember` with the same, and `"acknowledge_lock_out": true` for the last `admin` |
| Change a display name; rename; delete one | `PATCH /v1/orgs/{org}/groups/{group}`, `POST .../{group}:rename`, `DELETE /v1/orgs/{org}/groups/{group}` |

A role, a deny rule and an eligibility name a group by its `uid`: `{"kind": "group", "provider": "local", "id": "UID"}`.

The answer that has a `code` shows it this once. `code_ttl_seconds` says how long it can be used.
