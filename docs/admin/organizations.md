# Organizations and projects

An **organization** is one tenant of the platform: a customer, a company, a department. A **project** is a place inside
an organization where instances, volumes, images and networks are. The operator makes the organizations, by hand or
from a program such as a billing system.

## What does not work yet

- **A damaged record of an organization's folders cannot be repaired by a command.** Until it is, no folder of that organization
  is made or deleted and no project is made in one, and so an organization with folders cannot be deleted either: see [Troubleshooting](troubleshooting.md).
- An organization's people sign in with its own [identity provider](identity-providers.md), or as its [local users](../user/users.md)
  with a passkey, and need a [role](cli.md#roles-and-access). [How the first of them gets both](#its-first-administrator). Each organization also
  has its [super admin](#its-super-admin).

## Names

Each organization and each project has three things that say which one it is:

| | What it is | Can it change? |
|---|---|---|
| Name | short, used in every address and command: `acme`, `acme/web`. Lowercase letters, digits and `-`, starting with a letter, at most 63 characters | never |
| Display name | a text for people, at most 128 bytes; may be empty. Two organizations can have the same one: it proves nothing | yes |
| `uid` | given by the platform when the object is made; no other object ever has it | never |

- An organization's name is unique on the platform. It is that organization's for ever: the name of a deleted one is never
  given to another. Choose it with care.
- A project's name is unique in its organization. Two organizations can each have a project `web`. The name of a deleted
  project can be used again, by a new project with another `uid`.
- You cannot make an organization named `platform`, `system`, `torngat` or `default`. `system` is there already: it is
  [your own](#your-own-workloads).

There is also a description, at most 256 bytes, which can change, and labels (`metadata.labels`), which a program can set.

**The customer reads and changes the description and labels of its organization and its projects**, as it does the
display names.

- Write nothing there that the customer should not see: keep contract numbers, prices and notes about it in your own
  system.
- Do not rely on them, in a billing program for example: use the `uid`, which never changes.

## By hand

```sh
torngat org create acme --display-name "Acme Inc."
torngat org list
torngat org show acme
```

What is in it is the customer's to make, and so are its texts from then on. An `admin` of the organization, or its
[super admin](#its-super-admin), does this:

```sh
torngat org update acme --display-name "Acme Group" --description "web shop and its tests"
torngat project create acme/web --display-name "Website"
torngat project list --org acme
torngat project show acme/web
torngat project update acme/web --description "public site"
```

`status.phase` is `active`, or `deleting` while the object is being deleted.

## What you cannot do in a customer's organization

An administrator's key does nothing on the customers' API: each request there is refused with `403` and the reason
`ADMIN_KEY_REFUSED`. You keep what is the platform's: make and delete organizations, their recovery, suspensions, on which node an
instance runs, the nodes' logs, and [your own organization](#your-own-workloads).

| You can no longer | Who does it now |
|---|---|
| See what is in the organization: its projects' settings, why an instance or an operation failed, a console | its people. Ask them for the text of the error, or the operation's name. Of instances, volumes and images you still see names, projects, phases and places, with [`torngat placement`](cli.md#where-instances-volumes-and-images-are) |
| Take one stolen passkey away from its super admin | an `admin` of it, or the account itself. Yours is the [recovery](#when-every-passkey-is-lost), which ends all of them |
| Repair its limits, custom constraints, roles, deny rules, tags or an identity provider's record | its super admin, which no deny rule and none of these holds back |
| Prepare a project, a first service account or a limit; change its display name or how long a session lasts | its super admin, which is there first |
| Delete what is in the organization of a customer who left, to delete it or to free a node, a pool or a volume type | you, [with a recovery](#a-customer-who-left) |

To help a customer in their organization, [ask them for access](#access-for-support). **Without them there is no other way in for you than a
recovery of the super admin.** It ends every passkey that the customer has, and it is logged.

## Access for support

```sh
torngat support request acme/web --reason "ticket 1234: web does not start" --reference 1234
torngat support request acme/web --role editor --for 2h --reason "ticket 1234: replace the boot disk"
torngat support list acme
torngat support show acme 0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6b
torngat support cancel acme 0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6b
torngat support revoke acme 0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6b
```

1. **Ask.** You need the name of the organization, and of the project: you cannot look them up in it. Ask for the least that does:
   one project, `viewer`, a short time. `viewer` reads. `editor` also changes and deletes, and opens consoles. You cannot ask for
   `admin`.
2. **Tell the customer.** Nothing tells them. An `admin` of the organization, or its super admin, approves it
   ([their guide](../user/access.md#let-the-platforms-support-in)) and can give less than you asked for. They read the reason and
   the reference.
3. **Look with `list`** until it says `active`, for whom ON says and until UNTIL. Then work on the customers' API with your administrator's key:

   ```sh
   torngat --key-file ~/.config/torngat/admin.pem --project acme/web instance list
   ```

4. **End it with `revoke`** when you are done. It also ends by itself.

- **Any administrator's key has the access while it runs**, not only the one that asked. Each change is in the log with the name of the key.
- A request is over after 4 days without an answer. An hour is asked for when you give no `--for`; 24 hours is the most.
- An organization can have 8 that are pending or active. 512 that are over are kept.
- You see that the customer approved, denied or ended it, not who did.
- What you were not given is refused with `403` and `ADMIN_KEY_REFUSED`, as without an access. You cannot give anybody a role.
- A suspended organization or project is not asked for: end the suspension first, or change nothing. An access that runs while you suspend it goes on
  reading, and changes nothing.

## Its first administrator

A new organization has nobody in it, and its **super admin comes first**: no identity provider is recorded in an
organization until that account opens, so there is always a way in that needs no provider. The order is:

1. [The super admin](#its-super-admin): you make a code, and the customer makes a passkey with it. That is done on the
   pages of the web interface and nowhere else, so [write its names](install.md#browsers) before your first customer.
2. The identity provider of its people, which the customer records with that account.
3. The first person with `admin`, from the same account.

The steps are under [a new customer](#a-new-customer). Then that person does the rest. Tell them to give the role `admin` to a second
person too.

## When nobody administers it any more

The only administrator left, or the provider was shut down. The customer puts it right with the organization's
[super admin](#its-super-admin), which is administrator there whatever is in the organization. While it opens
(`torngat org super-admin-status acme` says `open`), they need nothing of you. Else recover it: **that is your only way to let
somebody in.**

1. **Be sure who asks you for it**: the platform cannot tell whether that person speaks for the customer, and whoever has the code can
   do everything there. Then make the code with an **administrator's key**. From this command on none of the account's passkeys
   signs in any more:

   ```sh
   torngat org super-admin-code acme --recover --out acme-code
   ```

2. The customer [uses the code](../user/sign-in.md#the-super-admin), which makes them a new passkey, and signs in:

   ```sh
   torngat login --super-admin --organization acme --sign-in https://signin.example.com
   ```

3. With that session, which is named `acme-super-admin`, they disable what they do not trust, and give one of their people `admin`. **Every
   command of the account has `--session acme-super-admin`**: without it `torngat` takes a key file or another session that is on that
   machine, and `logout` ends that one:

   ```sh
   torngat --session acme-super-admin provider disable acme/old
   torngat --session acme-super-admin service-account disable acme/deploy
   torngat --session acme-super-admin access grant admin user:corp/00u9xy8zw --org acme
   torngat --session acme-super-admin logout
   ```

   If no provider is left that works, they [record one](identity-providers.md#record-it) before that. Or they make a
   [local user](../user/users.md#add-a-user), who needs none, and give `admin` to `user:local/NAME` once that user has a passkey.

Two things that this costs:

- **It needs the sign-in's page and a passkey.** While [the pages](install.md#browsers) do not work, or the name in `SIGN_IN` is not
  right, nobody uses the code, and you have no other way to let somebody in: repair the pages first.
- **While the organization is suspended nobody is made `admin`.** The account signs in, reads, and disables providers and service
  accounts. Everything else waits until you end the suspension.

If somebody hostile is in the organization, keep them out before you let anybody in:

1. [Suspend the organization](#suspend-a-customer). From then on nobody there makes or gives anything. Whoever is hostile can still
   read, and open consoles, until step 3.
2. Recover the super admin, as in step 1 above, and hand the code to somebody of the customer whom you are sure of. A suspension
   stops neither the recovery nor the use of the code.
3. With that account they stop every way in that they do not trust, which a suspension allows. People and service accounts of other
   organizations can be `admin` here too, so they look at the agreements as well:

   ```sh
   torngat --session acme-super-admin provider list --org acme
   torngat --session acme-super-admin provider disable acme/corp
   torngat --session acme-super-admin user list --org acme
   torngat --session acme-super-admin user disable acme/marie
   torngat --session acme-super-admin service-account list --org acme
   torngat --session acme-super-admin service-account disable acme/deploy
   torngat --session acme-super-admin external-org list --org acme
   torngat --session acme-super-admin external-org delete acme/partner
   ```

   A suspension lets everybody disable, and delete keys and agreements, whoever is hostile too. Each of these can refuse the command of step 2
   ("changed: read it again") or the use of the code (`503`) that comes at the same moment: send it again, the same code can be used
   again. That ends by itself: while the organization is suspended, each thing that is there can be disabled or deleted only once. It
   stops at once when the account disables the provider or the service account that they sign in with, or deletes the agreement that
   lets them in. A `503` can also mean that the pages serve as many requests as they can at the moment: try again a little later.
   If it cannot wait for the customer, use the code yourself, and recover once more for the customer afterwards.
4. End the suspension. Then the account removes the rest: the roles that they do not know (`torngat --session acme-super-admin access list --org acme`), those on
   projects too, the service accounts and the providers; and it gives `admin` to who shall have it.

| The account is told | It does |
|---|---|
| "no super admin yet", or "a super admin that does not open" | you made a newer code since: a new provider is recorded only once that code is used |
| "has at most 4 identity providers" | use one of them, or disable one, take back its roles and delete it |
| "the record of ... cannot be read: delete it first" | a damaged provider keeps every person out but the super admin. `torngat provider delete acme/corp` says how; its name cannot be used again |
| "has 256 role bindings" | `torngat access revoke` one that is not needed |
| "retry in 60 s" | a provider is recorded a minute after the last was recorded or deleted, and enabled a minute after its keys were last thrown away, as a stop does |
| "has this issuer already" | another provider of the organization has the same issuer: give `admin` to the person by that one, or delete it first |

If a provider is disabled, somebody stopped it, maybe as its keys were stolen. If it is safe to use, `torngat provider enable` starts it
again, and every role that its people have counts again.

**A deny rule holds the new administrator, and not the super admin.** One about everybody can leave the administrator only the list
and the delete of the deny rules: `torngat deny-rule list --org acme`.

## Its super admin

An organization's **super admin** is an account, not a role: it cannot be given to anybody.

The first account of an organization needs no identity provider, and comes before one is recorded: it signs in with a passkey (a security key, or the one
of a phone or a computer), is administrator of the organization, and no deny rule and no provider that is down keeps it out.
You make a code, and somebody of the organization uses it, once, to make their passkey the account's.

It gets its passkeys on the pages of the [web interface](install.md#browsers), and does its work with the command-line client
([`torngat login --super-admin`](../user/sign-in.md#the-super-admin)), for an hour at a time. In Chrome its session can be tied to
the browser that signed in ([Browsers](install.md#browsers)).

**Before the first code, be sure of the name in [`SIGN_IN`](install.md#browsers), and open that address in a browser.** Every passkey is bound to it for ever: under
another name none signs in, and each organization needs a recovery.

```sh
torngat org super-admin-code acme --out acme-code
torngat org super-admin-status acme
```

- The first writes the code to a new file that you alone can read. It can be used for a day, or as long as `--ttl-seconds` says,
  from a minute to 7 days. A new code ends the one before.
- **Whoever has the code becomes administrator.** Hand it over in person, or by a way that only they read, then delete the file.
- Tell them the address too, by another way: the one in `SIGN_IN` with the organization's name, such as `https://signin.example.com/#acme`. There
  they choose "I have a code for the super admin": [what they do](../user/sign-in.md#the-super-admin).
- The organization must be **empty** and not suspended when the code is made and when it is used: without an identity provider, a role
  given on it, a folder, a project, a service account, or an agreement with [another organization](../user/external-organizations.md), damaged
  ones too. So have it used before you make anything else there. For an organization that is in use and has no super admin, or
  lost it, an administrator's key makes a code with `--recover` ([below](#when-every-passkey-is-lost)).
- The second shows whether the account opens, and nothing else of the organization:

  | `state` | It means |
  |---|---|
  | `none` | there is no account. With a `code_expire_time`, a code waits to be used until then |
  | `open` | `passkey_count` passkeys sign in. It has been open since `open_since` at least: that is when the oldest passkey that it still has was made |
  | `blocked` | none signs in. With a `code_expire_time`, a recovery's code waits until then. Without one, that code is over, or the account cannot be read: recover it, as below |

  `open` means that each passkey worked on the day it was made. It does not know of a key that was lost since, nor that the name
  in `SIGN_IN` was changed, after which none signs in. **Before you rely on it, ask the organization to sign in with it once.**
  While an organization is suspended its account still opens, but can change nothing.
- **While the state is `open`, the organization can take away its last `admin`**, and give the role only for a time
  ([how](../user/access.md#without-an-admin-for-good)). A recovery then leaves nobody who administers it until its code is used: have the person
  ready who uses it. A hostile `admin` of it can leave an account that opens for nobody, and no `admin`: your recovery is then the only way
  in, and nobody in the organization can prevent it.

- Both take the role `platform.admin` or an administrator's key. The role `platform.viewer` does not see the status: it says which
  organizations have no way in of their own, and when a code is about.
- What the passkeys are called, when they were used and how often is the organization's own: an `admin` and an `auditor` of it read that
  with `torngat org super-admin acme`, or at `/v1/orgs/acme/superAdmin`. You cannot: ask them when you need it.

### A new customer

They do the rest without you, from the code to the first `admin`:

1. They use the code: a passkey, a sign-in to see that it works, a second passkey that they keep elsewhere.
2. They install the client, take the cluster's CA certificate (`torngat ca download`, with the fingerprint that you tell them by another way), and sign in:

   ```sh
   export TORNGAT_API=https://<controller>:8443
   torngat login --super-admin --organization acme --sign-in https://signin.example.com
   ```

3. They record their [identity provider](identity-providers.md#record-it) and give one of their people `admin`, each command with the
   session of the account:

   ```sh
   torngat --session acme-super-admin provider create acme/corp --issuer https://login.example.com/realms/acme --client-id torngat-acme
   torngat --session acme-super-admin access grant admin user:corp/00u1ab2cd --org acme
   torngat --session acme-super-admin logout
   ```

   `00u1ab2cd` stands for the person's id at the provider ([where it is](../user/access.md#give-list-and-take-back-a-role)).
4. That person signs in with the provider, and the passkeys go back where they are kept.

### A customer without an identity provider

1. You make the organization and the code (above). They make their passkey, sign in with it once, and add a second one that they keep
   elsewhere. `torngat org super-admin-status acme` then says `open`, with a `passkey_count` of 2. Do this first.
2. Until people can have accounts of the platform's own, what works in that organization day by day is a program, or a person with
   a program's key. With the super admin ([`torngat login --super-admin`](../user/sign-in.md#the-super-admin)) they make a project
   and a [service account](../user/service-accounts.md), give it a role **on that project**, and record the fingerprint of a key that they
   made on their own machine:

   ```sh
   torngat --session acme-super-admin project create acme/web
   torngat --session acme-super-admin service-account create acme/first
   torngat --session acme-super-admin service-account key create acme/first laptop --fingerprint torngatk1-sha256:...
   torngat --session acme-super-admin access grant editor orgs/acme/serviceAccounts/first --project acme/web
   ```

   Advise them not to give it `admin` on the organization: whoever gets the key would then have everything.
3. What needs `admin`, more projects, roles, more service accounts, they do with the super admin. When they get an identity
   provider, they go on as a new customer does (above).

### More passkeys

It can have up to four. Whoever has one of them adds another on the sign-in's page, where they use the one they have first; it
needs nothing of you, and is refused while the organization is suspended. An `admin` of the organization, or the account itself, takes one
away, in a suspended organization too. You cannot:

```sh
torngat org remove-super-admin-passkey acme "safe, head office"
```

The account's session ends with it. The last passkey is not taken away. **A thief who has one passkey can add another**: when one
is stolen, look at the whole list, or recover the account, which ends them all.

### When every passkey is lost

Or somebody hostile has one, or an organization in use never had the account: make a code with an **administrator's key**:

```sh
torngat org super-admin-code acme --recover --out acme-code
```

1. If somebody hostile is in the organization, first [suspend it](#suspend-a-customer), and go on as [there](#when-nobody-administers-it-any-more).
   A recovery goes through a suspension, and so does the use of its code. Suspend it also when the command says "changed: read it
   again", or the code's use is answered `503`: something in the organization changes all the time. Then send it again.
2. **Be sure who asks you for it**: the platform cannot tell whether that person speaks for the customer.
3. From the moment the command answers, no passkey of the account signs in and its session is over. It stays so until the code
   is used; if it is not, make another. Until then no new identity provider can be recorded there; those that are there go on
   working. The last `admin` of the organization cannot be taken away until then either.
4. What the account did before stays: look for roles, service accounts and identity providers that nobody knows, then resume the
   suspension.

If the command ends without an answer (a lost connection), **the recovery may have taken effect**, and its code is lost:
`torngat org super-admin-status acme` then says `blocked`, or `none` where there never was an account, with a `code_expire_time`. Send it again, for a code that you have.

**After a restore from a backup that is older than a recovery, recover again.** The restore brings back the account as it was
then, with the passkeys that the recovery ended.

Each recovery writes a warning with `event=operator_recovery` in the log of the controller that leads. If the person got no
answer to the last step of the code's use, they should try to sign in first: the passkey may be the account's already.

### After a break-in to a controller

Whoever had the program of the customers' API could add passkeys, and those sign in after everybody was signed out too. Have
each organization look through the passkeys of its super admin and of all its [local users](../user/users.md). Begin with
the super admin: only it can reset an administrator. If it has a passkey that nobody knows, it gets a recovery; a user who has one
gets a reset.

## How long a session lasts

A person who signs in to the web interface stays signed in for 1 hour, and with `torngat login` for 8 hours. An `admin` of the
organization can set other times, from 15 minutes to 24 hours, in seconds:

```sh
torngat org update acme --web-session 28800     # in a browser: 8 hours
torngat org update acme --cli-session 43200     # with torngat login, or another program: 12 hours
torngat org update acme --web-session unset     # 1 hour again
torngat org update acme --cli-session unset     # 8 hours again
```

- Both count from the sign-in, as the identity provider's token dates it. After that the person signs in again.
- It is for the sign-ins after the change. Sessions that are open keep the end they have.
- **In a browser, somebody whom you remove at the provider alone stays signed in until then.** The longer the time, the longer that
  is: [how to stop them at once](identity-providers.md).
- With `torngat login` the provider is asked again each time its token ends, so somebody removed there is out at the end of their
  last token. Where the provider gives no refresh token, the session ends with the first one.
- A script that must run longer uses a [service account](../user/service-accounts.md), which has no such end.

People cannot sign in to the web interface with their provider yet: this sets what they will get. The [super
admin](#its-super-admin)'s session is always 1 hour.

## Constraints

An organization can have [constraints](../user/projects.md#constraints-of-the-organization) on what is made in it. They are the
customer's: an `admin` of the organization sets them. You cannot, with an administrator's key.

- They are no quota: each is about one instance, volume, image or network, and none counts what there is in all: that is a
  [quota](#quotas).
- What the platform makes by itself is not held back: a boot disk of an instance that was accepted, the volumes of an image.
- `503` "the constraints of orgs/ORG cannot be read" for the creates in one organization: the stored constraints are damaged, and it stays
  so until they are set again. `torngat org constraints show ORG` says `"unreadable": true`. The customer
  sets them again, with the super admin if need be: `torngat org constraints set ORG ... --replace`.
- An `admin` can add [constraints with a formula](../user/projects.md#custom-constraints), with
  `torngat custom-constraint`. `503` "the custom constraints of orgs/ORG cannot be read" is about those. If the platform was just updated
  or put back, the other version may read them: decide that first. Else
  `torngat custom-constraint delete-all ORG` deletes them all, by an `admin` or the super admin, who then makes them again.

<a id="what-an-organization-holds"></a>

## Quotas

A quota is the most that an organization may have in all its projects together. Every organization has one from the start:

| Limit | At first | What counts |
|---|---|---|
| `instances` | 20 | every instance, running or not |
| `vcpus` | 40 | of the instances that run or are to run |
| `memory_mib` | 102400 | memory of the same instances |
| `volumes` | 40 | volumes, and boot disks that are kept when their instance is deleted (`keep`) |
| `storage_gib` | 2048 | every volume and boot disk, and the volumes of images |
| `images` | 20 | |
| `networks` | 20 | |
| `projects` | 10 | |

```sh
torngat quota list
torngat quota get acme [--recount]
torngat quota set acme --vcpus 200 --memory-mib 409600
torngat quota set acme --storage-gib unlimited --images default
torngat quota reset acme
torngat quota defaults get
torngat quota defaults set --instances 50
```

- `list` shows every organization, each number as `used/limit`, and `get` one. `set` changes the limits that you name and keeps
  the others: a number, `unlimited`, or `default`. `reset` gives the organization the defaults for all of them.
- The organization's own people see its limits and what it holds with `torngat org quota get acme`, but not who set them.
- `defaults set` changes them for every organization that has no limit of its own for that number, at once, also those that
  are there already.
- `platform.viewer` and `platform.admin` may read quotas; only `platform.admin` may set them, and read the defaults by
  themselves. In the API: `GET`, `PUT` and `DELETE /v1/platform/quotas/acme`, `GET` and `PUT /v1/platform/settings/quotas`. A `PUT`
  replaces all the limits; send the `etag` that you read. `409` means that they changed since.
- **A limit below what is there deletes and stops nothing.** Nothing more of it can be made, and a stopped instance may not
  start again. `torngat quota list` says how many organizations hold more than they may, and `over` in the API which numbers.
- What passes a limit is refused with `403`, reason `QUOTA_EXCEEDED`. The answer names each limit, so the customer can tell you
  which one to raise.
- An organization can [limit its own projects](../user/projects.md#quota-of-a-project) within its quota. Such a limit never gives more
  than you do; a refusal by one says `project`, and is for the organization's own administrator.
- The organization `system` has no limit, and what the platform makes by itself is never refused: an instance that moves or
  restarts, the volumes of an image. So an image can take the storage over its limit.
- `503`, reason `QUOTA_UNREADABLE`: limits that are stored cannot be read, and nothing that adds is made until you set them
  again. `torngat quota list` begins with a warning that says which: those of an organization (`torngat quota set` or
  `reset`), or the defaults (`torngat quota defaults set`), which every organization that follows them waits for.

How it counts:

- Everything counts from when it is accepted until it is deleted for good.
- A stopped instance takes no vCPU and no memory once its node has the memory back, or when it is on no node. Its disks still take
  their storage. A start takes them again from when it is asked; if it fails, they are free again.
- A boot disk is in the storage. One with `keep` is also among the volumes, already while its instance is there, so that deleting
  the instance adds nothing. The volumes of an image are in the storage alone.
- `unreadable` is how many records the server cannot read. Each counts as one, but its size is not known, so the organization may
  hold more than is shown, and more than its limit. The controller's log has a line for each, "a record cannot be read", with
  its key.
- `-` in the list, or no `usage` in the API, means that the number is not known now. With `--recount`, `torngat quota get` answers `503` then.
  A large organization takes a moment the first time after a controller started: ask again. If it stays, look in the
  controller's log for "could not be read for its quota".
- `--recount` reads all of the organization's records again; the others who ask are answered meanwhile. You should never need it:
  use it when a number looks wrong. If it was wrong, the controller's log says "what a quota counted was wrong": tell us.

## Your own workloads

The organization `system` is yours, the operators'. It is for machines of your own (a wiki, a build server), and the
platform makes it by itself: when a cluster is set up, when a backup without it is restored, and, on a cluster from before
it existed, a few seconds after the update. It is empty until you make a project in it:

```sh
torngat project create system/tools
```

- It works as any other organization does: projects, instances, volumes, images, networks, a display name.
- **It is on the operators' API only** (port 8444, or 8081 on the controller itself; `https://platform.torngat`). `torngat`
  sends what is for `system` there by itself; a program of yours, such as a script or Terraform, must use that address
  for it. On the customers' API it is answered as an organization that does not exist, and an administrator's key is refused there
  as everywhere on that side. The web interface, which uses the customers' API, does not show it.
- **It cannot be deleted**, and **no identity provider can be recorded in it**: the people in it are the platform's own.
  Today that is an administrator's key, the only way in: `torngat login` refuses `system`, before it contacts anything.
- `torngat org list` shows it, and `GET /v1/platform/organizations` too: leave it out of what you bill.
- A [suspension](#suspend-a-customer) works on it as on a customer: its machines stop, and changes in it are refused to your
  key too, until you resume it.
- Customers' machines and yours share the same nodes. Nothing keeps room for yours: when the nodes are full, yours do not
  start either.
- Do not run there what you need to repair the platform, such as the only copy of its [backups](backup.md): it is not
  there when the platform is down. The platform itself needs nothing in it.

If the log of a controller or of a restore says "the platform's own organization cannot be used", what is stored of it is
damaged, or an earlier release deleted it while the cluster was being updated. The platform and every other organization
go on working, but **listing organizations can fail for everyone**: a page that holds a damaged one is not shown. A
[backup](backup.md) from before has it whole, but a restore puts back the whole cluster, not this alone. One that is
deleted cannot be made again: make an organization under another name for your own machines.

If `system` stays `deleting` once every controller is updated, restart the controller that leads: a leader puts it back
when it starts.

## Delete

```sh
torngat project delete acme/web     # the customer
torngat org delete acme             # you
```

- **Only what is empty is deleted.** The delete of a project in which there is an instance, a volume, an image or a
  network is refused, and says which of them are there; so is the delete of an organization with a project. Delete them
  first, from the inside out. A project's delete never deletes a volume.
- What is [suspended](#suspend-a-customer) is not deleted while a suspension is on it. While an organization is suspended, neither
  are its projects.
- A refused delete changes nothing, and does not disturb what runs in the project.
- With a project go the records of the creates made in it (the request ids, with the names, `spec`s, SSH keys and labels
  that were sent), its operations and the roles given on it. With an organization go the record of its own request id,
  its identity providers, the roles given on it, and the suspensions that were on it and its projects and are resumed, with
  their notes. None of these hold a delete back. Backups made before still hold them.
- With a project goes its key, which protects the keys of its disks: the platform no longer gives it out, and never makes
  another for that project. It is not erased from everything the cluster ever wrote: a backup made before, and for a time
  the controllers' own disks, still hold it, encrypted. Delete old backups that you no longer need.
- A volume's key is destroyed before the volume disappears, so a project without volumes is not normally refused for one.
  If the answer says that it "still has the key of volume ...", the stored records do not agree: the controller destroys
  such a key by itself in about a minute. Send the project's delete again then; if it is still refused, see
  [Troubleshooting](troubleshooting.md).
- The controller log (`torngat-controller`) has one line for each project deleted, `project key destroyed`, with its `uid`.
- The delete of a project reads one record for each volume that the cluster ever had, so it takes longer on an old, large
  cluster: seconds, for tens of thousands of volumes. If no answer comes in time, send the same delete again.
- One project's delete is finished at a time, for the whole cluster: one sent meanwhile can be answered `409 ABORTED`, "the
  delete of a project is being finished". Many deletes in a row, of any customer, delay the others.
- While a project is `deleting`, a role on it can still be taken away, and none can be given. While an organization is
  `deleting`, neither can be done.
- There is no way back, but for a [restore](backup.md). `torngat org delete` therefore asks you to type the organization's
  name again: that name can never be used again. In a script, give it with
  `--confirm acme`.
- A delete that was cut short (a controller that stopped, no answer, `503`) can leave the object `deleting`: nothing can be
  made or changed in it, and what is in it can still be deleted. Send the delete again: it goes on, or makes the object
  active again if something is in it. Do that also before you change something in it, such as the protection of a volume.

`torngat project delete` reads the project's `uid`, deletes that project only, and prints the command that sends the same
delete again, with `--uid UID`. In a script, give the `uid` yourself: by then, another project may have the name.

An answer with a `cleanup` text means that the object is deleted, but that not all that was kept of it is removed yet: send
the same delete again (a project's with `--uid`), until it answers `404`. A `403` after a project's delete can mean that it
succeeded and that the caller's role went with the project: an `admin` of the organization can send it again to finish.

### A customer who left

They should delete what is in their organization themselves. If nobody of theirs does it, you do, **with the organization's
super admin**, and only with the right to it: read the contract first, since what is on the disks is gone for good.

1. Take the way in. **From this command on, no passkey that the customer has signs in any more**, and it cannot be undone:

   ```sh
   torngat org super-admin-code acme --recover --out acme-code
   ```

2. Use the code yourself, on the page in [`SIGN_IN`](install.md#browsers) (`https://signin.example.com/#acme`), with a passkey of
   your own, and sign in: `torngat login --super-admin --organization acme --sign-in https://signin.example.com`.
3. With that session, which is named `acme-super-admin`, delete from the inside out. It lasts an hour: sign in again to go on.

   ```sh
   torngat --session acme-super-admin project list --org acme
   # in each project, for each of its instances, volumes, images and networks:
   torngat --session acme-super-admin --project acme/web instance list
   torngat --session acme-super-admin --project acme/web instance delete vm1
   # a volume with delete_protection, before its delete:
   echo '{"spec": {"delete_protection": false}}' | torngat --session acme-super-admin \
     api PATCH /v1/orgs/acme/projects/web/volumes/data --data -
   torngat --session acme-super-admin --project acme/web volume delete data
   torngat --session acme-super-admin project delete acme/web
   ```

4. End that session, then delete the organization with your administrator's key:

   ```sh
   torngat --session acme-super-admin logout
   torngat --key-file ~/.config/torngat/admin.pem org delete acme
   ```

   The super admin goes with the organization, and its name is never given again.

**If the organization is suspended**, steps 1 and 2 work as they are. For step 3, allow deletes and leave the suspension:
`torngat suspension change acme --deletes allowed --reason "the customer left"`. Projects with a suspension of their own need the same. A
volume with `delete_protection` waits for the resume: nothing is changed under a suspension. Before step 4, end the suspension (`torngat suspension resume acme --reason "the customer left"`): a suspended organization is not deleted. With no
project left, the resume starts nothing.

What stays in the logs of the controllers: a warning with `event=operator_recovery` for step 1, the use of the code and each sign-in
of the super admin, `project key destroyed` for each project, and the suspension's changes. Save them if you must show later who
deleted what.

## Suspend a customer

A **suspension** of a project, or of an organization with all its projects, refuses every change that the customer asks for,
until you resume it. At its usual level it also stops the instances and lets none start. For a customer that does not pay, or
an abuse report, for example. A suspension deletes nothing: disks, addresses and settings stay, and a resume gives back what was.
You can let the customer delete under a suspension.

| Level | The customer's changes | The instances | For |
|---|---|---|---|
| `stopped`, if you say nothing | refused | stopped; none starts | abuse, an attack from an instance, evidence to keep |
| `changes` | refused | run on; those that should run are started | a late payment, a dispute: the service goes on, and nothing is added |

**`changes` keeps no evidence.** The customer still works inside the instances, over the network and by their consoles, and
can change or erase what is on their disks. If something must stay as it is, use `stopped`.

```sh
torngat project suspend acme/web --reason "unpaid since May" --note "ticket 4711"
torngat org suspend acme --reason "unpaid since May"
torngat project suspend acme/web --level changes --reason "payment is late"

torngat suspension list [--org acme] [--resumed]
torngat suspension show acme/web
torngat suspension change acme/web --deletes allowed --reason "ticket 4712"
torngat suspension change acme/web --level stopped --reason "ticket 4713"

torngat suspension resume acme/web --reason "paid"
```

- **The customer reads the reason.** The note is for you: the customer never reads it, nor who suspended it. Both have at
  most 500 bytes. Put no secret in either.
- Suspending asks you to type the name of the organization or project again. In a script, give it with `--confirm NAME` (a
  project's without its organization).
- At `stopped`, an instance is stopped as if its owner had stopped it: it is asked to shut down, and turned off if it does not. Its
  `power_state` stays as the customer set it. When the suspension ends, those that should run start again, without
  anybody asking.
- **A suspension is made at once; the instances stop a little later.** The answer counts the instances that their nodes have
  not reported stopped, and names those nodes. Look again with `torngat suspension show` until none is left. A full node can
  take some minutes: a guest that does not shut down when asked is waited for, about 30 seconds. A node that is
  cut off from the controllers keeps its instances running until it is back; so does a node that is not updated
  ([Updates and changes](changes.md)). If it must stop now, turn that node off.
- A suspension of an organization is on all its projects, also on those made later. A project can have a suspension of its own at
  the same time: it then stays suspended until both are resumed, and the stricter level counts: with one at `changes` and one at
  `stopped`, the instances are off. A resume says so when another suspension is left.
- A [restore](backup.md#restore) brings back the suspensions of the backup's day, at their level and `deletes` of then, and
  loses later ones. Compare them after it, the level and `deletes` too, and set those right with `torngat suspension change`: a
  suspension that you raised to `stopped` after the backup is at `changes` again, and its instances run.
- An organization or a project that is being deleted cannot be suspended. One that is suspended is not deleted: end the suspension
  first.
- Removing a node, or its `compute` role, waits for the suspended instances on it, at both levels, and the customer cannot stop
  or delete them. Force the removal; or end the suspension; or allow deletes, so that they can be deleted. The level `stopped`
  alone does not help: the removal waits for instances that their owner wants running, also when a suspension stopped them.
- There can be 6,000 suspensions at a time. Suspend an organization rather than each of its projects.
- Each suspension, each change of one and each resume is a line in the API server's log, with `operator_suspension`, what it is on, the suspension's id, its
  `level` and `deletes` (of a change also what they were, `from_level` and `from_deletes`) and
  the name of the administrator key. `torngat suspension list --resumed` shows those that were resumed, until the organization
  is deleted: they go with it, and so do your notes. A later version has an activity log that keeps this history.

**What a suspension refuses.** Every create, change and delete in what is suspended, with `403 PERMISSION_DENIED` and your reason.
That holds for everyone, and for your key in `system`. No role is
given or taken away there either, and the
limits of a suspended organization are not changed. **Someone who must lose access at once** is stopped by disabling the
identity provider they signed in with: that signs out everybody of it, and it cannot be enabled again before the suspension ends.
Removing them at the provider stops only their next sign-in: their session goes on to its end, 1 hour after they signed in
unless the organization chose another time, 24 hours at most, and until then they can read and open consoles. A service
account of the organization can still be turned off, and a key of it removed.

**The level `changes`.** The instances run as without a suspension: one whose process ended is started again, within about 10
seconds, less often while it keeps ending; one that waits for a node is placed; one that was asked for just before the suspension
is started. After a restart of a node, its instances start again. Only the customer's own changes are refused, and a stop or a
start of an instance is one.

- Change the level with `torngat suspension change ... --level stopped` or `--level changes`, with `--deletes` too if you want.
  `stopped` asks you to type the name again, as it stops the customer's service; `--confirm NAME` gives it in a script.
- **From `stopped` to `changes`, everything that should run starts at once**, as after a resume, unless another suspension stops it.
- An instance that was being deleted when the suspension came is stopped, also at `changes`, and stays so until the suspension ends or until
  you allow deletes.
- **A record that is damaged counts as `stopped`, with deletes refused, whatever it said before**: the instances under a
  suspension at `changes` then go off. `torngat suspension list` shows it as `unreadable`. Resume it by the name of what it is on, then
  suspend again with `--level changes`. The instances are off until the suspension ends, and the customer can change things between the
  two.
- **Use `changes` only once every controller is updated.** One of an earlier version cannot read such a suspension and stops the
  instances. Before you go back to an earlier version, resume these suspensions or set them to `stopped`.

**To delete under a suspension, allow deletes; do not resume it.** A resume starts everything that should run, at once: an abusive
instance would run again until your delete stops it. With `torngat suspension change ... --deletes allowed`, or `--deletes
allowed` when you suspend, the suspension stays as it is and these can be deleted: instances, disks, images, networks and, when
an organization is suspended, its projects. Everything else stays refused.

- **A delete erases disks for good, and the evidence on them goes with it: that is why deletes are refused unless you
  allow them.** It is the customer's people who can delete, and [you with a recovery](#a-customer-who-left). Copy off what you must keep first.
- The organization or project that is suspended is never deleted itself: resume its suspension first. A project deleted under its
  organization's suspension is gone; none of its name can be made before the suspension ends.
- Where an organization and its project are both suspended, both suspensions must allow deletes.
- `--deletes refused` refuses them again. An instance that was being deleted and is not removed yet then stays until the
  resume, or until you allow deletes again; what was removed is gone. The delete of a disk, an image or a project
  that had begun goes on, also when you refuse deletes by the suspension of the project's organization.
- **A deleted instance gives its addresses back, and another customer can get them.** Note them first if the case needs them.
- A suspension does not keep old operations: each is removed 30 days after it ended, at the earliest, as anywhere else. If they
  are needed as evidence, somebody of the organization saves them first: `torngat operation list --project ORG/PROJECT -o json`.
- A suspension keeps its changes, with who, when and why, in `changes` (`torngat suspension show`). The customer reads whether
  deletes are allowed and the level, not the reason of the change. A suspension takes 16 changes, fewer with long reasons. After
  that you can still make it stricter (refuse deletes, or set `stopped`), but not loosen it, also not in one thing while the
  other gets stricter: for that, end the suspension and suspend again, and the instances start in between. That last change is in the API server's log, with who and when, and not in `changes`; its reason is not kept. So
  if the last of `changes` does not match what the suspension says, a later change is only in the log.
- **Allow deletes only once every controller is updated.** One of an earlier version cannot read such a suspension: it still
  suspensions, and refuses deletes and changes of the suspension.

**What a suspension leaves.**

- The customer's people still sign in, read everything, list the suspensions, and open the consoles of instances.
- They can disable an identity provider of their organization, as that only takes access away. They cannot enable it again
  before the suspension ends.
- They can take away the [secret of an identity provider's web client](identity-providers.md#the-secret-of-a-web-client), and give
  none before the suspension ends.
- They can turn off a [service account](changes.md#service-accounts-can-be-recorded) and remove a key of it, for the same
  reason. They cannot add a key, nor make, turn on or delete an account.
- They can delete what their organization says of [another one](../user/external-organizations.md) (`torngat external-org delete`),
  which ends an agreement in both directions. They cannot end one direction alone, nor agree again before the suspension ends. They can also take
  back that a [service account](../user/service-accounts.md#let-it-act-in-another-organization) may act in another organization, and
  that one of theirs [trusts another organization's](../user/service-accounts.md#trust-another-organizations-service-account).
- They can take back who may ask for [a role for a time](../user/access.md#say-who-may-get-a-role-for-a-time), and cancel a request for one.
  They cannot say it of somebody, nor ask, before the suspension ends.
- What was asked for before the suspension goes on: a disk or an image that was being deleted is deleted, an image that was
  being fetched arrives, and so does the delete of a project that had begun when you suspended its organization.
- **An instance that was being deleted is not removed until the suspension ends**, or until you allow deletes, though it is stopped.
  Then it goes by itself. Its delete's operation still says "waiting for the instance's node to stop it": it is the resume that it waits for.
- An image's upload that was not finished is kept. After the suspension ends, the customer has a day again to go on with it.
- A backup of the cluster does not hold the content of disks. If a disk's data must be kept, copy it off yourself.

| Operation | Request |
|---|---|
| Suspension | `POST /v1/platform/suspensions` with `{"organization": "acme", "project": "web", "level": "stopped", "deletes": "refused", "reason": "...", "note": "..."}`; without `project`, the whole organization; `level` is `stopped` or `changes`; `deletes` is `refused` if you leave it out, or `allowed` |
| List | `GET /v1/platform/suspensions`, with `org`, `project` and `state` (`in_force`, `resumed`) if you want |
| Read one in force | `GET /v1/platform/suspensions/{id}` |
| Change | `PATCH /v1/platform/suspensions/{id}` with `{"level": "changes", "deletes": "allowed", "reason": "..."}`, `level` or `deletes` alone if the other stays, and the `etag` that you read if nobody may have changed it since. The suspension can be sent back as you read it, with only that changed: the rest must be as it is now, or the answer is `400`, which names the field. That can be `instances`, as nodes report: read again, or leave it out. `reason` is why you change it, and does not change the suspension's own. The permission is `platform.suspensions.update` |
| Resume | `POST /v1/platform/suspensions/{id}:resume` with `{"reason": "..."}` |
| Resume one whose record cannot be read, which has no id | `POST /v1/platform/suspensions:resume` with `{"organization": "acme", "project": "web", "reason": "..."}` |
| What the customer reads | `GET /v1/orgs/{org}/suspensions` |

| Answer | Meaning |
|---|---|
| `200` to a suspension sent again | it was there already, with the same reason and note: nothing was made |
| `409 ABORTED`, "changed: read it again" | nothing is suspended. If it came at once, the name is another project's now: look at that project before you send the suspension again, as it would go on it. If it came after about 30 seconds, the roles, the identity providers, the tag keys, the tags, the deny rules or the project were changed faster than the suspension could be written, which the people you suspend can do: send it again. Suspending the organization instead helps only against people whose roles are on the project alone, and stops all its projects |
| no answer | the suspension can still be made, up to 30 seconds after you sent it: look at the list |
| `409 ALREADY_EXISTS`, "is suspended already, by the suspension ..." | another suspension is on it, with another reason, note, level or `deletes`: change or resume that one |
| `409 ALREADY_EXISTS`, "by a record that cannot be read" | the stored record is damaged. It still suspends. `torngat suspension list` shows it as `unreadable`; resume it by the name of what it is on |
| `409 ABORTED` to a change | the suspension changed since the `etag` that you sent: read it again. After about 30 seconds, "changed: read it again": the change was not made, for the reason above; send it again |
| `400 FAILED_PRECONDITION`, "can only be made stricter now" | it has no room for more changes: it can be made stricter, not looser. Resume it and suspend again; the instances start in between |
| `400 FAILED_PRECONDITION`, "made for another object" | the suspension is of an earlier project of the name: resume it |
| `400 FAILED_PRECONDITION`, "is being deleted" | it cannot be suspended any more |
| `400 FAILED_PRECONDITION`, "is suspended by the suspension ...: resume it by that id" | `suspensions:resume` is only for a record that cannot be read. This one can, and may be a later suspension than you mean: read it, then resume it by its id |
| `404 NOT_FOUND` | there is no such organization, project or suspension; a resume sent again by its id answers this |

## From a program

Make an organization with a **request id**: a UUID that your program makes, and keeps, before it sends the create.

```
POST /v1/platform/organizations?organization_id=acme&request_id=0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6b
{"spec": {"display_name": "Acme Inc."}}
```

If the answer does not come, or is `503`, send the same request again, as often as needed. It never makes a second
organization: it answers the one the first request made, as it is now.

| Answer | Meaning |
|---|---|
| `200` | the organization exists, made by this request or by an earlier one with the same request id |
| `409 ALREADY_EXISTS` | another create took the name: yours made nothing. Choose another name; the request id can be used again |
| `400 INVALID_ARGUMENT`, "request_id was already used for a different request" | the same request id was sent before with another name, display name, description or labels: a fault in the program. Nothing was made or changed |
| `409 ALREADY_EXISTS`, "belonged to a deleted organization" | the name was a deleted organization's, maybe the one that this request id made. It is never given again |
| `404 NOT_FOUND` | the organization this request id made was deleted a moment ago |
| `503 UNAVAILABLE` | not known: send the same request again |

Then make the code for its [super admin](#its-super-admin), with which its first person begins:

```
POST /v1/platform/organizations/acme:newSetupCode
{}
```

It answers `code` and `expire_time`, once: show it to the customer over a connection that only they read, and do not store it. Sent
again, it makes another code, which ends the one before. The program needs the role `platform.admin` or an administrator's key.
`409 ALREADY_EXISTS`, "is not empty": the organization is in use; if its account is there already, there is nothing to do. The
customer does [the rest](#a-new-customer).

For the create:

- Send the same content each time: the request id stands for the whole request (name, display name, description, labels).
  A field left out is the same as an empty one. It is compared with the first request, not with the organization as it is
  now, so a change made since does not matter. To change a text, use an update.
- Store the organization's **name and `uid`** (`metadata.uid`). To check later that it is still the same organization, read
  `GET /v1/platform/organizations/acme` and compare the `uid`.
- To compare all of them, read `GET /v1/platform/organizations`. A page has 100 organizations, or `page_size` (at most
  1000), or fewer when they come to 4 MiB; while the answer has a `next_page_token`, ask again with `page_token` set to it.
- A project's create takes no request id. Sent again after it was made, it answers `409 ALREADY_EXISTS`: read the project.
  `503` with a `Retry-After` header can mean that a deleted project of that name is still being cleaned up: send it again.
- To delete a project, send its `uid`; without it the answer is `400`. An organization's `uid` can be left out, but send it
  if you have it. Send the same delete again if the answer does not come, or is `503`.

| Answer to a delete | Meaning |
|---|---|
| `200` | deleted. With a `cleanup` text: send the same delete again, until `404`, to remove the rest of what was kept of it |
| `503`, "what the deleted ... left is still being removed" | deleted by an earlier try, and what was kept of it is still being removed: send the same delete again |
| `404 NOT_FOUND` | there is none of this name: it was deleted, perhaps by an earlier try of yours |
| `403 PERMISSION_DENIED` | the caller has no right to delete it, or, for a project, had it by a role on the project that an earlier try already deleted |
| `400 FAILED_PRECONDITION` | it is not empty; the message lists what is in it (`instances, volumes`). Or it is `system`, which cannot be deleted. Nothing was changed |
| `400 FAILED_PRECONDITION`, "still has the key of volume" | the volume is gone and its key is not: the stored records do not agree. The project is active again, with all it had, or still `deleting`, if roles on it were taken away again and again meanwhile. The controller destroys that key in about a minute: send the delete again then. If it is still refused, see [Troubleshooting](troubleshooting.md) |
| `400 FAILED_PRECONDITION`, "the key record of a volume cannot be read" | a stored record is damaged, and it may need the key of this project; the controller log names the volume: see [Troubleshooting](troubleshooting.md). The project is active again, or still `deleting`, as above |
| `400 FAILED_PRECONDITION`, "still wraps the key of a volume that is not in it" | the stored records do not agree; the controller log names the volume: see [Troubleshooting](troubleshooting.md). The project is active again, or still `deleting`, as above |
| `409 ABORTED`, "the delete of a project is being finished" | a project's delete is at its last step, and one ends at a time: another project's, or this one's own, sent before and still going on. Send this one again; `404` then means that the earlier one did it. Until then the project stays `deleting`, also when this delete only waited for another project's: nothing can be created in it |
| `409 ABORTED`, "has another uid" | the name is another object's now. Yours is gone |
| `409 ABORTED`, "changed: read it again" | other deletes of it ran at the same time, or roles on it were taken away again and again meanwhile. Read it, and send the delete again if it is still there |
| `409 ABORTED`, "etag mismatch" | it was changed since you read the `etag` you sent. Nothing was deleted: read it again |

| Operation | Request |
|---|---|
| Create, list | `POST /v1/platform/organizations?organization_id={name}`, `GET /v1/platform/organizations` |
| Read | `GET /v1/platform/organizations/{name}`. The customer reads `GET /v1/orgs/{name}`, without `metadata.cell` |
| Change | `PATCH /v1/orgs/{name}` |
| Create, list projects | `POST /v1/orgs/{org}/projects?project_id={name}`, `GET /v1/orgs/{org}/projects` |
| Read, change a project | `GET`, `PATCH /v1/orgs/{org}/projects/{name}` |
| Delete a project | `DELETE /v1/orgs/{org}/projects/{name}?uid={uid}`, and `&etag={etag}` to delete it only as you read it |
| Delete an organization | `DELETE /v1/platform/organizations/{name}`, with `uid` and `etag` if you want |

What is under `/v1/orgs/` is the customer's: a program with an administrator's key is refused there. A program of
yours that must work in a customer's organization needs a [service account](../user/service-accounts.md) that the customer makes.

A `PATCH` holds only what changes: a text you leave out stays, and `""` empties one.

## After an update

Nothing is created in a project that nobody made: an instance, a volume, an image or a network there is refused with
`404 NOT_FOUND`, naming the project.

**The disks of projects made by an earlier version cannot be opened again**: copy their data off, or delete them, before
the update ([Updates and changes](changes.md#the-disks-of-projects-are-lost-at-this-update-breaking)).

Instances, volumes, images and networks made before projects could be made are in projects that are only names in an
address. Each can still be read, changed and deleted by its name, but they are not listed: a list in a project that
nobody made is refused with `404 NOT_FOUND` too. **List what is in them before the update, and note the names.** For each
`ORG/PROJECT` you use, make the organization, then the project, with the same names. This changes nothing in what is
already there, and `torngat --project ORG/PROJECT instance list` lists it as before.

If the `ORG` you use is `system`, it is there already, and is [your own](#your-own-workloads): make the project only.

If it is `default`, `platform` or `torngat`, it cannot be made: these names are reserved. What is
under it can still be read, stopped and deleted by its name, but it is no longer listed, and nothing new is created there.
Nothing can be moved to another organization, so:

1. Before the update, list the instances, volumes, images and networks of each project under it (for example `torngat --project
   ORG/PROJECT instance list`), note the names, and copy the data from inside the instances to a place outside the cluster.
2. After it, make an organization with another name, and its projects.
3. Create the networks, images, volumes and instances again there, and copy the data back. The new
   instances get other addresses: change what points to the old ones (DNS, firewalls, clients).
4. Delete the old ones, by the names you noted.

## After a restore

A [backup](backup.md) holds the organizations and projects of the moment it was made. After a restore, one that was made
since the backup is unknown, and its name is free: another organization could be given it. A display name changed since is the old
one again. **Before you create any organization after a restore, compare `torngat org list`, names and `uid`s, with your
billing system or your own list**, and stop the program that creates organizations until you have. An organization that
is missing can be made again under its name, but has a new `uid`.

What was deleted since the backup is back. A project deleted since is there again, with its key: delete it again. An
organization deleted since is `active` again: delete it again, or its name is in use. The name of one that was both made and deleted since the backup is free again.

The constraints of an organization are those of the backup too: a limit set since is gone, and one taken away since is back. What the
backup holds is restored also when it is over a limit.

A request id from after the backup is forgotten too: sent again, it makes the organization, with a new `uid`.
