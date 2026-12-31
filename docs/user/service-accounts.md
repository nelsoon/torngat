# Service accounts

A **service account** is an identity for a program: a script, a CI job, a tool that sets up your projects. It belongs to your
organization, not to a person, so it stays when somebody leaves. It proves who it is with a key of its own.

A service account belongs to an organization. **A project cannot have one of its own yet.**

## Make one, with a key

```sh
torngat service-account create acme/deploy
torngat service-account key create acme/deploy ci --out ./deploy-ci.pem --days 30
```

- An account is written `ORG/ACCOUNT`. A new one has no key and no role.
- `key create` makes the key **on your machine** and writes it to the new file, which only you can read. The platform gets the
  key's fingerprint, never the key. The command never writes over a file.
- **The file is the only copy.** Nobody can make the key again, and whoever reads the file is the service account. Put it in the
  secret store of the system that uses it, and do not keep a second copy.
- Every key ends: after 90 days, or the number that you give (`--days`, at most 366). The command prints when.

If the program runs on another machine, make the key there, so that it never travels:

```sh
torngat --key-file ./deploy.pem admin-key new                # on that machine: prints the fingerprint
torngat service-account key create acme/deploy server --fingerprint torngatk1-sha256:...
```

## Give it a role

**A new account has no role, and is refused everything.** Give it what its program needs and no more, on one project where that is
enough: see [who may do what](access.md#the-roles). Whoever may give that role
gives it so:

```sh
torngat access grant editor orgs/acme/serviceAccounts/deploy --project acme/web
```

- Here the account is written with its full name, `orgs/ORG/serviceAccounts/ACCOUNT`, as `torngat access list` and
  `torngat whoami` show it. An account of another organization is refused.
- `--org acme` in place of `--project` gives it on the whole organization. **Do not give `admin` there to a program**: whoever reads its
  key file then has your organization.
- `torngat access list` shows it, and `torngat access revoke` takes it back, from the next request on.

## Use it

The program gives the client the address of each controller, the cluster's CA certificate (`ca.pem`, from your administrator,
[checked](sign-in.md#sign-in) as at a sign-in) and the key file by its path, and no `--session`:

```sh
torngat --api https://192.0.2.11:8443,https://192.0.2.12:8443 --ca-file ./ca.pem --key-file ./deploy-ci.pem whoami --organization acme
```

Or once for all its commands:

```sh
export TORNGAT_API=https://192.0.2.11:8443,https://192.0.2.12:8443 TORNGAT_CA_FILE=./ca.pem TORNGAT_KEY_FILE=./deploy-ci.pem
torngat --project acme/web instance list
```

- **With a key file the client takes nothing from a session**: without an address it asks its own machine.
- These variables hold paths. Never put the key itself in an argument or a variable.
- Any other HTTPS client can present the file as its client certificate: see [the user guide](README.md).
- The key works in your organization, at the address where people sign in too. In another one that trusts the account, it
  [gets a session](#use-it-in-your-program).

## Let its keys work from your addresses only

A key that is stolen is of no use elsewhere when the account has the addresses that its program calls from:

```sh
torngat service-account usable-from acme/deploy 203.0.113.0/24 2001:db8:12::/48
torngat service-account usable-from acme/deploy --anywhere      # from every address again
```

- **First ask for the address that the platform sees**, with the program's key and on its machine: `torngat whoami --organization
  acme` answers it as `source`. Behind address translation it is not the machine's own. If it is the same from two places that
  should differ, something before the platform hides the addresses: ask your administrator.
- Give all the ranges each time, at most 16: they take the place of those set before. One address alone is `/32`, or `/128` for
  IPv6. `create` takes them too, as `--usable-from`.
- They count at once, for every key of the account. **From any other address a key is refused with `401`, without a reason**, as one
  that nobody knows.
- Another program on the same machine, or behind the same translation, has the same address.
- **They hold another organization's service that [acts as this account](#trust-another-organizations-service-account) too.** Add the
  addresses that it calls from: a list without them stops it at its next request.
- When this account acts in another organization, the addresses of the account there count as well: a request must come from one that
  both accounts have. An account without addresses takes every one.
- A service account cannot change its own, also with `admin`. A person with `admin` can, from anywhere.

## Put a new key in place of an old one

An account can have two keys, ended ones among them:

1. Add a second key (`key create`, with another name).
2. Give the program the new file.
3. When it works, remove the old key: `torngat service-account key delete acme/deploy ci`.

## Let somebody replace keys, and nothing else

```sh
torngat access grant service-account-key-admin user:corp/00u1ab2cd --org acme
```

- They see the service accounts, and make and delete keys. They give no role, and make, change and delete no account.
- **They can act as any service account of the organization**: whoever makes a key can use it. So give no service account `admin`
  on the organization, or this role is a way to become an administrator.
- They can also stop any program, by deleting its keys.
- They cannot change the [addresses](#let-its-keys-work-from-your-addresses-only) that an account's keys work from. So with
  addresses set, a key that they make is of no use to them elsewhere.
- **When you take the role away, the keys that they made stay**, until each one's end, up to 366 days. Look at the keys of every account
  (`torngat service-account list --org acme`, then `get`: `created_by` says who made a key), and delete theirs. A deny rule
  about the person does not help there: with such a key they are the account, not themselves.
- It cannot be given to a service account: a program that replaces keys by itself is not possible yet.

## If a key is stolen

```sh
torngat service-account disable acme/deploy     # stops every key of the account
torngat service-account get acme/deploy         # shows its keys
torngat service-account key delete acme/deploy ci
torngat service-account enable acme/deploy
```

- **Delete the stolen key before `enable`, or both keys when you are not sure which one it is**: `enable` makes every key that is
  still there work again. Then make new keys.
- While your organization is [suspended](projects.md), you can disable the account and delete its keys. `enable`, new keys and a change of
  its addresses are refused until the suspension ends.

## Let it act in another organization

If your program works for others, your customers for example, it can act in their organizations with the one key that it has. You say
in which ones. Each of them then [trusts the account](#trust-another-organizations-service-account), and your program acts there as a
service account of theirs, with the roles that they give that one.

```sh
torngat service-account external-org allow acme/deploy partner            # prints the external ID for partner
torngat service-account external-org list acme/deploy
torngat service-account external-org new-external-id acme/deploy partner
torngat service-account external-org delete acme/deploy partner
```

- Each organization that the account may act in has an **external ID** of its own. The platform makes it; you cannot choose one. It is no
  secret, and you can read it again at any time (`show`).
- **Give each customer the external ID made for them, and no other.** Your program has one key for all of them, and is to send the external ID
  of the customer that it works for: keep the external ID with that customer, never take it from what a customer sends you. A customer who
  gives you the name of somebody else's organization then gets nothing there.
- `allow` for an organization that has an external ID keeps it. `new-external-id` makes another one: the old one is over, and the
  administrator there needs the new one.
- **You are not told whether there is an organization of that name.** Check it with the people you know there.
- `allow`, `new-external-id` and `delete` take an `admin` of your organization. While it is suspended, `allow` and `new-external-id` are
  refused; `delete` and reading still work.
- All your service accounts together can have 1,024 of them. An account that you delete takes its own with it.

In the API it is `GET`, `PUT` (with the body `{}`) and `DELETE` of
`/v1/orgs/{org}/serviceAccounts/{account}/externalOrganizations/{other}`, `POST` with `:newExternalId` after it, and `GET` without
`/{other}` for all of them.

## Use it in your program

Your program asks for a session in the customer's organization, with its key, and then sends that session with each request there.

1. Ask at **your own** organization, on a connection with the client certificate of the key:

```
POST /v1/orgs/acme/sessions:impersonate
{"organization": "partner", "service_account": "backups", "external_id": "00112233445566778899aabbccddeeff"}
```

   `service_account` is the service account of the customer that trusts yours. The answer (`201`) has the session in `token`, and when it ends
   in `session.expire_time`.

2. Call the customer's organization with **both** on each request: the same client certificate, and `Authorization: Bearer TOKEN`. One
   without the other is refused.

- **Send the external ID that you keep for the customer you are working for.** Never one that a customer sent you with a job, and never one
  that you look up by the name of an organization that they typed. Test it: a job of one customer that names another one's organization
  must be refused.
- **One session is for many requests.** It lasts an hour, and no longer than the key. Share one between the threads of a program, and
  keep it for its hour. A job that asks for its own ends it when it is done: `DELETE /v1/orgs/partner/sessions/current`, sent as any
  request there. A job that runs each minute and does neither soon has too many: with one key, your account can have 32 at once as one
  account of a customer. One more is refused (`429`, `SERVICE_SESSIONS_FULL`), and none is ended for it.
- **On any `401` from the customer's organization, ask for a new session, once**, also when it gives no reason: a session that ended may
  be gone already. If that is refused, or the new session gets a `401` too, stop: somebody ended it.
- On a `503` with `Retry-After`, nothing was done: wait that many seconds and send the same request again.
- **A customer can limit the addresses that your program calls from.** Give each one your addresses, as `whoami` at your own
  organization shows them in `source`, and tell them before these change: from an address that is not on their list your program is
  refused.
- **When a customer leaves, take the entry away**: `torngat service-account external-org delete acme/deploy partner`. A new external ID alone
  leaves the entry there.
- Your organization's suspension stops what your program changes at all your customers, a customer's suspension what it changes there.

To try it, or in a script, `torngat` does all of this. `service-account impersonate` needs the address and the CA certificate, as options or in the variables
of [Use it](#use-it); the session keeps both:

```sh
torngat --api https://192.0.2.11:8443,https://192.0.2.12:8443 --ca-file ./ca.pem --key-file ./deploy-ci.pem \
  service-account impersonate partner/backups --from acme --external-id 00112233445566778899aabbccddeeff
torngat --session partner whoami                  # orgs/partner/serviceAccounts/backups, and in acting_for who acts as it
torngat --session partner logout
```

It keeps the session under the name `partner` (another one with `--as NAME`), and asks for the next one with the key when it is near
its end. The key stays in its file, which must stay where it is: the session is of no use without it. When you
[replace the key](#put-a-new-key-in-place-of-an-old-one), put the new one in the same file: the next command makes a new session with it.

- Give `--session` with each command. `TORNGAT_KEY_FILE` alone, or a key at the default place, makes a command use the key and not the session.
- **With a second session on the machine, commands ask for `--session`**, also those that needed none before, unless you have a
  [current session](../admin/cli.md#the-current-session): they use that one. This session is never the current one.
- When `logout` says that the API did not end the session, whoever has a copy of its file and the key can use it for the time that it
  tells. Delete the key if that must not be.

| You see | It means |
|---|---|
| `403` when you ask for a session, "cannot impersonate that account" | The two organizations did not agree, your account is not allowed there, or theirs does not trust it with this external ID, is disabled, or has [addresses](#let-its-keys-work-from-your-addresses-only) without yours. You are not told which: check your side, then ask them. |
| `401` `SESSION_ENDED`, and then a new session | The session was over. Go on. |
| `401` `SESSION_ENDED`, and then that `403` | Something of the `403` above is not so any more. If your program works from one machine and not from another, give the customer both addresses: `whoami` at your own organization, asked on each, shows them in `source`. |
| `401` `SESSION_ENDED`, and then a plain `401` at your own organization | The key is not good any more, or it comes from an [address](#let-its-keys-work-from-your-addresses-only) that your account does not have. `whoami` at your own organization, from a machine where the key works, shows in `source` the address that the platform sees. |
| `401` without a reason, in the customer's organization | The session is not known there: it ended and is gone, or the request did not come with the key that it was made with. Ask for a new one, once. |

## Trust another organization's service account

If somebody else's program is to work in your organization, a vendor's for example, let it act as a service account of yours. It may do
what the roles that you give that one allow, and nothing more, and you give it no key.

1. Make a service account for it, and give it a role on what the vendor needs:
   `torngat service-account create acme/backups`, then
   `torngat access grant editor orgs/acme/serviceAccounts/backups --project acme/web`.
2. [Agree](external-organizations.md) with the other organization: you let its people in, and it lets them out. The agreement is for its
   service accounts too.
3. Its administrator [allows their account](#let-it-act-in-another-organization) into your organization, and gives you the name of
   the account and the external ID.
4. Trust it:

```sh
torngat service-account trust add acme/backups vendor/agent --external-id 00112233445566778899aabbccddeeff
torngat service-account get acme/backups                             # shows it, under trusts
torngat service-account trust delete acme/backups vendor/agent
```

- **"cannot be trusted … with this external ID"**: something of the steps above is missing, or the external ID is not the one for your
  organization. You are not told which, as that is the other organization's to say. Ask them, and check your side of the agreement.
- **Make a service account for each vendor**, with a role on what the vendor needs. With one account for all of them you cannot stop one
  of them alone by its roles, nor see from a change whose it was.
- **With [addresses](#let-its-keys-work-from-your-addresses-only) on your account, the vendor's program works from those only.** Ask the
  vendor which addresses its program calls from, as the platform sees them, and add these. With a wrong list, or an old one after the
  vendor moved, the program stops at its next request. The vendor is not told why, so look at your list first when they ask. The
  vendor can set addresses on its own account too: the program then works only from those that both accounts have.
- When they make a new external ID, run `trust add` with it. It takes the place of the old one.
- An account of theirs that is deleted and made again under the same name is another one, and is not trusted.
- A service account can trust four. An account that you delete ends its trusts.
- `trust add` takes a person with `admin` of your organization: a service account cannot, whatever its role. `trust delete` takes
  `admin` too, also of a service account, or a role of your own with `iam.serviceAccounts.deleteTrust`. While your organization is
  suspended, `add` is refused; `delete` still works.
- `trust add` reads the account first: when somebody changes it meanwhile, it is refused with a conflict, and you run it again.

In the API it is `PUT` (with the body `{"external_id": "...", "etag": "..."}`) and `DELETE` of
`/v1/orgs/{org}/serviceAccounts/{account}/trusts/{other}/{trusted}`; `GET` of the account shows them in `status.trusts`. The etag is that
of your account as you read it: without it, a request that arrives late would bring back a trust that was ended meanwhile.

To stop the program, delete the trust, or [disable](#if-a-key-is-stolen) your account, or take its roles away. It counts from the next
request on; a console that it has open ends within a minute.

## All commands

| To | Run |
|---|---|
| See the accounts of an organization, and when their keys end | `torngat service-account list --org acme` |
| See one | `torngat service-account get acme/deploy` |
| Set the addresses that its keys work from | `torngat service-account usable-from acme/deploy 203.0.113.0/24` |
| See where it may act in [other organizations](#let-it-act-in-another-organization) | `torngat service-account external-org list acme/deploy` |
| See whom it [trusts](#trust-another-organizations-service-account) in other organizations | `torngat service-account get acme/deploy` |
| Let it act in another organization | [`torngat service-account external-org allow`](#let-it-act-in-another-organization), then [use it](#use-it-in-your-program) |
| Delete one, with its keys and where it may act outside | `torngat service-account delete acme/deploy` |

- `delete` asks you to type the account's name (`--confirm NAME` without a terminal). An account that you make later under the same
  name is another one: it gets none of the old one's roles.
- When it may act in many other organizations and the `delete` is refused or ends without an answer, it can be there still, with fewer
  of them. Run it again, once what refused it is gone.
- An organization can have 256 service accounts, and 2,048 keys in all of them together.

## When something goes wrong

- **`key create` ends without an answer.** The key is in your file, and it is not known whether the platform recorded it. The error
  gives the command that finishes the work, with `--fingerprint`. You can run it as often as you like. If you gave `--api`,
  `--ca-file`, `--key-file` or `--session` to the first command, give them to this one too.
- **`key create` is refused.** Nothing was recorded, and the file that it had just made is removed. If the error says that the key is
  not known to be recorded, the file stays: go on as above.
- **The file is there already.** The command stops. When the file holds a key, the error gives the command that records it: run
  that **only if you made the file**. In a folder that others can write to it can be somebody else's key, who would then be the
  service account. Else give another `--out`.
- **`401` with a key that should work.** The key ended or was removed, or its account is disabled: `torngat service-account get`
  shows which. Or the program calls from an address that the account does not have (`usable_from`): set the
  [addresses](#let-its-keys-work-from-your-addresses-only) right, and wait a minute if it is still refused. Or the address of the
  platform is wrong: a service account's key is taken at port 8443 of the controllers only, not on
  your own machine, where the client looks when it is given no address. A program that goes on with a removed key is told
  `429` after a while: give it the new one, or stop it.
- **`403`.** The account has no role that allows it there.
- **An account is `unreadable`.** The platform cannot read what it has stored of it, and none of its keys works. Delete it and make it
  again.
