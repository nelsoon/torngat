# Service accounts

A **service account** is an identity for a program: a script, a CI job, a tool that sets up your projects. It belongs to your
organization, not to a person, so it stays when somebody leaves. It proves who it is with a key of its own.

## What does not work yet

- **A new account has no role, and is refused everything.** You cannot give it one yet.
- A service account belongs to an organization. **A project cannot have one of its own yet.**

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

The program gives the file to the client by its path: `--key-file FILE`, or `TORNGAT_KEY_FILE=FILE`. Never put the key itself in an
argument or a variable.

## Put a new key in place of an old one

An account can have two keys, ended ones among them:

1. Add a second key (`key create`, with another name).
2. Give the program the new file.
3. When it works, remove the old key: `torngat service-account key delete acme/deploy ci`.

## If a key is stolen

```sh
torngat service-account disable acme/deploy     # stops every key of the account
torngat service-account key delete acme/deploy ci
torngat service-account enable acme/deploy
```

`key delete` alone is enough when you know which key it is.

## All commands

| To | Run |
|---|---|
| See the accounts of an organization, and when their keys end | `torngat service-account list --org acme` |
| See one | `torngat service-account get acme/deploy` |
| Delete one, with its keys | `torngat service-account delete acme/deploy` |

- `delete` asks you to type the account's name (`--confirm NAME` without a terminal). An account that you make later under the same
  name is another one: it gets none of the old one's roles.
- An organization can have 256 service accounts, and 2,048 keys in all of them together.

## When something goes wrong

- **`key create` ends without an answer.** The key is in your file, and it is not known whether the platform recorded it. The error
  gives the command that finishes the work, with `--fingerprint`. You can run it as often as you like. If you gave `--api`,
  `--ca-file` or `--key-file` to the first command, give them to this one too.
- **`key create` is refused.** Nothing was recorded, and the file that it had just made is removed. If the error says that the key is
  not known to be recorded, the file stays: go on as above.
- **The file is there already.** The command stops. If an earlier run made the file, the error gives the command that finishes it.
- **An account is `unreadable`.** The platform cannot read what it has stored of it, and none of its keys works. Delete it and make it
  again.
