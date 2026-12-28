# Tags

A **tag** says something about your organization or one of its projects: a **key** and one of the **values** that the key
has, as `env` and `prod`. The [condition](access.md#conditions-when-a-role-or-a-deny-rule-counts) of a role or of a deny rule can depend on it:
say, a role that counts only in the projects with `env=dev`. **So who changes a tag can change who may do what.**

What this page says of roles is about people who [signed in](sign-in.md) and service accounts: see
[who may do what](access.md). Your operator's administrator key can do everything.

A tag is not a label. Whoever can change an object can change its labels; tags are only for an `admin` of the
organization. Every predefined role on the organization can read its keys and tags, and every predefined role on a project
the tags that count there: put nothing secret in a name or a description.

## Keys and values

```sh
torngat tag key create acme/env --value prod,dev --description "where it runs"
torngat tag value create acme/env test
torngat tag key list --org acme
torngat tag value delete acme/env test
torngat tag key delete acme/env
```

- An organization can have 16 keys, and a key 16 values.
- Names and descriptions do not change. A key or a value that is deleted and made again is a new one.
- **A key or a value that is attached cannot be deleted**: take it off first. The answer names the first ten places, if you
  may read the tags.
- A key or a value that the condition of a deny rule or of a grant names cannot be deleted either: delete the deny rule, or
  take back the grant, first. A deny rule that cannot be read could name any: delete it first.
- `tag key list` can say that a key **cannot be read**. It cannot be deleted either while something has its tag, or may have
  it: `list` the tags of the places the answer names, take off those that show an identifier in place of a key (below), then
  delete the key.

## Attach, list and take off

```sh
torngat tag attach env=dev --org acme
torngat tag attach env=prod --project acme/web
torngat tag list --project acme/web
torngat tag detach env --project acme/web
```

- `--org` is the organization itself, `--project` one project.
- **A project has its organization's tags too.** When both have the same key, the project's own value counts. `list` shows
  what counts, with where each is attached (`ON`). An inherited tag is taken off there: with `--org`, not on the project.
- A key has one value in one place: `attach` replaces the one that was there.
- An organization or a project can have 16 tags of its own.
- Who is `admin` of a project only can read its tags, not change them: ask an `admin` of the organization.
- The tags of a project go with it. One that is made again under the same name has none of its own. So **a project with a
  tag of its own that a deny rule reads cannot be deleted**: see [delete a project](projects.md#delete-a-project).
- When `list` shows a long identifier in place of a key, the key is gone or cannot be read. Take the tag off with
  `torngat tag detach --key-uid IDENTIFIER`.

If the tags of a place cannot be read, requests there are refused with `503`. Ask those who run the platform: with an
administrator's key they can take all of them off, and you attach them again. Your organization's
[emergency account](access.md#the-emergency-account) is not refused and may take them off too, from when it can change things.

## The API

| Operation | Request |
|---|---|
| Make a key | `POST /v1/orgs/{org}/tagKeys` |
| List, read, delete keys | `GET /v1/orgs/{org}/tagKeys`, `GET`, `DELETE .../tagKeys/{key}` |
| Add, delete a value | `POST .../tagKeys/{key}/values`, `DELETE .../tagKeys/{key}/values/{value}` |
| Attach a tag | `POST /v1/orgs/{org}/tagBindings`, `POST /v1/orgs/{org}/projects/{project}/tagBindings` |
| List the tags that count | `GET` on the same, with `page_size` and `page_token` |
| Take one off | `DELETE .../tagBindings/{key}`, or `DELETE .../tagBindings?key_uid={uid}` |

To make a key, then to attach one of its values:

```json
{"name": "env", "description": "where it runs", "values": [{"name": "prod"}, {"name": "dev"}]}
```

```json
{"key": "env", "value": "prod"}
```

The deletes of a key and of a value take `?etag=`, the key's: it changes with its values.
