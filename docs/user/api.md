# Writing a program against the API

The rules that hold for the whole customers' API. Read it before you write a program or a script. The
[user guide](README.md) says what each kind of object does.

The platform is pre-alpha. A new release may change paths, fields and behaviour in an incompatible way, also under `/v1`.
Write your program so that it ignores fields it does not know, and copes with a value it has never seen.

The full list of calls and fields is the OpenAPI file of the customers' API, `api/openapi/customer.json` in the source
code of the platform. Take the one of your release. The API does not serve it.

## The address and TLS

The API is HTTPS only, at the address your administrator gives you, port 8443 by default. Its certificate is issued for
the name `api.torngat`, whatever the address, by the cluster's own certificate authority. Get the CA certificate
(`ca.pem`) from your administrator and check its fingerprint with them. Trust that certificate alone, check the server's
name as `api.torngat`, and never skip the check.

The examples below use this shell function, with a [service account](service-accounts.md)'s key:

```sh
api() {
  curl -sS --fail-with-body --cacert ca.pem --cert key.pem \
    --connect-to api.torngat:443:192.0.2.11:8443 \
    "https://api.torngat$1" "${@:2}"
}

api /v1/orgs/acme/whoami
```

It needs `bash`, `jq`, `uuidgen` and curl 7.76 or newer. `--fail-with-body` makes the function fail on an error answer. `key.pem` holds
the key's certificate and private key. `--connect-to` sends the connection to your address.

The examples are parts of a script: `exit` ends it. They stop on any error, also on one that you may send again (see
[What to send again](#what-to-send-again)): your program waits and repeats. Do not leave that to curl's `--retry` for a
change: it also sends again after a `500` or a `503` without `Retry-After`, when the change may have been made.

An answer can take a while. A `503` may come only after 10 seconds, a create may first wait for its turn (6 seconds,
rarely twice), and `upload:finish` of a large image takes minutes. Set your client's own time limit well above that: a
minute, and more for `upload:finish`.

Your administrator may give you several addresses. An address that cannot serve you now answers `503` with
`Retry-After`: try the next one. Your program is never redirected.

## Who you are

A request says who makes it in one of two ways:

- **A service account's key**, for programs. The client proves it in the TLS handshake. The private key is never sent.
  See [Service accounts](service-accounts.md).
- **A person's session**, in the header `Authorization: Bearer {session}`, on a connection without a client
  certificate. With a certificate, the header is not read, unless it holds a service account's
  [session in another organization](service-accounts.md#use-it-in-your-program), which is sent with its key. Keep a session as secret as a password. See
  [Signing in](sign-in.md).

A key or a session works in its own organization. A service account can get a session in another one with its key. `GET /v1/orgs/{org}/whoami` says who your request is made as.

`401 UNAUTHENTICATED` means that nothing was done. The server then closes the connection. You also get it for a path or
a method that does not exist. So
check the path before you doubt your key.

Each of these counts as a refused request, as a wrong key does: after 10 in a minute, everything from your address gets
`429`. So never use such a call as a health check. `GET /v1/orgs/{org}/whoami` is a good one.

## Names and paths

A path looks like `/v1/orgs/{org}/projects/{project}/instances/{name}`. A name has 1 to 63 characters: lowercase letters,
digits and `-`. It starts with a letter and does not end with `-`. Some kinds are stricter; the server says so. A custom
method follows a colon, as in `.../images/{name}/upload:finish`.

## Objects

Most objects have three parts:

- `metadata`: `name`, `scope`, `uid`, `labels`, `generation`, `etag`, `create_time`, `update_time`, and `delete_time`
  while it is being deleted. A field without a value is left out.
- `spec`: what you want.
- `status`: what the platform sees.

The platform sets `metadata` (except the labels) and `status`. `uid` tells an object from a later one with the same
name. `generation` goes up when `spec` changes.

A few kinds, such as roles and the constraints of an organization, are built differently: the OpenAPI file shows each.

Labels: at most 64. A key has at most 63 characters of `a-z`, `0-9`, `-`, `_` and `.`. A value has at most 255 bytes,
without control or hidden characters.

## Requests

- Send a body as JSON with `Content-Type: application/json`. A `PATCH` also takes `application/merge-patch+json`.
  curl's `-d` does not set this by itself.
- A body that is not what the call takes is refused with `400 INVALID_ARGUMENT`: bad JSON, a wrong type, an unknown
  field or value. The answer does not repeat what you sent.
- A query parameter that the call does not take, or one given twice, is refused with `400`.
- Every call takes `consistency=leader` (answer from the current state; every read is current today) and
  `min_revision`: the answer is at least as new as the change whose `etag` you give, **without** its quotes.

## Create

Create with `POST` on the collection. For most kinds the name is a query parameter, such as `instance_id` or
`volume_id`. Role bindings, tag bindings, tag keys and their values, and a service account's keys take none, and a few
things are made with `PUT`. Most bodies are `{"labels": {...}, "spec": {...}}`. The OpenAPI file shows each call.

```sh
P=/v1/orgs/acme/projects/web
request_id=$(uuidgen)
api "$P/volumes?volume_id=data&request_id=$request_id" \
  -H 'Content-Type: application/json' \
  -d '{"spec": {"volume_type": "fast", "size_gib": 10}}'
```

Do not send `metadata`, `status`, `etag` or `uid`: they are refused by name. Labels go in `labels`.

**`request_id`** makes a create safe to send again. It is a UUID, new for each thing you want to make, and the same on
every retry. Only the creates of instances, volumes and images take it. Ids are per project.

- A retry makes nothing twice. It answers what the first one made, or makes it now if the first made nothing.
- The same id with another name, `spec` or labels is refused with `400`.
- For an instance or an image the answer is its operation. After the operation is removed (see below) the id counts as new.
- For a volume that you deleted since, the retry answers `404`.

For other creates, read the object before you send the create again.

## Change

`PATCH` holds only what you change, as a JSON merge patch (RFC 7396): `{"spec": {...}, "labels": {...}}`.

- What you leave out stays. Objects are merged field by field. A list is replaced whole.
- `null` means remove, not "leave as it is": it removes a label, or clears a field that can be empty, and is refused on
  any other field. `"labels": null` removes **all** labels, and `"etag": null` sets no condition. Leave out what you do
  not change, and never send `null` for it.
- A change that changes nothing answers the object and writes nothing.

`PUT` sets the whole of what it names, such as the constraints of an organization.

**Sending back what you read.** You may send `metadata` and `status` with a `PATCH`. A value equal to what the object has
now is ignored. A different one is refused with `400`, and the message names it. This includes `metadata.etag` and
`metadata.labels`: change labels in `labels`. A `null` there is compared too: it is ignored only for a field that the
object does not have. Values are compared as JSON, so `1.0` is not `1`. The platform writes `status` at any time, so it is safest to send only `labels`, `spec` and `etag`.

**`etag`.** Put the object's `metadata.etag` in `etag`, at the **top level** of the body. The change is then made only
if the object is still the one you read:

```sh
etag=$(api "$P/volumes/data" | jq -e .metadata.etag) || exit 1
api "$P/volumes/data" -X PATCH -H 'Content-Type: application/json' \
  -d "{\"etag\": $etag, \"spec\": {\"size_gib\": 20}}"
```

If it changed, you get `409 ABORTED`: read it again, decide again, send again. Without an `etag`, the change is applied
to the object as it is, and of two changes to the same field the last one wins. An `etag` is opaque: send it back as you
read it, quotes included. The platform changes it too, when it writes `status`.

## Delete

`DELETE` the object. Most kinds that have an `etag` take it in the query, quotes included and encoded:
`?etag=%22...%22`. Deleting a project needs `?uid={uid}`.

| You delete | The answer |
|---|---|
| an instance, a volume or an image | an operation, which says when it is gone |
| a project | `{}`, or `{"cleanup": "..."}` if something is left to remove |
| anything else | `{}` |

An object that is being deleted cannot be changed: `400 FAILED_PRECONDITION`. Deleting an instance, a volume or an
image that is still being deleted answers the same operation, whatever `etag` you give.

### Waiting for an operation

Creating or deleting an instance or an image, deleting a volume, and starting or stopping an instance (`POST` to its path
with `:start` or `:stop`), answer an operation: `id`, `name`, `verb`, `target`, `done`, and later `error` (`code`,
`message`, and for some a `reason`, one word for a program). Read it until `done` is `true`. With an `error` it failed or was
cancelled. A start that was answered with `200` can still be refused, by the `error` of its operation: see
[Starting and stopping an instance](README.md#starting-and-stopping-an-instance). An image's create is done once the image is ready; for an uploaded image that is after its upload.

```sh
id=$(api "$P/volumes/data" -X DELETE | jq -er .id) || exit 1
while :; do
  op=$(api "$P/operations/$id") || { printf '%s\n' "$op" >&2; exit 1; }
  [ "$(printf %s "$op" | jq .done)" = true ] && break
  sleep 5
done
printf %s "$op" | jq '.error // "done"'
```

An operation is removed 30 days after it ended, and then answers `404`. One that is not done stays.

## Lists

A list answers `{"items": [...], "next_page_token": "..."}`. `page_size` is 100 if you do not give it, and at most 1000.
A page also ends at 4 MiB. So **a page can have fewer items than you asked for, even none, and not be the last**. Ask
again with `page_token` until there is no `next_page_token`. Keep the other parameters the same. An object made while
you read the pages may be missing.

```sh
token=
while :; do
  page=$(api "$P/instances?page_size=200" -G ${token:+--data-urlencode "page_token=$token"}) ||
    { printf '%s\n' "$page" >&2; exit 1; }
  printf %s "$page" | jq -r '.items[].metadata.name'
  token=$(printf %s "$page" | jq -r '.next_page_token // empty')
  [ -n "$token" ] || break
done
```

## Errors

An error has this shape:

```json
{"error": {"code": 409, "status": "ABORTED", "message": "etag mismatch; re-read and retry"}}
```

`code` is the HTTP status. `message` is for people, and its text may change. Decide on `code`, `status` and, where there
is one, `details[0]`: it has an `@type`, and often a `reason`.

| Status | `status` | Meaning | Send again? |
|---|---|---|---|
| 400 | `INVALID_ARGUMENT` | the request is wrong | no, correct it |
| 400 | `FAILED_PRECONDITION` | the object is not in a state for this | after that changes |
| 400 | `CONSTRAINT_VIOLATED` | over a [constraint of the organization](projects.md#constraints-of-the-organization) | ask for less |
| 400 | `CONSTRAINT_FAILED` | a [limit with a formula](projects.md#custom-constraints) could not be checked | no, an admin corrects it |
| 401 | `UNAUTHENTICATED` | no valid key or session, or no such call | after you correct it |
| 403 | `PERMISSION_DENIED` | you may not; `details` can name what is missing | no |
| 403 | `RESOURCE_EXHAUSTED` | over the [quota](projects.md#quota) of the organization or the project | after you delete something, or are given more |
| 404 | `NOT_FOUND` | there is no such object | no |
| 408 | `DEADLINE_EXCEEDED` | your body came too slowly; nothing was done | yes |
| 409 | `ALREADY_EXISTS` | the name, or the grant, exists | no |
| 409 | `ABORTED` | it changed while you worked | read, then send again |
| 409 | `WOULD_LOCK_OUT` | it would leave the organization without an admin, or lock you out | no |
| 429 | `RESOURCE_EXHAUSTED` | too many requests, or no room | see below |
| 500 | `INTERNAL` | the platform failed | as `503` without `Retry-After` |
| 503 | `UNAVAILABLE` | the platform cannot answer now | see below |

The reason `SUSPENDED` with a `403` means that the platform's operator
[suspended](projects.md#when-the-operator-suspended-it) the project or organization.

### What to send again

- **With a `Retry-After` header** (`429` or `503`): nothing was done. Wait that many seconds and send the same request.
  Back off more if it comes back, and stop after a while.
- **`429` without it**: after too many refused requests from your address, wait a minute. With the reason
  `ORGANIZATION_SESSIONS_FULL` or `PERSON_SESSIONS_FULL`, end a session first; with `SERVICE_SESSIONS_FULL`, use a
  session that your program has.
- **`503` without it, `500`, or no answer at all**: a create, change or delete **may have been made**. Read the object
  first, then repeat only what is missing. A `409 ALREADY_EXISTS` on a repeated create, or `404` on a repeated delete,
  can mean that the first one was done.
- **A create with a `request_id`**: send it again with the same id, no need to read first. A `409 ALREADY_EXISTS` then
  means that another create took the name, and yours made nothing.
- **`503` with the reason `CONSTRAINTS_UNREADABLE` or `CUSTOM_CONSTRAINTS_UNREADABLE`**: nothing was done, and sending again does
  not help. An admin of the organization sets the limits again. The same with `QUOTA_UNREADABLE`, but the platform's operator
  sets them, unless the message says that they are the project's.

A read (`GET`) is always safe to send again.

## Limits of a request

| What | Limit |
|---|---|
| Request line and headers | 64 KiB (`431`) |
| Body | 256 KiB (`400`); a part of an image upload, 64 MiB |
| Time to send a body | 30 seconds in all. An image part: no pause longer than 30 seconds |
| Idle connection | closed after about 10 seconds: your client must reconnect |
| Reading the answer | a client that reads nothing for 30 seconds is cut off |
| Requests of one caller being served at once | 128 per controller (`429`, reason `PRINCIPAL_IN_FLIGHT`) |
| Refused requests (`401`) from one address | 10 a minute, then `429` for everything from that address |
| Console sessions of an organization | 16 |
| Console outputs of an organization read at once | 4 |
| Image parts of an organization sent at once | 4; finishing uploads: 1 |

The platform as a whole also has limits; over them you get `429` with `Retry-After`. Do not count on the numbers here:
they may change.

## Times and units

Times are RFC 3339 texts in UTC, such as `2026-03-01T12:00:00.123Z`. The unit is in a field's name: `_mib`, `_gib`,
`_bytes`, `_seconds`. MiB and GiB are powers of 1024.
