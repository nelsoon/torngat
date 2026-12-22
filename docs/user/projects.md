# Projects

Your **organization** is yours on the platform; the operator makes it. A **project** is a place inside it: instances,
volumes, images and networks are always in one project. Use projects to keep things apart, such as a website and its
tests.

## What does not work yet

- **A project cannot be deleted.** Choose its name with care.
- **There are no folders** to group projects in. A project with a `parent` is refused.
- **Creating an instance, a volume, an image or a network does not check that the project exists.** A later version refuses
  it in a project that nobody made. So make the project first, and check its name: a mistyped one is not refused today.
- **There are no user accounts yet**: every request is made with a key the platform lets in (see
  [the user guide](README.md)).

## Name, display name, uid

- The **name** (`web`) is in every address: `/v1/orgs/acme/projects/web/...`, or `acme/web` for the command-line client. It is
  unique in your organization and never changes. Lowercase letters, digits and `-`, starting with a letter, at most 63
  characters.
- The **display name** is a text for people, at most 128 bytes. It can change, may be empty, and two projects can have the
  same one. So can the description, at most 256 bytes.
- The **`uid`** (`metadata.uid`) is given by the platform. No other project ever has it: keep it if a program of yours must
  know that a project is still the same one.

## Use projects

| Operation | Request |
|---|---|
| Create | `POST /v1/orgs/{org}/projects?project_id={name}` |
| List, read | `GET /v1/orgs/{org}/projects`, `GET /v1/orgs/{org}/projects/{name}` |
| Change | `PATCH /v1/orgs/{org}/projects/{name}` with `etag` and `spec` |
| Read, change your organization | `GET /v1/orgs/{org}`, `PATCH /v1/orgs/{org}` with `etag` and `spec` |

To create one:

```json
{"spec": {"display_name": "Website", "description": "public site"}}
```

With the command-line client:

```sh
torngat project create acme/web --display-name "Website"
torngat project list --org acme
torngat project show acme/web
torngat project update acme/web --description "public site"
```

- A create sent again after it was made answers `409 ALREADY_EXISTS`: read the project to see it. In an organization that
  does not exist, it answers `404 NOT_FOUND`.
- A `PATCH` replaces the whole `spec`: read the project, change its `spec`, and send it back with the `metadata.etag` you
  read. A text you leave out becomes empty. `409 ABORTED` means that it changed since: read it again.
- `status.phase` is `active`. `status.ancestors`, in the answer when you read one project, lists the folders above it: always
  empty for now.
- A list has 100 projects a page, or `page_size` (at most 1000). While the answer has a `next_page_token`, ask again with
  `page_token` set to it.
