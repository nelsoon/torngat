# The command-line client

`torngat` is a small client for the API. It does the main operations on nodes, pools, volume types, volumes
and instances. Anything else is one `torngat api` call away.

## Install

It is built with the workspace:

```sh
cargo build --release -p torngat-cli
install -m 0755 target/release/torngat /usr/local/bin/torngat
```

## Connect

The API listens on the controller's loopback interface, over plain HTTP. For a remote controller, open a
tunnel and keep it running:

```sh
ssh -N -L 8080:127.0.0.1:8080 root@<controller>
```

- `--api URL` (`TORNGAT_API`): default `http://127.0.0.1:8080`. The client refuses any URL that is not `http://`
  with a loopback host (`127.0.0.0/8`, `::1`, `localhost`): the token is sent in clear and must not leave the machine.
- `--token-file PATH` (`TORNGAT_TOKEN_FILE`): default `/var/lib/torngat/admin-token`, which only root can read. Copy the
  token to a file of your own (mode 0600) to run as another user. The token is never taken on the command line,
  and never printed.
- `--project ORG/PROJECT` (`TORNGAT_PROJECT`): for volumes and instances.
- `-o table|json`: lists are tables by default. `get` always prints JSON. With `-o json`, a list is a JSON array.

Errors go to standard error as `error: <status>: <message>`, with exit code 1. Failures with no HTTP status (the API is
not reachable, the answer is not JSON, a timeout) also print `error: ...` and exit with 1. A wrong command line
exits with 2. Hidden characters in what the server says (control, bidi and zero-width characters) are shown as
`^X` or `\u{XXXX}` in tables, errors and console output, and as JSON escapes in JSON.

## Nodes

```sh
torngat node list
torngat node get n2
torngat node delete n2
```

## Storage

```sh
torngat pool create n1-data --node n1 --driver lvm --source data
torngat pool list
torngat volume-type create fast --pool n1-data --pool n2-data --description "local disks"
torngat volume-type list
torngat pool delete n1-data
torngat volume-type delete fast
```

`--driver` is `lvm` or `zfs`. The pool list shows its capacity; reservations are in `torngat pool get`.
See [storage](storage.md).

## Volumes

```sh
export TORNGAT_PROJECT=acme/web
torngat volume create data-1 --type fast --size-gib 50
torngat volume list
torngat volume resize data-1 --size-gib 100
torngat volume delete data-1
```

`volume resize` sets the new size. The API refuses a size below what the volume was already given, so it
cannot shrink a volume that was grown.

## Instances

```sh
torngat instance create vm-1 --vcpus 2 --memory-mib 2048 \
  --boot-type fast --boot-size-gib 20 --image debian --platform-image \
  --disk data-1 --ssh-key-file ~/.ssh/id_ed25519.pub
torngat instance list
torngat instance stop vm-1
torngat instance start vm-1
torngat instance console vm-1 --bytes 65536
torngat instance delete vm-1
```

- `--boot-type` and `--boot-size-gib` make a boot disk. `--image` copies it from an image of the project; add
  `--platform-image` for the platform's. `--disk` attaches an existing volume and may be repeated, as may
  `--ssh-key-file` (one key per line).
- `--stopped` creates the instance stopped.
- `instance start`, `instance stop` and `volume resize` read the object, change one field and send it back with its etag. If someone else
  changed it in between, they try again, up to 3 more times.
- `console` prints the end of the serial console log. Control characters are shown as `^X`, so that a guest cannot
  drive your terminal.

## Anything else

```sh
torngat api GET /v1/platform/nodes
torngat api POST '/v1/platform/joinTokens' --data token.json
```

`--data` is a file, or `-` for standard input. A JSON answer is printed as JSON (pretty, hidden characters escaped);
any other answer as text, hidden characters shown as `^X` or `\u{...}`.

A `PATCH` replaces the whole spec, so read the object first and send back all of its spec with the change, and its etag:

```sh
torngat pool get n1-data        # note metadata.etag (quotes included, e.g. "\"7\"") and the whole spec
echo '{"etag": "\"7\"", "spec": {"node": "n1", "driver": "lvm", "source": "data", "unschedulable": true}}' \
  | torngat api PATCH /v1/platform/storagePools/n1-data --data -
```

## After a timeout

A `create` is not safe to repeat blindly: if the request timed out or the connection broke, the object may have
been made. Check with `get` (or `list`) before creating it again.
