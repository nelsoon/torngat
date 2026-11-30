# Updates and changes

Does a sealed node still boot by itself afterwards?

| Change | Boots by itself |
|---|---|
| Platform extension (`torngat-install-extension FILE`), no reboot needed | yes |
| New kernel, initrd, command line or boot loader signed with the same keys | yes (but there is no tool to update the image in place yet: writing a new image to the disk **erases the node**) |
| Firmware update | usually |
| Instances, networks, disks other than the system disk | yes |
| Revocation list (`dbx`) or other Secure Boot key update, from the firmware or a tool | **no** |
| Secure Boot turned off | **no** |
| Option ROM turned on or off, or a card with one added or removed | **may not** |
| TPM cleared or replaced, mainboard replaced, disk moved | **no** |
| New image signed with another Secure Boot key or PCR policy key | **no** |

For **no** and **may not**:

1. Have the recovery key and the console ready. Do one node at a time.
2. Make the change, reboot, type the recovery key.
3. `torngat-seal-root --reseal`, and reboot to check.

A TPM that was cleared or replaced, or a disk moved to another machine, also loses the node's identity: join
it again, under a new name. On a controller, [restore](backup.md) a backup.

Keep the signing keys safe and backed up. Who has them can make an image that unlocks every
node; without them no update can be made.

## Which version runs

Versions are `year.release-of-the-year.revision` (the first is `2026.1.0`), and each release has a name. Every
part of one build reports the same two values:

| What | How | Shows |
|---|---|---|
| The CLI | `torngat --version`, or `torngat version` | `2026.1.0 (unnamed)`, or a table |
| The controller's API | `torngat version`, or `torngat api GET /v1/version` | `{"version": "2026.1.0", "name": "..."}` |
| A node's daemon | `torngatd --version` on the node | `2026.1.0 (unnamed)` |
| A node's agent, as the controller knows it | `torngat node list` (`AGENT VERSION`), `torngat node get NAME` | the bare version |
| A node's image | `hostnamectl`, or `/etc/os-release` on the node | `PRETTY_NAME="Torngat 2026.1.0 unnamed (Debian ...)"`, and `TORNGAT_RELEASE_NAME=` |

The release name is 1 to 32 ASCII characters: letters, digits, `.`, `_` or `-`, the first a letter or a digit
(no spaces, no accented letters). The build refuses any other, in the API crate and in the image build alike.

The image's version is also in the name of its file, `torngat_<version>.raw`. A node whose agent version differs
from the controller's has not been updated with it.

## Release signing keys

Release images are signed with the image signing key and the PCR policy key of the release; development
(`--dev`) images with keys of their own, which never sign a release (see
[Signing keys](../../image/README.md#signing-keys)).

For now both release keys are secrets of a GitHub environment that only the release workflow can use:
it is to run on protected version tags, and each run waits for the owner's approval. The owner holds
the keys. Before 1.0 this is to be replaced by a key service that signs but never hands out the key.

The release workflow (`.github/workflows/release.yml`, [Cut a release](#cut-a-release)):

- receives each key in an environment value of the one step that needs it, in the one job that
  signs, only on a version tag and in the environment `release`;
- in that step, `scripts/release/build-image.sh` first copies both values into shell variables and
  removes them from its environment, before it starts any program: no program it starts has them
  in its environment (the environment the step's shell and the script started with still holds
  them, readable by root and the same user in the build container);
- decodes each one through standard input into a file in a private directory in memory (tmpfs,
  mode 700, root's) made there, and passes only the directory's path on, as
  `image/build.sh --keys DIR`: never the key in an argument;
- removes the directory when the script ends, also when it fails or is interrupted (a killed job
  takes the container, and its memory, with it);
- interpolates nothing into the text of a `run:` step.

The keys are never in the repository or on a developer's machine; they exist in clear only in the
owner's memory-backed directory while the owner makes them (below), in the environment's secrets
and in the encrypted offline backup.

A release build without both keys stops; it never makes a key. Keys with a passphrase are not
supported. Lab nodes run development images and
enroll the development key: they do not boot a release image, and release nodes do not boot a
development one.

The release certificates are public and pinned in the repository: `image/release/signing.crt`,
`image/release/pcr.crt`, and their SHA-256 fingerprints in `image/release/fingerprints`. A release
build (and `image/build.sh --check-keys` without `--dev`) refuses any other certificate, and stops
while nothing is pinned. There is no option to skip this: a new release key means a reviewed change
to that directory.

### Make the release keys

The owner does this, once per key change, by hand: never an agent, a script in CI or a shared
machine. It needs a checkout of the repository, `openssl`, `gh` (logged in as the owner) and the
GitHub environment `release` already set up.

1. A private directory in memory, so the keys never reach a disk (keep swap off or encrypted while
   you do this):

   ```sh
   umask 077
   dir=$(mktemp -d -p "${XDG_RUNTIME_DIR:?}")
   findmnt -no FSTYPE -T "$dir"    # must say tmpfs
   cd "$dir"
   ```

2. The two pairs, with the key types and parameters of the development pairs (`make_pair` in
   `image/build.sh`, and the two calls to it: RSA 3072 for image signing, RSA 2048 for the
   PCR policy, which every TPM supports; SHA-256; 3650 days). The subjects must not contain the
   word `development`, which a release build refuses:

   ```sh
   openssl req -new -x509 -newkey rsa:3072 -nodes -sha256 -days 3650 \
     -subj "/CN=Torngat release image signing" -keyout signing.key -out signing.crt
   openssl req -new -x509 -newkey rsa:2048 -nodes -sha256 -days 3650 \
     -subj "/CN=Torngat release PCR policy signing" -keyout pcr.key -out pcr.crt
   ```

3. The fingerprints, from the certificates' DER form, in the pin file's format:

   ```sh
   for f in signing pcr; do
     printf '%s  %s.crt\n' "$(openssl x509 -in $f.crt -outform DER | sha256sum | cut -d' ' -f1)" "$f"
   done >fingerprints
   ```

4. Check them with the build's own checks. You are still in `$dir` (step 1); `repo` is your
   checkout of the repository, and `image/build.sh` runs from there:

   ```sh
   repo=/path/to/checkout
   cp signing.crt pcr.crt "$repo/image/release/"
   cat fingerprints >>"$repo/image/release/fingerprints"
   (cd "$repo" && image/build.sh --check-keys --keys "$dir")
   ```

   The `cat … >>` (append) is for the first keys only, when the file has no pin yet. When you
   replace a key, replace its role's line instead: the pin file holds exactly one line per
   certificate (`signing.crt`, `pcr.crt`), and a second line for a role stops the build. Edit
   `$repo/image/release/fingerprints` and put the new line from `fingerprints` in place of the old
   one for that role.

   It must end with `keys are good`.

5. The secrets, each base64-encoded on one line (GitHub hides a secret in the logs line by line)
   and given on standard input, never as an argument. Still in `$dir`; `gh` runs from the
   checkout to find the repository:

   ```sh
   (cd "$repo" && base64 -w0 "$dir/signing.key" | gh secret set RELEASE_SIGNING_KEY --env release)
   (cd "$repo" && base64 -w0 "$dir/pcr.key" | gh secret set RELEASE_PCR_KEY --env release)
   ```

   The release workflow decodes them into its private key directory, next to the pinned
   certificates.

6. An encrypted offline backup of the four files, for example with `gpg --symmetric` to two
   offline media kept apart, with a strong passphrase (long and random, from a password
   manager's generator or dice, never reused) stored apart from them. `--no-symkey-cache` keeps
   gpg-agent from remembering the passphrase, so each check below asks for it again:

   ```sh
   tar -cf - signing.key signing.crt pcr.key pcr.crt |
     gpg --symmetric --no-symkey-cache -o /media/BACKUP-A/release-keys.tar.gpg
   cp /media/BACKUP-A/release-keys.tar.gpg /media/BACKUP-B/release-keys.tar.gpg
   ```

   Check that each copy decrypts, typing the passphrase each time (this lists the four names,
   it writes nothing):

   ```sh
   gpg --no-symkey-cache --decrypt /media/BACKUP-A/release-keys.tar.gpg | tar -tf -
   gpg --no-symkey-cache --decrypt /media/BACKUP-B/release-keys.tar.gpg | tar -tf -
   ```

7. Remove the directory: `cd / && rm -rf "$dir"`.

8. Open a pull request with `image/release/signing.crt`, `image/release/pcr.crt` and the two new
   lines of `image/release/fingerprints`, after `image/build.sh --check-keys --keys DIR` passed in
   step 4. The reviewer computes the fingerprints again from the committed certificates. Changing
   a release key also means enrolling the new certificate on every node and resealing (see the
   table above: an image signed with another key does not boot by itself).

## Cut a release

The owner does this; the workflow is `.github/workflows/release.yml`, its logic in
`scripts/release/`, and `scripts/test-release-workflow.sh` checks both (local and CI).

1. On `main`, in a reviewed pull request: the new version in `Cargo.toml` (`[workspace.package]
   version`, `year.release.revision`), the release name if it changes
   (`[workspace.metadata.torngat] release-name`), and a section `## <version>` in `CHANGELOG.md`
   with what changed and a `### Upgrade` subsection that says how to go from the previous release
   (at least one line; for this alpha it may say to install again).
2. Tag that commit of `main` and push the tag (only the owner can, see the settings below):

   ```sh
   git switch main && git pull --ff-only
   git tag -a v2026.1.0 -m "Torngat 2026.1.0"
   git push origin v2026.1.0
   ```

3. The workflow runs:
   - `preflight` stops it unless the tag is exactly `v` and the workspace version, the tagged
     commit is on `origin/main` (the branch rules protect `main` only: a tag could be put on any
     commit), and `CHANGELOG.md` has the version's section with a non-empty `### Upgrade`.
   - `binaries` builds the `torngat` CLI (static, musl, x86_64) and `torngatd` for the image, from
     `Cargo.lock` as committed, in a Debian 13 container pinned by digest, with packages from the
     Debian snapshot archive at a pinned date (`scripts/release/debian.env`). No cache is used.
   - `image` waits for your approval (environment `release`); the approved job gets the release
     keys. It builds and signs the host image and the platform extension as a release build
     (pinned certificates, no `--dev`, no ZFS). The run uses the workflow file and scripts of the
     tagged commit, the approval screen does not show which commit that is, and `preflight`
     cannot vouch for itself (a changed workflow brings its own). Before you approve, on the run's
     page:
     - it was started by your tag (event `push`, ref `v<version>`);
     - its commit is that tag's: compare with `git rev-parse v<version>^{commit}`;
     - that commit is on `main`: `git merge-base --is-ancestor v<version> origin/main` after
       `git fetch`;
     - no other run is waiting for the environment `release` (reject any you did not start).
   - `publish` makes a **draft** release titled `Torngat <version> (<name>)`, with the changelog
     section as its text, and attaches the CLI (`torngat_<version>_x86_64-linux-musl`), the
     platform extension (`torngat-platform_<version>.raw`) and `SHA256SUMS`; rerunning a failed run
     takes the draft it left and replaces its files, and a published release is never changed. The
     host image is built
     and signed but not attached (`ATTACH_HOST_IMAGE: "no"` in the workflow): it has no way to log
     in yet (no password, autologin or SSH key) until first-boot setup exists.
4. Read the draft and publish it. With immutable releases on, its files and tag cannot change
   afterwards: a mistake is a new revision.

A pull request that changes the workflow, `image/` or `scripts/release/` runs the same checks and
builds as a dry run, with throwaway `--dev` keys, without the environment or the secrets, and
publishes nothing.

Not done yet: signing the downloads without a stored key (GitHub artifact attestations) is waiting
for `actions/attest-build-provenance` to be pinned in the workflow (marked `TODO(owner)` there).
So criterion 2 of #98 is only partly met: the draft release has the files and their checksums, but
no signature over them, and not the host image.

### Verify a download

In the directory with the downloaded files and `SHA256SUMS`:

```sh
sha256sum --check --ignore-missing SHA256SUMS
```

Every file you downloaded must say `OK`. This finds a damaged download; it does not prove where the
file came from: `SHA256SUMS` is on the same page as the files, so whoever could change one could
change the other.

**Not available yet.** No release has attestations, so the command below fails on every release
made so far. Once the workflow attests its downloads, it will check that a file was built by this
repository's release workflow:

```sh
# Future: fails until the release workflow attests its downloads.
gh attestation verify torngat_2026.1.0_x86_64-linux-musl --repo nelsoon/torngat \
  --signer-workflow nelsoon/torngat/.github/workflows/release.yml
```

The platform extension is also checked by the node itself: `torngat-install-extension` merges only
an extension signed with the key of the node's image.

### GitHub settings for releases

The owner sets these once, in the repository's settings; the workflow relies on them:

- Environment `release`: required reviewer the owner, self-review allowed (the owner approves
  their own tag's run), "Allow administrators to bypass" off; deployment branches and tags:
  selected tags only, the rule `v*`; secrets `RELEASE_SIGNING_KEY` and `RELEASE_PCR_KEY`
  ([Make the release keys](#make-the-release-keys), step 5). No repository or organization secret
  of the same name.
- A tag ruleset on `refs/tags/v*`: only the owner may create them; no update, no deletion, no
  bypass.
- Actions → General: "Require actions to be pinned to a full-length commit SHA"; workflow token
  read-only by default.
- Releases: immutable releases on.
- The ruleset on `main`: "Require review from Code Owners" (`.github/CODEOWNERS` covers the
  workflow, `scripts/` and `image/release/`).

## Retire a node

First [remove the node](nodes.md#remove-a-node) through the API, once nothing is left on it: that frees its name, and the
node can no longer connect or get any volume key. Nothing changes on the machine itself, so the keys already on it stay
there: erase its disks. For the root file system it is enough to erase the key slots, which **cannot be undone** and
destroys the running system (it asks for `YES`):

```sh
cryptsetup erase <root partition>
```
