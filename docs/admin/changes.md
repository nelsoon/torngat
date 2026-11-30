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

A node trusts the certificate that is in its image, and boots only an image signed by the matching key.
The keys are never in the repository or on a developer's machine; they exist in clear only in the
owner's memory-backed directory while the owner makes them, in the release environment's secrets and in
the encrypted offline backup.

Development builds (`--dev`, for labs) use development keys of their own, which a release build refuses: lab nodes do
not boot a release image, and release nodes do not boot a development one. A release build takes only the
certificates pinned in the repository and never makes a key.

How the project makes, keeps and changes these keys is described in the source repository, in `docs/RELEASING.md`.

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
