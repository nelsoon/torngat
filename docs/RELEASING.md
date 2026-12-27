# Releasing Torngat

For the maintainers of the project, in practice its owner: how the release signing keys are made, kept and
changed, and how a release is cut. Administrators who run a cluster do not need this page: what a node trusts is in
[Updates and changes](admin/changes.md#release-signing-keys).

## Release signing keys

Release images are signed with the image signing key and the PCR policy key of the release; development
(`--dev`) images with keys of their own, which never sign a release (see
[Signing keys](../image/README.md#signing-keys)).

For now both release keys are secrets of a GitHub environment that only the release workflow can use:
it is to run on protected version tags, and each run waits for the owner's approval. The owner holds
the keys. Before 1.0 this is to be replaced by a key service that signs but never hands out the key.

The release workflow (`.github/workflows/release.yml`, [Cut a release](#cut-a-release)) names the
two keys in the environment of one step only: the signing step of the job `image`, which runs only
on a version tag and in the environment `release`. In that step, `scripts/release/build-image.sh`:

- first copies both values into shell variables and removes them from its environment, before it
  starts any program, so no program it starts has them in its environment (the environment the
  step's shell and the script started with still holds them);
- decodes each one through standard input into a file in a private directory in memory (tmpfs,
  mode 700, root's), and passes only the directory's path on, as `image/build.sh --keys DIR`:
  never the key in an argument;
- removes the directory when the script ends, also when it fails or is interrupted (a killed job
  takes the container, and its memory, with it).

Nothing is interpolated into the text of a `run:` step. Naming the keys in one step limits
accidents; it does not keep them from other code in the same job: see
[The image job's trust boundary](#the-image-jobs-trust-boundary).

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

Rotating a key means making the keys again as below and replacing that role's line in the pin file.
`image/release/` has the owner as code owner (`.github/CODEOWNERS`), so a change to a pinned certificate
needs the owner's review.

## Make the release keys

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
   a release key also means enrolling the new certificate on every node and resealing (see
   [Updates and changes](admin/changes.md): an image signed with another key does not boot by itself).

## The image job's trust boundary

Accepted for now, until a signing service that never hands out the keys replaces the secrets (planned
before 1.0, R9):

- On a GitHub-hosted runner, the runner process holds the secrets a job uses from the start of the
  job, not only while the step that names them runs.
- The `image` job runs as root in a privileged container. Any code that runs as root in that job can
  reach the keys, also while they sit on tmpfs: the pinned actions (checkout, upload-artifact) and
  their post steps, `gh`, the maintainer scripts of the packages apt installs from the Debian
  snapshot, mkosi and what it runs, and the maintainer scripts of the image's own packages, which
  mkosi fetches from the Debian mirror without a pin. A privileged container also gives that code
  wide access to the runner machine.
- So the real boundary around the keys is the pinned container image, the signatures of the Debian
  archive (which apt checks, for the snapshot and for the mirror), mkosi, and the pinned actions.
  Naming the keys in one step limits accidents (a key in the wrong log or environment); it does not
  stop a hostile step or package.
- Bash reads start-up variables such as `SHELLOPTS` and `BASH_ENV` (and the loader reads
  `LD_PRELOAD`) before the first line of `build-image.sh` runs. An edited workflow can set them, and
  so can an earlier compromised step of the job, through `$GITHUB_ENV`.
  `scripts/test-release-workflow.sh` refuses, in the workflow file, any environment variable it does
  not expect, at the top level, in a job, in a job's container or in a step (and any `services`),
  but it checks the workflow file only: it cannot see what a step writes to `$GITHUB_ENV`, and a
  pull request or tag that edits the workflow also brings its own copy of the test.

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
     The C and assembly in the CLI's dependencies (AWS-LC through `aws-lc-sys`, the crypto behind
     its TLS, and `ring`, behind its certificates) are compiled with Debian's `musl-gcc` (package
     `musl-tools`, from the same snapshot).
   - `formulas` builds the formula program for the platform extension, in a job of its own: Go's tools
     run neither where the other programs are built nor where anything is signed. It uses the modules in
     `formulas/vendor/` and the exact Go of `formulas/go.mod`, with no cache. There is no release without
     the program. A bad Go tool could still give a bad formula program, or make the release fail. To check
     the program yourself, run `scripts/release/build-formulas.sh DIR` on the tag's commit with that Go: it
     gives the SHA-256 that is in the job's log.
   - `pages` builds the pages of the web interface for the platform extension, in a job of its own too: Node's tools and the packages
     that build them run nowhere else. It uses the exact Node of `web/.nvmrc`, the pnpm whose hash `web/package.json` has and the packages
     that `web/pnpm-lock.yaml` names by their hashes, with no cache. They are fetched at each run, unlike the formula program's modules. There
     is no release without the pages. To check them, run `scripts/release/build-pages.sh DIR` on the tag's commit: it gives the SHA-256
     that is in the job's log.
   - `binaries`, `formulas`, `pages` and `image` each hand on the SHA-256 of their files apart from the files. The
     jobs that take the files check them first, and stop when a file is missing, changed or added: a job of
     the run may be able to replace what another one uploaded ("is not what the job … made" in the log: do
     not release, find out which job did it).

     After "Re-run all jobs" that refusal can have a harmless cause: the job may have taken the first
     attempt's artifact of the same name (not tried). A tag gets no second run, as `v*` tags cannot be moved
     or deleted, so stay in this run: delete `binaries`, `formulas`, `pages` and `image` under "Artifacts" on
     the run's page, then use "Re-run all jobs" again. If the first attempt was refused too, or it is
     refused again with the old artifacts gone, this is not the cause: do not release.
   - `image` waits for your approval (environment `release`). **Approving it is what releases
     signed bits**: the job signs the host image and the platform extension with the release keys
     (pinned certificates, no `--dev`, no ZFS), and uploads the extension as the run artifact
     `image`, which any signed-in GitHub user can download while it is kept (the repository is
     public: its run artifacts are readable by anyone signed in to GitHub). Artifacts are kept 1
     day (`retention-days: 1`, the minimum), so approve within a day of the `binaries`, `formulas` and `pages` jobs, or
     the `image` job cannot fetch their files: then use "Re-run all jobs" on the run.

     The run uses the workflow file and scripts of the tagged commit, the approval screen does not
     show which commit that is, and `preflight` cannot vouch for itself (a changed workflow brings
     its own). Before you approve, on the run's page:
     - it was started by your tag push, by you (event `push`, ref `v<version>`, actor: your
       account);
     - its attempt number is 1, or that of a re-run you just started yourself: a re-run of an
       earlier tag's run asks for approval again and looks the same, with that tag's old workflow
       and code;
     - its commit is that tag's: compare with `git rev-parse v<version>^{commit}`;
     - that commit is on `main`: `git merge-base --is-ancestor v<version> origin/main` after
       `git fetch`;
     - no other run is waiting for the environment `release` (reject any you did not start).
   - `publish` makes a **draft** release titled `Torngat <version> (<name>)`, with the changelog
     section as its text, attaches the files and prints `SHA256SUMS` in its log. One `publish` runs
     at a time per tag (a concurrency group, nothing cancelled): a second run for the same tag waits. Rerunning a
     failed run takes the draft it left, only if this workflow made it and it holds no other file;
     any other draft, or a published release, stops it.
   - Then, in the same job, `actions/attest` (pinned to a full commit SHA) makes one build
     attestation with the files `publish` attached as its subjects: the CLI, the platform
     extension and `SHA256SUMS`, not the host image while it is not attached. It is signed with a
     short-lived Sigstore certificate issued to the run (the job's `id-token: write` and
     `attestations: write` permissions): no stored key. If this step fails, the draft is there
     without attestations: do not publish it; rerun the failed job ("Re-run failed jobs", within
     the day the artifacts are kept), which takes the draft under the rule above and attests
     again. "Re-run all jobs" builds again: the files are replaced and attested again, and the
     first attempt's attestation, if one was made, stays on GitHub for files that were never
     published; so does the attestation of a draft you delete instead of publishing. Those files
     pass `gh attestation verify` for the tag; `gh release verify-asset` refuses them.
4. Read the draft before you publish it. It must hold exactly these files and nothing else:
   `torngat_<version>_x86_64-linux-musl`, `torngat-platform_<version>.raw` and `SHA256SUMS` (and
   `torngat_<version>.raw` only once `ATTACH_HOST_IMAGE` is `yes`), and its `SHA256SUMS` must match
   the checksums printed in the `publish` job's log; the `publish` job must have succeeded,
   attestation step included. Download the draft's files and check each as an operator would
   ([Verify a download](admin/changes.md#verify-a-download), `gh attestation verify`). Then
   publish it. With immutable releases on,
   its files and tag cannot change afterwards: a mistake is a new revision. Once it is
   published, check each file with `gh release verify-asset` (the same section).

The host image is built and signed but not attached (`ATTACH_HOST_IMAGE: "no"` in the workflow):
it has no way to log in yet (no password, autologin or SSH key) until first-boot setup exists.

A pull request that changes the workflow, `image/`, `scripts/release/` or `web/` runs the same checks and
builds as a dry run, with throwaway `--dev` keys, without the environment or the keys, and
publishes nothing.

When `ATTACH_HOST_IMAGE` becomes `yes`, the host image must also join the attestation step's
`subject-path` (and `scripts/test-release-workflow.sh`'s expected list): the step has one pattern
for each attached file and none that matches the host image, so it would not attest it by itself. How an operator checks a download:
[Verify a download](admin/changes.md#verify-a-download).

## GitHub settings for releases

The owner sets these once, in the repository's settings; the workflow relies on them:

- Environment `release`: required reviewer the owner, self-review allowed (the owner approves
  their own tag's run), "Allow administrators to bypass" off; deployment branches and tags:
  selected tags only, the rule `v*`; secrets `RELEASE_SIGNING_KEY` and `RELEASE_PCR_KEY`
  ([Make the release keys](#make-the-release-keys), step 5). No repository or organization secret
  of the same name.
- A tag ruleset on `refs/tags/v*`: only the owner may create them; no update, no deletion, no
  bypass. **Not set yet** (the owner's setting, pending): until it is, the checks in the release
  workflow (`preflight`, the environment's approval) are what stand between a pushed tag and a
  release.
- Actions → General: "Require actions to be pinned to a full-length commit SHA" (**not yet
  required by the setting**; the repository's workflows are pinned, and
  `scripts/test-release-workflow.sh` checks the release workflow); workflow token
  read-only by default. If the allowed actions are limited, `actions/attest` must be allowed (one
  of GitHub's own). Build attestations need no other setting in a public repository.
- Before the first release, OIDC trust: `id-token: write` lets any step of the `publish` job
  request an OIDC token for this repository, the release workflow and the tag, and present it to
  anything that trusts this repository's OIDC identity. Check that no OIDC relying party (the
  code-review service, a cloud account, package-registry trusted publishing) accepts a token from
  this repository's release workflow or `v*` tags. `claude.yml` and `claude-review.yml` hold
  `id-token: write` too, for the code-review action they run; what the service behind it accepts
  from a token of the release workflow has not been checked. `scorecard.yml` holds it too, on
  `main` only, to publish the Scorecard result: also check that no relying party accepts a token
  from this repository's `main` branch without checking the workflow. Also check that the app installed for
  it can do no more on the repository than those reviews need.
- Releases: immutable releases on.
- The ruleset on `main`: today it blocks deletion and force pushes, requires signed commits and
  a pull request (0 approvals), and requires the checks `risk-gate`, `test-integrity`, `check` and
  CodeQL; `deny` is not yet a required check. "Require review from Code Owners" is **not** set
  (`.github/CODEOWNERS` names the owner for the workflow, `scripts/` and `image/release/`, but
  does not make the review a condition of a merge). Intended, not set yet (pending): a repository
  rule that runs the required checks from `main`'s copy of their workflow, so a pull request
  cannot change the gate that checks it. See
  [What the settings enforce today](adlc-harness.md#what-the-settings-enforce-today).
