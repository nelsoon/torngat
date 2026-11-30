# Releasing Torngat

For the maintainers of the project, in practice its owner: how the release signing keys are made, kept and
changed. Administrators who run a cluster do not need this page: what a node trusts is in
[Updates and changes](admin/changes.md#release-signing-keys).

## Release signing keys

Release images are signed with the image signing key and the PCR policy key of the release; development
(`--dev`) images with keys of their own, which never sign a release (see
[Signing keys](../image/README.md#signing-keys)).

For now both release keys are secrets of a GitHub environment that only the release workflow can use:
it is to run on protected version tags, and each run waits for the owner's approval. The owner holds
the keys. Before 1.0 this is to be replaced by a key service that signs but never hands out the key.

The release workflow (#98) does not exist yet. It must:

- receive each secret in an environment value of the one step that needs it (that step does hold the
  key in its environment);
- in that step, write it to a file in a private directory (mode 700) made there, and pass only the
  directory's path on, as `image/build.sh --keys DIR`: never the key in an argument or in the
  environment of another step;
- remove the directory afterwards;
- never interpolate `${{ secrets.* }}` into the text of a `run:` step.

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
