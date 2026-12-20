# Changelog

What changed in each release of Torngat, newest first, and how to upgrade to it. Versions are
`year.release.revision` ([which version runs](docs/admin/changes.md#which-version-runs)).

Each release has a section `## <version>`, and in it a `### Upgrade` subsection that says how to
go from the previous release to this one; the release workflow refuses a version without both and
uses the section as the release notes ([cutting a release](docs/RELEASING.md#cut-a-release)).

## 2026.1.0

The first release. Torngat is pre-alpha: try it on machines you can erase, not for work that
matters.

- Virtual machines on one node, with disks, images, networks and a console, through the API and
  the `torngat` command-line tool.
- An immutable, signed host image for the nodes, with the platform as a separate signed extension
  that can be updated without a new image.
- Disk encryption sealed to the node's TPM and Secure Boot, with a recovery key.
- Room for two copies of the host's operating system (the system disk needs 16 GiB at least), and
  a new version that does not come up healthy falls back to the previous one by itself. Installing
  a new version in place is not there yet.
- `torngat node list` shows the operating system and platform versions each node runs, and a new
  version that was tried and not kept (`FAILED <version>`); `torngat node get` shows the details
  ([a node's host image and last update](docs/admin/changes.md#a-nodes-host-image-and-last-update)).
- A node merges only a platform extension signed with its own image's key, not one signed by any
  other certificate its firmware trusts, at boot as when installing one.
- More controllers, a first step: the role `controller` on another node makes it a controller member that holds a
  copy of the store and, after it proved what it booted, the keys a leader needs; it does not vote yet
  ([more controllers](docs/admin/nodes.md#more-controllers)).
- The cluster keeps a level, the release every controller runs, which the leader raises once all
  of them run it and never lowers; `torngat level show|hold|unhold`
  ([the cluster level](docs/admin/changes.md#the-cluster-level)).
- A controller lost for good: `torngat member forget <node>` ends the wait for its membership, and `torngat node
  delete` then works if nothing else holds the node ([a controller that is lost for good](docs/admin/nodes.md#a-controller-that-is-lost-for-good)).
- Every part reports the same version and release name (`torngat --version`, `torngatd --version`,
  the API, the image).
- Downloads: the `torngat` command-line tool for x86_64 Linux and the platform extension, with
  their SHA-256 checksums and build attestations that tie each file to the project's release
  workflow ([verify a download](docs/admin/changes.md#verify-a-download)). The host image is not
  among them yet: it has no way to log in until first-boot setup exists. Build a lab image from
  source meanwhile ([image/README.md](image/README.md)).
- A node busy starting, stopping or formatting keeps reading what its controller sends: changes
  that come meanwhile are taken in at once and acted on together in the next pass, and a busy node
  is no longer taken for stalled and sent a new comparison. Its storage takes each volume on the
  controller's newest word, so a deletion withdrawn meanwhile is not carried out
  ([a busy node keeps up with its controller](docs/admin/changes.md#a-busy-node-keeps-up-with-its-controller)).

### Upgrade

There is no upgrade path to this release. Machines that run an earlier, development build must be
installed again from scratch: back up anything you want to keep, then write the new image, which
erases the disk.
