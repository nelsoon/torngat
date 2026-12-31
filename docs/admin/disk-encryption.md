# Secure Boot, TPM and the recovery key

The root file system holds the node's identity and, on a controller, the cluster's store and CA key.
It is encrypted (LUKS2).

## What unlocks it

The TPM, by itself, if all of this holds:

- Secure Boot is in the state it had at sealing: on, with the same keys (PCR 7);
- the kernel, initrd and command line are a file with a policy we signed, and it is still in its initrd
  (PCR 11);
- nothing was added to the command line, nor credentials or extensions (PCR 12, 13);
- no root was opened yet (PCR 15).

Otherwise the console asks for the recovery key. While a new version of the host is being tried, it does
not ask: the node restarts into the previous version instead ([changes](changes.md#two-copies-of-the-operating-system)).
When you did not expect the prompt, find out why before you type the key: the system asking may have
been started with a command line or files on the boot partition that someone else put there, and could
keep the key.

## What it protects

| Situation | Protected |
|---|---|
| Disk stolen or returned to its vendor | yes |
| Disk in another machine, or another system booted on this one | yes |
| Kernel command line or initrd changed | yes |
| Whole server stolen | no: it boots by itself |
| Someone boots an old, vulnerable image signed with our key | no rollback protection yet |
| Data on the disk modified by someone who has it | not detected |
| Anything before `torngat-seal-root` | no: keep the machine in trusted hands |

## The node's identity key

The key a node proves itself with is made inside its TPM and never leaves it. On disk there is only a blob
(`/var/lib/torngat/identity/node.tpmkey`) that only that TPM can load. It is not tied to what the machine
booted: what keeps the blob from being copied and used from another system on the same machine is the
encrypted root, and only once the root is sealed. On a node whose root is not sealed (provisional, or made
without a TPM), or a machine that does not run the platform image, anyone with the machine can use its key.

While the cluster requires TPMs, the controller refuses to let such a node join:

- `join refused: this cluster requires TPMs, and the node's root file system is not sealed to its TPM yet: run
  torngat-seal-root on the node, then join again`
- `join refused: this cluster requires TPMs, and the node's root file system has its key on the boot partition,
  as it was made without a TPM: reinstall the node with its TPM turned on`

The join token is not used up, and the refused attempt leaves no key on the node: `torngatd join` saves the node
key's file only once the controller has accepted to begin the join, before the key is enrolled, so while the cluster
requires TPMs no key is written to a disk that is not sealed. The attestation key's file is written at the same
point, and only when the node gives a boot attestation. After you seal the root, join again with the same token; nothing
else to do. If `identity/node.tpmkey` is already there, whatever wrote it, `torngatd join` uses that key again and
does not make a new one; a refusal never deletes it.
`--allow-unsealed-root` does not change this. Only these two cases are refused.
The check relies on what the node says about itself: a machine that does not run the platform image, a node of the
previous release, or a node someone modified reports no unsealed root, and is not refused. It catches a mistake, not a
machine prepared to lie. Nodes that joined before keep working.

## Recovery key

- Shown once by `torngat-seal-root`. Store it offline or in a password manager, with the node's name.
- On a terminal it asks for the last 8 letters, to make sure you have them. If you mistyped, run it again:
  it makes a new key.
- Lost, with a TPM that still unlocks: reinstall the node at a moment you choose.
- Lost, with a TPM that refuses: the node's data is gone. Reinstall.

## Resealing

After typing the recovery key at boot:

1. Find out why the TPM refused (see [changes](changes.md)). With no explanation, do not go on: treat the
   machine as tampered with.
2. Accept the new state:

   ```sh
   torngat-seal-root --reseal
   ```

3. Reboot to check.

## Without a TPM

Make sure first that the TPM is not just turned off in the firmware. If there is none when the root is created,
its key is a file on the boot partition, `torngat/root.key`:

- The node boots by itself, and **anyone with the disk can read it**, including the node's identity and, on
  a controller, everything.
- It must be accepted: `torngatd init --tpm optional --allow-unsealed-root --peer-address <address> --admin-key
  <fingerprint>` (first node), or on a cluster that allows nodes without a TPM, `torngatd join --tpm off
  --allow-unsealed-root`. The node shows the trait `disk-not-protected` in the API.
- The file is the **only** key and there is no recovery key. Back it up; without it the node's data is gone. On
  the node it is `/efi/torngat/root.key`.
- Adding or turning on a TPM later locks the node. Turn it off again, or reinstall to use it.
- `torngat-enroll-secure-boot` is still useful, but `torngat-seal-root` refuses.

A node that was sealed never falls back to this: with its TPM off or broken it asks for the recovery key (while
a new version is being tried, it restarts into the previous one instead: [changes](changes.md#two-copies-of-the-operating-system)).
