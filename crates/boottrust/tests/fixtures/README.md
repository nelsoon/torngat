# Fixtures

Public data only: virtual firmware, throwaway development keys. No private key, sealed blob,
host name or lab address. Known-answer vectors are only ever added.

| File | What | From |
|------|------|------|
| `eventlog-sealed.bin` | TCG2 log of a sealed dev node (OVMF with Microsoft vars, our dev key in PK/KEK/db). PCR 7 `78B692CB…` | issue #116 spike, `eventlog.sealed.bin` |
| `eventlog-e2-a.bin` | After certificate B was appended to db. PCR 7 `C77787D9…` | spike exp2a, `log.a.bin` |
| `eventlog-e2-b1.bin` | Same lists; loader signed by A, UKI by B (two authority events). PCR 7 `2115E1D6…` | spike exp2b, `log.b1.bin` |
| `eventlog-e3-x509.bin` | From state b3 (loader and UKI by B), A appended to dbx as X.509. PCR 7 `42652E13…` | spike exp3, `log.x509.bin` |
| `eventlog-e4-pk.bin` | Separate throwaway PK and KEK; after a KEK append and a PK replacement. PCR 7 `1FD42602…` | spike exp4, `log.pk.bin` |
| `luks-tokens.json` | The `tokens` of a LUKS2 header (throwaway image file), `tpm2-blob` and `tpm2_srk` removed: tokens 0–2 sealed by `systemd-cryptenroll` 259 (swtpm) to `pcr-a`/`pcr-b` and literal PCR 7 values `78B692CB…`, `C77787D9…`, `2115E1D6…`; token 3 to PCR 7 only; token 4 a recovery key | made for this crate |
| `pcr-a.pub.der`, `pcr-b.pub.der` | Throwaway RSA 2048 PCR policy public keys (DER SubjectPublicKeyInfo); the private keys were not kept | made for this crate |
| `signed.efi` | A minimal EFI application, signed with `sbsign` by a throwaway certificate | made for this crate |
| `signed-pe32.efi` | The same, built for ia32 (PE32, optional header magic 0x10B) | made for this crate |
| `signed-extra-cert.efi` | `signed.efi`'s image signed again from unsigned, with `extra.der` added to the signature (`sbsign --addcert`) | made for this crate |
| `signed-twice.efi` | `signed.efi` with a second signature by `extra.der`'s key (two certificate table entries) | made for this crate |
| `extra.der` | A second throwaway certificate (`OU=development, CN=boottrust test extra certificate`) | made for this crate |
| `signer.der` | That certificate (`OU=development, CN=boottrust test image signer`) | made for this crate |

The logs contain the OVMF version, the vendor certificates of the virtual firmware's variable
store (Microsoft, Debian), the spike's development certificates, boot entries with QEMU's default
MAC address, the ESP paths of the loader and UKI, the image's GPT header, and UKI section names.
