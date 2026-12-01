# Known-answer vectors (add only)

Public data only: throwaway certificates and public keys, and dummy files signed with their keys.
The private keys were made in a temporary directory by `make.py` and deleted. No real key, host
name or lab address. Files here are only ever added, never edited or deleted: `make.py` makes new
keys each run, so a new vector goes in under a new name.

Made with `python3 -I make.py DIR` (sbsign 0.9.4, OpenSSL 3.5.5); `sbverify` and
`openssl smime -verify` accept each signed file with its signer's certificate.

| File | What |
|------|------|
| `image.crt` | Image signing certificate, RSA 3072 (`CN=hostupdate test image signing`) |
| `dev.crt` | A development one (`OU=development`), RSA 3072 |
| `other.crt` | Another, not development, RSA 3072 |
| `pcr.pem`, `pcr-other.pem` | PCR policy public keys, RSA 2048, as `openssl x509 -pubkey` prints them |
| `rsa-2047.crt`, `rsa-2048.crt`, `rsa-4096.crt`, `rsa-4098.crt` | Certificates at and past the key size limits (openssl makes 4096 bits when asked for 4097) |
| `ec.crt` | A P-256 certificate (key type not supported) |
| `uki.efi` | Minimal PE32+ x86-64 UKI (`.text`, `.osrel` with `IMAGE_VERSION=2026.2.0`, `.cmdline` of `image/mkosi.conf` plus `usrhash=` of `root-hash.txt`, `.pcrpkey` = `pcr.pem`, filler `.initrd` and `.linux`), `sbsign`ed by `image.crt` |
| `uki-unsigned.efi` | The same, unsigned |
| `uki-dev-signer.efi`, `uki-other-signer.efi` | The same, signed by `dev.crt`, `other.crt` |
| `uki-addcert.efi` | Signed by `image.crt` with `other.crt` added (`--addcert`) |
| `uki-test-switch.efi` | Command line with `torngat.test.boot-check=fail` |
| `uki-no-usrhash.efi`, `uki-two-usrhash.efi` | No `usrhash=`; `usrhash=` and `rd.usrhash=` |
| `uki-osrel-version.efi` | `IMAGE_VERSION=2026.1.5` |
| `uki-pcrpkey.efi` | `.pcrpkey` = `pcr-other.pem` |
| `root-hash.txt` | The root hash the UKIs name and the verity signatures sign |
| `verity-sig.json` | Signature partition JSON as `systemd-repart` writes it (no padding: tests add the NULs to 16 KiB), signed by `image.crt` with `openssl smime -noattr` (as repart, `PKCS7_NOATTR`) |
| `verity-sig-nocert.json` | The same without the certificate in the signature (`-nocerts`) |
| `verity-sig-attrs.json` | Signed with `openssl cms` (signed attributes) |
| `verity-sig-dev.json`, `verity-sig-other.json` | Signed by `dev.crt`, `other.crt` |
| `verity-sig-other-hash.json` | Another root hash, signed by `image.crt` |
