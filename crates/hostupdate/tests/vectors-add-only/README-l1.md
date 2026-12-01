# `l1-` vectors (added with the layout statement)

The UKI's signed `.osrel` states the disk layout it needs (`TORNGAT_LAYOUT=1`), which the older
UKIs of `README.md` lack (so `uki.efi` and the files signed like it are refused with `OsrelNoLayout`). Made
with `python3 -I make_l1.py DIR` (`make_l1.py` uses `make.py`'s builders; new throwaway keys, deleted
at the end; same tools). Same files as in `README.md` under an `l1-` prefix, signed by `l1-image.crt`,
`l1-dev.crt` and `l1-other.crt` (RSA 3072, same subjects as `image.crt` and the others with
`l1` in the common name), each with the layout line, and same `.pcrpkey`, root hash and
command lines:

| File | What |
|------|------|
| `l1-image.crt`, `l1-dev.crt`, `l1-other.crt` | The signing certificates (`l1-dev.crt` has `OU=development`) |
| `l1-uki.efi`, `l1-uki-unsigned.efi`, `l1-uki-dev-signer.efi`, `l1-uki-other-signer.efi`, `l1-uki-addcert.efi`, `l1-uki-test-switch.efi`, `l1-uki-no-usrhash.efi`, `l1-uki-two-usrhash.efi`, `l1-uki-osrel-version.efi`, `l1-uki-pcrpkey.efi` | As the files of the same name without the prefix, with the layout line |
| `l1-uki-dev-test-switch.efi` | Signed by `l1-dev.crt`, command line with `torngat.test.boot-check=fail` |
| `l1-uki-layout-2.efi`, `l1-uki-layout-quoted.efi`, `l1-uki-layout-twice.efi` | `TORNGAT_LAYOUT=2`; `TORNGAT_LAYOUT="1"`; the line twice |
| `l1-verity-sig*.json` | As `verity-sig*.json` of `README.md`, signed by the `l1-` certificates |

- `l1-uki-v3.efi`, `l1-other-root-hash.txt`: `IMAGE_VERSION=2026.3.0` naming the other root hash (`l1-verity-sig-other-hash.json` signs it), signed by `l1-image.crt`; for two updates in a row.
