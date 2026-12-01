# `l2-` vectors (a UKI with base relocations)

A UKI shaped like the ones the image build writes, measured on a real one and on the systemd
stub: the sections `.text .rodata .data .sbat .sdmagic .reloc .osrel .cmdline .uname .splash
.pcrpkey .linux .initrd .ucode .pcrsig` in that order, contiguous from SizeOfHeaders 0x600
(FileAlignment 0x200, SectionAlignment 0x1000), no symbols, the certificate table right after the
last section and ending the file, DllCharacteristics 0x160, a non-zero checksum, and data
directory 5 pointing at the `.reloc` section (0x88 bytes: one block for the page of `.rodata`, 64
entries, 63 DIR64 and one ABSOLUTE padding entry; every fixup is in `.rodata`). The contents are
small fillers except the sections the checks read (`.osrel` with `IMAGE_VERSION=2026.2.0` and
`TORNGAT_LAYOUT=1`, `.cmdline`, `.pcrpkey`).

Made with `python3 -I make_l2.py DIR` (uses `make.py` and `make_l1.py` unchanged; a new throwaway
key, deleted at the end; sbsign and OpenSSL as for the older vectors; `sbverify` accepts the UKI).

| File | What |
|------|------|
| `l2-image.crt` | The signing certificate (RSA 3072, `CN=hostupdate test l2 image signing`) |
| `l2-uki.efi`, `l2-uki-unsigned.efi` | The UKI, signed by `l2-image.crt`; unsigned |
| `l2-verity-sig.json` | The root hash's signature partition JSON, signed by `l2-image.crt` |
