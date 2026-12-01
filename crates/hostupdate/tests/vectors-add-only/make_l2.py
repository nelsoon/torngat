#!/usr/bin/python3
"""Makes the `l2-` vectors: a UKI shaped like the ones the image build writes (measured on a real
one and on the systemd stub), with a `.reloc` section and a base relocation directory, and the
verity signature for it. New throwaway keys, deleted at the end. Only adds files, under the `l2-`
prefix; uses make.py and make_l1.py unchanged. Run once by hand (not by CI):

    python3 -I make_l2.py OUTDIR

What is shaped like the real file: the sections in the real order (.text .rodata .data .sbat
.sdmagic .reloc .osrel .cmdline .uname .splash .pcrpkey .linux .initrd .ucode .pcrsig),
contiguous from SizeOfHeaders 0x600, FileAlignment 0x200, SectionAlignment 0x1000, no symbols,
the certificate table right after the last section and ending the file, DllCharacteristics 0x160,
a non-zero checksum; data directory 5 is the `.reloc` section (0x88 bytes: one block of page RVA
`.rodata`, 64 entries, 63 DIR64 and one ABSOLUTE padding entry, every fixup in `.rodata`).
"""

import base64
import hashlib
import json
import pathlib
import struct
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True  # python3 -I ignores PYTHONDONTWRITEBYTECODE
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import make  # noqa: E402
import make_l1  # noqa: E402

FA, SA = 0x200, 0x1000
HEADERS = 0x600


def pe2(sections, checksum=0x00C0FFEE):
    """Like make.pe, with SizeOfHeaders 0x600, DllCharacteristics 0x160, a checksum, and the base
    relocation directory pointing at the `.reloc` section. `sections` are (name, data, chars);
    the data of `.reloc` is a function of the address of `.rodata`."""
    pe_off = 0x80
    n = len(sections)
    assert pe_off + 4 + 20 + 240 + 40 * n <= HEADERS
    table, body = b"", b""
    ptr, va = HEADERS, make.align(HEADERS, SA)
    entry, addrs, reloc = va, {}, None
    for name, data, chars in sections:
        addrs[name] = va
        if callable(data):
            data = data(addrs)
        if name == ".reloc":
            reloc = (va, len(data))
        raw = make.align(len(data), FA)
        table += struct.pack("<8sIIIIIIHHI", name.encode(), len(data), va, raw, ptr, 0, 0, 0, 0, chars)
        body += data + b"\0" * (raw - len(data))
        ptr += raw
        va = make.align(va + len(data), SA)
    dos = b"MZ" + b"\0" * 0x3A + struct.pack("<I", pe_off)
    dos += b"\0" * (pe_off - len(dos))
    coff = struct.pack("<HHIIIHH", 0x8664, n, 0, 0, 0, 240, 0x0022)
    opt = bytearray(struct.pack(
        "<HBBIIIIIQIIHHHHHHIIIIHHQQQQII",
        0x20B, 0, 0, 0, 0, 0, entry, entry, 0, SA, FA,
        0, 0, 0, 0, 0, 0, 0, va, HEADERS, checksum, 10, 0x160, 0, 0, 0, 0, 0, 16,
    ))
    opt += b"\0" * (16 * 8)
    opt[112 + 8 * 5:112 + 8 * 5 + 8] = struct.pack("<II", *reloc)
    head = dos + b"PE\0\0" + coff + bytes(opt) + table
    return head + b"\0" * (HEADERS - len(head)) + body


def reloc_block(addrs):
    """One block for the page of .rodata: 63 DIR64 fixups, and an ABSOLUTE entry as padding."""
    entries = [(10 << 12) | (8 * i) for i in range(63)] + [0]
    block = struct.pack("<II", addrs[".rodata"], 8 + 2 * len(entries))
    return block + b"".join(struct.pack("<H", e) for e in entries)


def uki(cmdline, version, pcrpkey):
    code, data, ro = 0x60000020, 0x40000040, 0x40000040
    return pe2([
        (".text", b"\x31\xc0\xc3", code),
        (".rodata", bytes(range(256)) * 16, ro),
        (".data", b"\1" * 0x200, 0xC0000040),
        (".sbat", b"sbat,1,SBAT Version,sbat,1,https://example.invalid/SBAT.md\n", data),
        (".sdmagic", b"#### LoaderInfo: systemd-stub 257 ####", data),
        (".reloc", reloc_block, 0x42000040),
        (".osrel", make_l1.osrel(version), data),
        (".cmdline", cmdline.encode(), data),
        (".uname", b"6.12.0", data),
        (".splash", bytes(range(64)), data),
        (".pcrpkey", pcrpkey, data),
        (".linux", bytes(range(255, -1, -1)) * 4, data),
        (".initrd", bytes(range(256)) * 2, data),
        (".ucode", b"\2" * 0x100, data),
        (".pcrsig", b'{"sha256":[]}', data),
    ])


def run(*args, **kw):
    subprocess.run(args, check=True, **kw)


def main(out):
    out = pathlib.Path(out)
    pcr = (out / "pcr.pem").read_bytes()
    with tempfile.TemporaryDirectory() as t:
        t = pathlib.Path(t)
        key, crt = t / "image.key", out / "l2-image.crt"
        run("openssl", "req", "-new", "-x509", "-newkey", "rsa:3072", "-nodes", "-sha256",
            "-days", "3650", "-subj", "/CN=hostupdate test l2 image signing",
            "-keyout", key, "-out", crt, stderr=subprocess.DEVNULL)
        body = t / "uki.unsigned"
        body.write_bytes(uki(f"{make.CMDLINE} usrhash={make.ROOT_HASH}", make.VERSION, pcr))
        (out / "l2-uki-unsigned.efi").write_bytes(body.read_bytes())
        run("sbsign", "--key", key, "--cert", crt, "--output", out / "l2-uki.efi", body,
            stderr=subprocess.DEVNULL)
        content, sig = t / "roothash", t / "sig"
        content.write_text(make.ROOT_HASH)
        run("openssl", "smime", "-sign", "-binary", "-md", "sha256", "-in", content,
            "-signer", crt, "-inkey", key, "-outform", "DER", "-out", sig, "-noattr")
        der = subprocess.run(["openssl", "x509", "-in", crt, "-outform", "DER"], check=True,
                             capture_output=True).stdout
        (out / "l2-verity-sig.json").write_text(json.dumps({
            "rootHash": make.ROOT_HASH,
            "certificateFingerprint": hashlib.sha256(der).hexdigest(),
            "signature": base64.b64encode(sig.read_bytes()).decode(),
        }, separators=(",", ":")))


if __name__ == "__main__":
    main(sys.argv[1])
