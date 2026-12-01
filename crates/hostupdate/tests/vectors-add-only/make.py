#!/usr/bin/python3
"""Makes the signed test files in this directory with sbsign and openssl, from throwaway keys that
are deleted at the end. Run once by hand (not by CI); the files it wrote are committed. This
directory is add-only: running it again makes new keys and signatures, so write new files under
new names instead of replacing existing ones.

    python3 -I make.py OUTDIR

The UKIs are minimal PE32+ (x86-64) EFI applications laid out as ukify lays out a UKI: sections
contiguous in the file from SizeOfHeaders, each at a 4 KiB-aligned address, VirtualSize the data's
length, SizeOfRawData that length rounded up to 512. Only the sections the checks read have
real-looking content; .linux and .initrd are filler.
"""

import hashlib
import json
import pathlib
import struct
import subprocess
import sys
import tempfile
import base64

FA, SA = 0x200, 0x1000
VERSION = "2026.2.0"
# A fixed "root hash" of /usr: what the UKI's usrhash= names and the signature partition signs.
ROOT_HASH = hashlib.sha256(b"hostupdate test usr").hexdigest()
OTHER_ROOT_HASH = hashlib.sha256(b"hostupdate test other usr").hexdigest()
CMDLINE = (
    "root=/dev/mapper/root rootfstype=ext4 rw mount.usr=/dev/mapper/usr mount.usrfstype=erofs "
    "mount.usrflags=ro systemd.gpt_auto=no rd.fstab=no noresume hid.ignore_special_drivers=1 "
    "intel_iommu=on systemd.import_credentials=no console=ttyS0 console=tty0 "
    "systemd.journald.forward_to_console=0 systemd.firstboot=no panic=30"
)


def osrel(version):
    return f"""NAME="Torngat"
PRETTY_NAME="Torngat {version} unnamed (Debian 13)"
ID=debian
VERSION_ID="13"
VERSION="13 (trixie)"
VERSION_CODENAME=trixie
TORNGAT_RELEASE_NAME="unnamed"
VARIANT="Host"
VARIANT_ID=torngat-host
HOME_URL="https://github.com/nelsoon/torngat"
IMAGE_ID=torngat
IMAGE_VERSION={version}
""".encode()


def align(n, a):
    return (n + a - 1) // a * a


def pe(sections):
    """A PE32+ image with these (name, data, characteristics) sections."""
    pe_off = 0x80
    n = len(sections)
    headers = align(pe_off + 4 + 20 + 240 + 40 * n, FA)
    table, body = b"", b""
    ptr, va = headers, align(headers, SA)
    entry = va
    for name, data, chars in sections:
        raw = align(len(data), FA)
        table += struct.pack(
            "<8sIIIIIIHHI", name.encode(), len(data), va, raw, ptr, 0, 0, 0, 0, chars
        )
        body += data + b"\0" * (raw - len(data))
        ptr += raw
        va = align(va + len(data), SA)
    dos = b"MZ" + b"\0" * 0x3A + struct.pack("<I", pe_off)
    dos += b"\0" * (pe_off - len(dos))
    coff = struct.pack("<HHIIIHH", 0x8664, n, 0, 0, 0, 240, 0x0022)
    opt = struct.pack(
        "<HBBIIIIIQIIHHHHHHIIIIHHQQQQII",
        0x20B, 0, 0, 0, 0, 0, entry, entry, 0, SA, FA,
        0, 0, 0, 0, 0, 0, 0, va, headers, 0, 10, 0, 0, 0, 0, 0, 0, 16,
    )
    opt += b"\0" * (16 * 8)
    head = dos + b"PE\0\0" + coff + opt + table
    return head + b"\0" * (headers - len(head)) + body


def uki(cmdline, version, pcrpkey):
    code, data = 0x60000020, 0x40000040
    return pe([
        (".text", b"\x31\xc0\xc3", code),  # xor eax, eax; ret: EFI_SUCCESS
        (".osrel", osrel(version), data),
        (".cmdline", cmdline.encode(), data),
        (".pcrpkey", pcrpkey, data),
        (".initrd", bytes(range(256)) * 2, data),
        (".linux", bytes(range(255, -1, -1)) * 4, data),
    ])


def run(*args, **kw):
    subprocess.run(args, check=True, **kw)


def main(out):
    out = pathlib.Path(out)
    with tempfile.TemporaryDirectory() as t:
        t = pathlib.Path(t)

        def pair(name, bits, subject):
            run("openssl", "req", "-new", "-x509", "-newkey", f"rsa:{bits}", "-nodes", "-sha256",
                "-days", "3650", "-subj", subject, "-keyout", t / f"{name}.key",
                "-out", out / f"{name}.crt", stderr=subprocess.DEVNULL)
            return t / f"{name}.key", out / f"{name}.crt"

        # As image/build.sh makes them: RSA 3072 for image signing, RSA 2048 for the PCR policy.
        image = pair("image", 3072, "/CN=hostupdate test image signing")
        dev = pair("dev", 3072, "/OU=development/CN=hostupdate test development image signing")
        other = pair("other", 3072, "/CN=hostupdate test other image signing")
        for name in ("pcr", "pcr-other"):
            key, crt = pair(name, 2048, f"/CN=hostupdate test {name} policy")
            pub = subprocess.run(["openssl", "x509", "-in", crt, "-noout", "-pubkey"], check=True,
                                 capture_output=True).stdout
            (out / f"{name}.pem").write_bytes(pub)
            crt.unlink()
        # Certificates at and just past the key size limits (2048 to 4096 bits), and one with an
        # EC key: their keys are not used.
        for bits in (2047, 2048, 4096, 4098):  # openssl makes 4096 bits when asked for 4097
            pair(f"rsa-{bits}", bits, f"/CN=hostupdate test RSA {bits}")
        run("openssl", "req", "-new", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
            "-nodes", "-sha256", "-days", "3650", "-subj", "/CN=hostupdate test EC",
            "-keyout", t / "ec.key", "-out", out / "ec.crt", stderr=subprocess.DEVNULL)
        pcr = (out / "pcr.pem").read_bytes()
        pcr_other = (out / "pcr-other.pem").read_bytes()

        def sign(name, body, signer, *extra):
            unsigned = t / f"{name}.unsigned"
            unsigned.write_bytes(body)
            run("sbsign", "--key", signer[0], "--cert", signer[1], *extra,
                "--output", out / f"{name}.efi", unsigned, stderr=subprocess.DEVNULL)

        good = uki(f"{CMDLINE} usrhash={ROOT_HASH}", VERSION, pcr)
        (out / "uki-unsigned.efi").write_bytes(good)
        sign("uki", good, image)
        sign("uki-dev-signer", good, dev)
        sign("uki-other-signer", good, other)
        sign("uki-addcert", good, image, "--addcert", other[1])
        sign("uki-test-switch",
             uki(f"{CMDLINE} usrhash={ROOT_HASH} torngat.test.boot-check=fail", VERSION, pcr), image)
        sign("uki-no-usrhash", uki(CMDLINE, VERSION, pcr), image)
        sign("uki-two-usrhash",
             uki(f"{CMDLINE} usrhash={ROOT_HASH} rd.usrhash={ROOT_HASH}", VERSION, pcr), image)
        sign("uki-osrel-version", uki(f"{CMDLINE} usrhash={ROOT_HASH}", "2026.1.5", pcr), image)
        sign("uki-pcrpkey", uki(f"{CMDLINE} usrhash={ROOT_HASH}", VERSION, pcr_other), image)

        def verity(name, root_hash, signer, tool, *extra):
            content = t / "roothash"
            content.write_text(root_hash)  # the hex string, no newline: what dm-verity verifies
            sig = t / "sig"
            run("openssl", tool, "-sign", "-binary", "-md", "sha256", "-in", content,
                "-signer", signer[1], "-inkey", signer[0], "-outform", "DER", "-out", sig, *extra)
            der = subprocess.run(["openssl", "x509", "-in", signer[1], "-outform", "DER"],
                                 check=True, capture_output=True).stdout
            # The JSON systemd-repart writes into the signature partition (no spaces, this key
            # order); the partition is that, then NULs up to its size.
            text = json.dumps({
                "rootHash": root_hash,
                "certificateFingerprint": hashlib.sha256(der).hexdigest(),
                "signature": base64.b64encode(sig.read_bytes()).decode(),
            }, separators=(",", ":"))
            (out / f"{name}.json").write_text(text)

        # PKCS7_NOATTR, as systemd-repart signs (no signed attributes).
        verity("verity-sig", ROOT_HASH, image, "smime", "-noattr")
        verity("verity-sig-nocert", ROOT_HASH, image, "smime", "-noattr", "-nocerts")
        # With signed attributes (content type, signing time, message digest, S/MIME capabilities).
        verity("verity-sig-attrs", ROOT_HASH, image, "cms")
        verity("verity-sig-dev", ROOT_HASH, dev, "smime", "-noattr")
        verity("verity-sig-other", ROOT_HASH, other, "smime", "-noattr")
        verity("verity-sig-other-hash", OTHER_ROOT_HASH, image, "smime", "-noattr")
        (out / "root-hash.txt").write_text(ROOT_HASH + "\n")


if __name__ == "__main__":
    main(sys.argv[1])
