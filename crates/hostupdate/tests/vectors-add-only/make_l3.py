#!/usr/bin/python3
"""Makes the `l3-` vectors: the `l2-` UKI (make_l2.py's builder, unchanged) signed so that the
certificate table entry is shaped as it is on a real image: the signature's DER length plus the
8-byte WIN_CERTIFICATE header is 1 more than a multiple of 8, and the 7 bytes of zero padding to
the next multiple of 8 are counted INSIDE the entry's dwLength (the entry ends the file).

The sbsign used here counts no padding in dwLength (it writes the padding after the entry), unlike
the one that signed a real image. So the file is made by sbsign and then its dwLength is set to
the table's size. That changes no signed byte (Authenticode excludes the certificate table and
the security directory entry), so the signature is sbsign's own and still verifies.

A new throwaway key is made until the DER length has the wanted remainder (the random serial
number changes it by one byte now and then); it is deleted at the end. Only adds files, under the
`l3-` prefix; uses make.py and make_l2.py unchanged. Run once by hand (not by CI):

    python3 -I make_l3.py OUTDIR      # OUTDIR holds pcr.pem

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
import make_l2  # noqa: E402

PAD = 7  # zero bytes of padding inside dwLength


def run(*args, **kw):
    subprocess.run(args, check=True, **kw)


def pad_inside(path):
    """Sets dwLength of the file's only certificate table entry to the table's size; returns the
    padding that this counts in it (the DER's length is read, to be sure of it)."""
    d = bytearray(path.read_bytes())
    pe = struct.unpack_from("<I", d, 0x3C)[0]
    at, size = struct.unpack_from("<II", d, pe + 24 + 112 + 8 * 4)
    assert at + size == len(d)
    (length,) = struct.unpack_from("<I", d, at)
    assert length <= size and size - length < 8
    der = d[at + 8:at + length]
    assert der[0] == 0x30 and der[1] == 0x82
    assert 4 + struct.unpack(">H", der[2:4])[0] == len(der), "dwLength was not exact"
    assert all(b == 0 for b in d[at + length:])
    struct.pack_into("<I", d, at, size)
    path.write_bytes(d)
    return size - length


def main(out):
    out = pathlib.Path(out)
    pcr = (out / "pcr.pem").read_bytes()
    with tempfile.TemporaryDirectory() as t:
        t = pathlib.Path(t)
        key, crt = t / "image.key", out / "l3-image.crt"
        body = t / "uki.unsigned"
        body.write_bytes(make_l2.uki(f"{make.CMDLINE} usrhash={make.ROOT_HASH}", make.VERSION, pcr))
        for _ in range(64):
            run("openssl", "req", "-new", "-x509", "-newkey", "rsa:3072", "-nodes", "-sha256",
                "-days", "3650", "-subj", "/CN=hostupdate test l3 images signing",
                "-keyout", key, "-out", crt, stderr=subprocess.DEVNULL)
            run("sbsign", "--key", key, "--cert", crt, "--output", out / "l3-uki.efi", body,
                stderr=subprocess.DEVNULL)
            # sbsign pads outside dwLength: the padding is what makes the table 8-aligned.
            if pad_inside(out / "l3-uki.efi") == PAD:
                break
        else:
            raise SystemExit("no key gave the wanted padding")
        run("sbverify", "--cert", crt, out / "l3-uki.efi", stdout=subprocess.DEVNULL)
        content, sig = t / "roothash", t / "sig"
        content.write_text(make.ROOT_HASH)
        run("openssl", "smime", "-sign", "-binary", "-md", "sha256", "-in", content,
            "-signer", crt, "-inkey", key, "-outform", "DER", "-out", sig, "-noattr")
        der = subprocess.run(["openssl", "x509", "-in", crt, "-outform", "DER"], check=True,
                             capture_output=True).stdout
        (out / "l3-verity-sig.json").write_text(json.dumps({
            "rootHash": make.ROOT_HASH,
            "certificateFingerprint": hashlib.sha256(der).hexdigest(),
            "signature": base64.b64encode(sig.read_bytes()).decode(),
        }, separators=(",", ":")))


if __name__ == "__main__":
    main(sys.argv[1])
