#!/usr/bin/python3
"""Makes the `l1-` vectors: the same files as make.py's UKIs and verity signatures, but with the
`TORNGAT_LAYOUT=1` line in the UKI's `.osrel` (the layout statement the update check reads), signed
by new throwaway keys that are deleted at the end (the keys of the older vectors are gone). Only
adds files, under the `l1-` prefix; it uses make.py's PE and UKI builders unchanged. Run once by
hand (not by CI); the files it wrote are committed.

    python3 -I make_l1.py OUTDIR

Needs make.py in the same directory (python3 -I does not add the current directory: this script
adds its own).
"""

import base64
import hashlib
import json
import pathlib
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True  # python3 -I ignores PYTHONDONTWRITEBYTECODE
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import make  # noqa: E402  (the older script: its builders and constants)

BASE_OSREL = make.osrel  # make.py's os-release, before it is swapped out below
ROOT_HASH, OTHER_ROOT_HASH = make.ROOT_HASH, make.OTHER_ROOT_HASH
CMDLINE, VERSION = make.CMDLINE, make.VERSION


def osrel(version, layout_lines=("TORNGAT_LAYOUT=1",)):
    """make.py's os-release, with these layout lines after IMAGE_VERSION."""
    return BASE_OSREL(version) + "".join(f"{l}\n" for l in layout_lines).encode()


def uki(cmdline, version, pcrpkey, layout_lines=("TORNGAT_LAYOUT=1",)):
    # make.uki calls make.osrel by its global name: swap it for the call.
    make.osrel = lambda v: osrel(v, layout_lines)
    try:
        return make.uki(cmdline, version, pcrpkey)
    finally:
        make.osrel = BASE_OSREL


def run(*args, **kw):
    subprocess.run(args, check=True, **kw)


def main(out):
    out = pathlib.Path(out)
    pcr = (out / "pcr.pem").read_bytes()  # public keys of the older vectors
    pcr_other = (out / "pcr-other.pem").read_bytes()
    with tempfile.TemporaryDirectory() as t:
        t = pathlib.Path(t)

        def pair(name, subject):
            run("openssl", "req", "-new", "-x509", "-newkey", "rsa:3072", "-nodes", "-sha256",
                "-days", "3650", "-subj", subject, "-keyout", t / f"{name}.key",
                "-out", out / f"l1-{name}.crt", stderr=subprocess.DEVNULL)
            return t / f"{name}.key", out / f"l1-{name}.crt"

        image = pair("image", "/CN=hostupdate test l1 image signing")
        dev = pair("dev", "/OU=development/CN=hostupdate test l1 development image signing")
        other = pair("other", "/CN=hostupdate test l1 other image signing")

        def sign(name, body, signer, *extra):
            unsigned = t / f"{name}.unsigned"
            unsigned.write_bytes(body)
            run("sbsign", "--key", signer[0], "--cert", signer[1], *extra,
                "--output", out / f"l1-{name}.efi", unsigned, stderr=subprocess.DEVNULL)

        hashed = f"{CMDLINE} usrhash={ROOT_HASH}"
        good = uki(hashed, VERSION, pcr)
        (out / "l1-uki-unsigned.efi").write_bytes(good)
        sign("uki", good, image)
        sign("uki-dev-signer", good, dev)
        sign("uki-other-signer", good, other)
        sign("uki-addcert", good, image, "--addcert", other[1])
        switch = f"{hashed} torngat.test.boot-check=fail"
        sign("uki-test-switch", uki(switch, VERSION, pcr), image)
        sign("uki-dev-test-switch", uki(switch, VERSION, pcr), dev)
        sign("uki-no-usrhash", uki(CMDLINE, VERSION, pcr), image)
        sign("uki-two-usrhash", uki(f"{hashed} rd.usrhash={ROOT_HASH}", VERSION, pcr), image)
        sign("uki-osrel-version", uki(hashed, "2026.1.5", pcr), image)
        sign("uki-pcrpkey", uki(hashed, VERSION, pcr_other), image)
        # The layout statement: another layout, a quoted value, twice, and (the older uki.efi)
        # none at all.
        sign("uki-layout-2", uki(hashed, VERSION, pcr, ("TORNGAT_LAYOUT=2",)), image)
        sign("uki-layout-quoted", uki(hashed, VERSION, pcr, ('TORNGAT_LAYOUT="1"',)), image)
        sign("uki-layout-twice", uki(hashed, VERSION, pcr, ("TORNGAT_LAYOUT=1",) * 2), image)

        # The next release after VERSION, for a second update in a row: another root hash.
        v3_cmdline = f"{CMDLINE} usrhash={OTHER_ROOT_HASH}"
        sign("uki-v3", uki(v3_cmdline, "2026.3.0", pcr), image)
        (out / "l1-other-root-hash.txt").write_text(OTHER_ROOT_HASH + "\n")

        def verity(name, root_hash, signer, tool, *extra):
            content = t / "roothash"
            content.write_text(root_hash)  # the hex string, no newline: what dm-verity verifies
            sig = t / "sig"
            run("openssl", tool, "-sign", "-binary", "-md", "sha256", "-in", content,
                "-signer", signer[1], "-inkey", signer[0], "-outform", "DER", "-out", sig, *extra)
            der = subprocess.run(["openssl", "x509", "-in", signer[1], "-outform", "DER"],
                                 check=True, capture_output=True).stdout
            text = json.dumps({
                "rootHash": root_hash,
                "certificateFingerprint": hashlib.sha256(der).hexdigest(),
                "signature": base64.b64encode(sig.read_bytes()).decode(),
            }, separators=(",", ":"))
            (out / f"l1-{name}.json").write_text(text)

        verity("verity-sig", ROOT_HASH, image, "smime", "-noattr")
        verity("verity-sig-nocert", ROOT_HASH, image, "smime", "-noattr", "-nocerts")
        verity("verity-sig-attrs", ROOT_HASH, image, "cms")
        verity("verity-sig-dev", ROOT_HASH, dev, "smime", "-noattr")
        verity("verity-sig-other", ROOT_HASH, other, "smime", "-noattr")
        verity("verity-sig-other-hash", OTHER_ROOT_HASH, image, "smime", "-noattr")


if __name__ == "__main__":
    main(sys.argv[1])
