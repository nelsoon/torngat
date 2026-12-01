#!/usr/bin/python3
"""Extracts files from a UKI's initrd, for the checks of build.sh (check-usr.sh).

    image/extract-initrd.py INITRD DIR PATTERN...

INITRD is the UKI's .initrd section: zstd-compressed cpio archives (ours, then the kernel modules
mkosi adds), each padded with zeros to 4 bytes, and with nothing between them when no padding is
needed. The zstd frames are read without the padding (RFC 8878 gives their length) and decompressed
together; the result is cpio archives in the "newc" format, padded with zeros. Regular files whose
path matches a PATTERN (fnmatch: * also matches /) are written under DIR. Anything else in INITRD, or
a path that is absolute or has .., stops it.
"""

import fnmatch
import os
import stat
import subprocess
import sys


def fail(why):
    sys.exit(f"extract-initrd.py: {why}")


src, dest, *patterns = sys.argv[1:]
d = open(src, "rb").read()
frames = bytearray()
p = 0
while p < len(d):
    if d[p] == 0:
        p += 1
        continue
    if d[p : p + 4] != b"\x28\xb5\x2f\xfd":
        fail(f"no zstd frame at byte {p}")
    start = p
    fhd = d[p + 4]
    single = fhd >> 5 & 1
    # Magic, descriptor, window descriptor, dictionary ID, content size.
    p += 5 + (0 if single else 1) + [0, 1, 2, 4][fhd & 3] + [single, 2, 4, 8][fhd >> 6]
    last = 0
    while not last:
        if p + 3 > len(d):
            fail("a zstd frame is cut short")
        h = int.from_bytes(d[p : p + 3], "little")
        last, kind, size = h & 1, h >> 1 & 3, h >> 3
        if kind == 3:
            fail(f"a reserved zstd block type at byte {p}")
        p += 3 + (1 if kind == 1 else size)  # an RLE block has one byte
    p += 4 if fhd & 4 else 0  # checksum
    if p > len(d):
        fail("a zstd frame is cut short")
    frames += d[start:p]
data = subprocess.run(["zstd", "-dcq"], input=bytes(frames), stdout=subprocess.PIPE, check=True).stdout

p = found = 0
while p < len(data):
    if data[p] == 0:
        p += 1
        continue
    if data[p : p + 6] != b"070701":
        fail(f"no cpio (newc) header at byte {p} of the decompressed initrd")
    fields = [int(data[p + 6 + 8 * i : p + 14 + 8 * i], 16) for i in range(13)]
    mode, size, namesize = fields[1], fields[6], fields[11]
    name = data[p + 110 : p + 110 + namesize - 1].decode()
    p = (p + 110 + namesize + 3) & ~3
    body = data[p : p + size]
    p = (p + size + 3) & ~3
    if name == "TRAILER!!!" or not stat.S_ISREG(mode) or not any(fnmatch.fnmatch(name, x) for x in patterns):
        continue
    if name.startswith("/") or ".." in name.split("/"):
        fail(f"unexpected path {name}")
    out = os.path.join(dest, name)
    os.makedirs(os.path.dirname(out), exist_ok=True)
    with open(out, "wb") as f:
        f.write(body)
    found += 1
if p > len(data):
    fail("a cpio archive is cut short")
print(f"extract-initrd.py: {found} files")
