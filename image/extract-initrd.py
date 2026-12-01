#!/usr/bin/python3
"""Extracts files from a UKI's initrd, for the checks of build.sh (check-usr.sh).

    image/extract-initrd.py INITRD DIR ALL PATTERN...

INITRD is the UKI's .initrd section: zstd-compressed cpio archives (ours, then the kernel modules
mkosi adds), each padded with zeros to 4 bytes, and with nothing between them when no padding is
needed. The zstd frames are read without the padding (RFC 8878 gives their length) and decompressed
together; the result is cpio archives in the "newc" format, padded with zeros, each ending with its
TRAILER!!! entry. Regular files whose path matches a PATTERN (fnmatch: * also matches /) are
written under DIR. Every entry of every archive is also written to ALL, as one zstd-compressed cpio
archive, for tools/check-initrd (which reads only the first archive of a file). It stops, with a
message, on anything else in INITRD (no archive at all included), a header that is not 104
hexadecimal digits after its magic (as the kernel reads it), a name without its final NUL or with a
NUL inside, an entry whose name is not a plain relative path (empty, /, ./, // or a . or ..
component), a file to extract that is a hard link (its data may be in another entry: an empty
stand-in otherwise) or a second entry, of any type, for a path that matches a PATTERN (the kernel
replaces the first with it).
"""

import fnmatch
import os
import re
import stat
import subprocess
import sys


def fail(why):
    sys.exit(f"extract-initrd.py: {why}")


src, dest, every, *patterns = sys.argv[1:]
d = open(src, "rb").read()
frames = bytearray()
p = 0
while p < len(d):
    if d[p] == 0:
        p += 1
        continue
    if d[p : p + 4] != b"\x28\xb5\x2f\xfd":
        fail(f"no zstd frame at byte {p}")
    if p + 5 > len(d):
        fail("a zstd frame is cut short")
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
if not frames:
    fail(f"no zstd frame in {src}")
z = subprocess.run(["zstd", "-dcq"], input=bytes(frames), stdout=subprocess.PIPE)
if z.returncode != 0:
    fail("zstd cannot decompress the initrd")
data = z.stdout

p = found = 0
done = set()
merged = bytearray()  # every entry but the trailers, for ALL
trailer = False  # the last entry read was a TRAILER!!!
while p < len(data):
    if data[p] == 0:
        p += 1
        continue
    if data[p : p + 6] != b"070701" or p + 110 > len(data):
        fail(f"no cpio (newc) header at byte {p} of the decompressed initrd")
    # int() also takes spaces, +, 0x and _, which the kernel does not.
    if not re.fullmatch(rb"[0-9A-Fa-f]{104}", data[p + 6 : p + 110]):
        fail(f"a malformed cpio (newc) header at byte {p} of the decompressed initrd")
    fields = [int(data[p + 6 + 8 * i : p + 14 + 8 * i], 16) for i in range(13)]
    mode, nlink, size, namesize = fields[1], fields[4], fields[6], fields[11]
    raw = data[p + 110 : p + 110 + namesize]
    if len(raw) != namesize or raw[-1:] != b"\0" or raw.count(b"\0") != 1:
        fail(f"a cpio name without its final NUL or with a NUL inside, at byte {p}")
    try:
        name = raw[:-1].decode()
    except ValueError:
        fail(f"a cpio name that is not UTF-8 at byte {p}")
    start, p = p, (p + 110 + namesize + 3) & ~3
    body = data[p : p + size]
    p = (p + size + 3) & ~3
    trailer = name == "TRAILER!!!"
    if trailer:
        end = data[start:p]
        continue
    merged += data[start:p]
    if any(c in ("", ".", "..") for c in name.split("/")):
        fail(f"unexpected path {name!r}")
    if not any(fnmatch.fnmatch(name, x) for x in patterns):
        continue
    if name in done:
        fail(f"{name} is in the initrd twice")
    done.add(name)
    if not stat.S_ISREG(mode):
        continue
    if nlink != 1:
        fail(f"{name} is a hard link ({nlink} links)")
    out = os.path.join(dest, name)
    os.makedirs(os.path.dirname(out), exist_ok=True)
    with open(out, "wb") as f:
        f.write(body)
    found += 1
if p > len(data):
    fail("a cpio archive is cut short")
if not trailer:
    fail("the last cpio archive has no TRAILER!!! entry")
with open(every, "wb") as f:
    z = subprocess.run(["zstd", "-q", "-c", "-1"], input=bytes(merged + end), stdout=f)
    if z.returncode != 0:
        fail(f"cannot write {every}")
print(f"extract-initrd.py: {found} files")
