#!/usr/bin/env python3
"""One file, two partition tables: GOOD's for 512-byte sectors, OTHER's for 4096-byte sectors.

  gpt-two-tables.py GOOD OTHER OUT [--rev10]

GOOD and OTHER are images with a 512-byte-sector GPT (as systemd-repart makes them). In OUT, GOOD's
partitions are where they were, under a header at byte 512 with revision 1.1 (1.0 with --rev10) and
its entries moved to sector 64; OTHER's partitions start at 32 MiB, under a header at byte 4096 for
4096-byte sectors. blkid and partx read the first; systemd takes the sector size whose header has
revision 1.0 (with --rev10 both have it). Used by extensions.sh.
"""
import struct
import sys
import uuid
import zlib


def read_gpt(path):
    data = open(path, 'rb').read()
    h = data[512:604]
    assert h[:8] == b'EFI PART', path
    elba, n, esz = struct.unpack_from('<QII', h, 72)
    parts = []
    for i in range(n):
        e = data[elba * 512 + i * esz:elba * 512 + (i + 1) * esz]
        if e[:16] != b'\0' * 16:
            first, last = struct.unpack_from('<QQ', e, 32)
            parts.append((bytearray(e[:128]), data[first * 512:(last + 1) * 512], first))
    return data, h, parts


def entries(parts, sector, starts):
    blob = bytearray(128 * 128)
    for i, ((e, body, _), start) in enumerate(zip(parts, starts)):
        e = bytearray(e)
        struct.pack_into('<QQ', e, 32, start, start + -(-len(body) // sector) - 1)
        blob[i * 128:(i + 1) * 128] = e
    return bytes(blob)


def header(me, alt, first, last, guid, elba, ent, rev):
    h = bytearray(92)
    h[:8] = b'EFI PART'
    struct.pack_into('<IIIIQQQQ', h, 8, rev, 92, 0, 0, me, alt, first, last)
    h[56:72] = guid
    struct.pack_into('<QIII', h, 72, elba, 128, 128, zlib.crc32(ent))
    struct.pack_into('<I', h, 16, zlib.crc32(bytes(h)))
    return bytes(h)


def main():
    good, other, out = sys.argv[1:4]
    rev = 0x00010000 if sys.argv[4:] == ['--rev10'] else 0x00010001
    gdata, gh, gparts = read_gpt(good)
    _, _, oparts = read_gpt(other)
    size = max(len(gdata), 32 << 20) + sum(len(b) + 4096 for _, b, _ in oparts) + (2 << 20)
    size = -(-size // 4096) * 4096
    buf = bytearray(size)

    def put(off, b):
        buf[off:off + len(b)] = b

    put(0, gdata[:512])  # protective MBR
    last = size // 512 - 1
    for _, body, first in gparts:
        put(first * 512, body)
    ent = entries(gparts, 512, [f for _, _, f in gparts])
    put(512, header(1, last, 96, last - 33, gh[56:72], 64, ent, rev))
    put(64 * 512, ent)
    put((last - 32) * 512, ent)
    put(last * 512, header(last, 1, 96, last - 33, gh[56:72], last - 32, ent, rev))
    k, at, starts = 4096, (32 << 20) // 4096, []
    for _, body, _ in oparts:
        starts.append(at)
        put(at * k, body)
        at += -(-len(body) // k)
    ent4 = entries(oparts, k, starts)
    put(2 * k, ent4)
    put(k, header(1, size // k - 1, 6, size // k - 7, uuid.uuid4().bytes_le, 2, ent4, 0x00010000))
    open(out, 'wb').write(buf)


main()
