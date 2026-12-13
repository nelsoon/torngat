#!/usr/bin/env python3
"""One file, two partition tables: GOOD's partitions where they were, OTHER's somewhere else.

  gpt-two-tables.py GOOD OTHER OUT [--rev10 | --backup | --badcrc | --hybrid | --fu0 | --outside]

GOOD and OTHER are images with a 512-byte-sector GPT (as systemd-repart makes them). In OUT, GOOD's
partitions are where they were. By default they are under a header at byte 512 with revision 1.1
(1.0 with --rev10) and their entries moved to sector 64, and OTHER's start at 32 MiB, under a header
at byte 4096 for 4096-byte sectors: blkid and partx read the first, systemd takes the sector size
whose header has revision 1.0 (with --rev10 both have it). With --backup, GOOD's table is the primary
GPT and OTHER's partitions (at 32 MiB) are in the backup GPT; --badcrc is the same with a bad CRC in
the primary header, so that every reader takes the backup; --hybrid adds an MBR partition on OTHER's
data (at 32 MiB) next to the protective one. With --fu0 it is the other way round: OTHER's
partitions in the primary GPT, whose header (valid, revision 1.0) says its first usable sector is 0,
and GOOD's in the backup GPT: the kernel takes the primary, blkid and partx refuse it (it lies inside
its own usable range) and read the backup. With --outside both GPTs are GOOD's with one more entry
first, on sectors 1 to 33, outside the usable range: the kernel makes a partition of it, blkid and
partx skip it. Used by extensions.sh.

"At 32 MiB" is at the first MiB boundary past GOOD's data when GOOD is larger (OTHER's data must not
fall on GOOD's partitions).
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


def header(me, alt, first, last, guid, elba, ent, rev=0x00010000, crc_ok=True):
    h = bytearray(92)
    h[:8] = b'EFI PART'
    struct.pack_into('<IIIIQQQQ', h, 8, rev, 92, 0, 0, me, alt, first, last)
    h[56:72] = guid
    struct.pack_into('<QIII', h, 72, elba, 128, 128, zlib.crc32(ent))
    struct.pack_into('<I', h, 16, zlib.crc32(bytes(h)) ^ (0 if crc_ok else 1))
    return bytes(h)


def main():
    good, other, out = sys.argv[1:4]
    mode = sys.argv[4] if len(sys.argv) > 4 else ''
    assert len(sys.argv) <= 5 and mode in ('', '--rev10', '--backup', '--badcrc', '--hybrid', '--fu0', '--outside'), \
        sys.argv
    gdata, gh, gparts = read_gpt(good)
    _, _, oparts = read_gpt(other)
    base = max(32 << 20, -(-len(gdata) // (1 << 20)) * (1 << 20))  # OTHER's partitions start here
    size = base + sum(len(b) + 4096 for _, b, _ in oparts) + (2 << 20)
    size = -(-size // 4096) * 4096
    buf = bytearray(size)

    def put(off, b):
        buf[off:off + len(b)] = b

    put(0, gdata[:512])  # protective MBR
    last = size // 512 - 1
    for _, body, first in gparts:
        put(first * 512, body)
    ent = entries(gparts, 512, [f for _, _, f in gparts])
    if mode in ('', '--rev10'):
        rev = 0x00010000 if mode == '--rev10' else 0x00010001
        put(512, header(1, last, 96, last - 33, gh[56:72], 64, ent, rev))
        put(64 * 512, ent)
        put((last - 32) * 512, ent)
        put(last * 512, header(last, 1, 96, last - 33, gh[56:72], last - 32, ent, rev))
        k, at, starts = 4096, base // 4096, []
        for _, body, _ in oparts:
            starts.append(at)
            put(at * k, body)
            at += -(-len(body) // k)
        ent4 = entries(oparts, k, starts)
        put(2 * k, ent4)
        put(k, header(1, size // k - 1, 6, size // k - 7, uuid.uuid4().bytes_le, 2, ent4))
    else:
        at, starts = base // 512, []
        for _, body, _ in oparts:
            starts.append(at)
            put(at * 512, body)
            at += -(-len(body) // 512)
        prim, back, fu = ent, entries(oparts, 512, starts), 34
        if mode == '--hybrid':
            back = ent
        elif mode == '--fu0':
            prim, back, fu = back, ent, 0
        elif mode == '--outside':
            extra = bytearray(128)
            extra[:16] = uuid.UUID('0fc63daf-8483-4772-8e79-3d69d8477de4').bytes_le  # Linux data
            extra[16:32] = uuid.uuid4().bytes_le
            struct.pack_into('<QQ', extra, 32, 1, 33)
            prim = back = (bytes(extra) + ent)[:len(ent)]
        put(512, header(1, last, fu, last - 33, gh[56:72], 2, prim, crc_ok=mode != '--badcrc'))
        put(2 * 512, prim)
        put((last - 32) * 512, back)
        put(last * 512, header(last, 1, 34, last - 33, gh[56:72], last - 32, back))
        if mode == '--hybrid':
            mbr = bytearray(512)
            struct.pack_into('<B3sB3sII', mbr, 446, 0, b'\0\x02\0', 0xEE, b'\xff\xff\xff', 1, 2047)
            struct.pack_into('<B3sB3sII', mbr, 462, 0, b'\xff\xff\xff', 0x83, b'\xff\xff\xff', starts[0],
                             len(oparts[0][1]) // 512)
            mbr[510:512] = b'\x55\xaa'
            put(0, bytes(mbr))
    open(out, 'wb').write(buf)


main()
