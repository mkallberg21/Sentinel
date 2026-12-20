"""Locate where in a full-memory minidump some byte strings sit (region, protection, module, neighbours).

Usage: python scripts/memdump-locate.py <dump> <hex-or-text> [...]
"""
import struct
import sys

d = open(sys.argv[1], "rb").read()
assert d[:4] == b"MDMP"
nstreams, dir_rva = struct.unpack_from("<II", d, 8)
streams = {}
for i in range(nstreams):
    t, size, rva = struct.unpack_from("<III", d, dir_rva + 12 * i)
    streams[t] = (rva, size)
# memory64 list
rva, _ = streams[9]
n, base = struct.unpack_from("<QQ", d, rva)
ranges, off = [], base
for i in range(n):
    start, size = struct.unpack_from("<QQ", d, rva + 16 + 16 * i)
    ranges.append((off, start, size))
    off += size
# memory info list
infos = []
if 16 in streams:
    rva, _ = streams[16]
    hdr, ent, cnt = struct.unpack_from("<IIQ", d, rva)
    for i in range(cnt):
        b, ab, ap, _, rs, st, pr, ty = struct.unpack_from("<QQIIQIII", d, rva + hdr + ent * i)
        infos.append((b, ab, rs, st, pr, ty))
# modules
mods = []
if 4 in streams:
    rva, _ = streams[4]
    cnt = struct.unpack_from("<I", d, rva)[0]
    for i in range(cnt):
        e = rva + 4 + 108 * i
        b, sz = struct.unpack_from("<QI", d, e)
        nrva = struct.unpack_from("<I", d, e + 20)[0]
        ln = struct.unpack_from("<I", d, nrva)[0]
        mods.append((b, sz, d[nrva + 4:nrva + 4 + ln].decode("utf-16-le").split("\\")[-1]))
TY = {0x20000: "private", 0x40000: "mapped", 0x1000000: "image"}


def where(fo):
    for o, s, z in ranges:
        if o <= fo < o + z:
            va = s + fo - o
            info = next((x for x in infos if x[0] <= va < x[0] + x[2]), None)
            mod = next((m[2] for m in mods if m[0] <= va < m[0] + m[1]), "")
            return va, info, mod
    return None, None, ""


for arg in sys.argv[2:]:
    try:
        needle = bytes.fromhex(arg)
    except ValueError:
        needle = arg.encode()
    i = d.find(needle)
    k = 0
    while i >= 0 and k < 12:
        va, info, mod = where(i)
        desc = f"alloc base {info[1]:#x} prot {info[4]:#x} {TY.get(info[5], hex(info[5]))}" if info else "?"
        ctx = d[max(0, i - 48): i + len(needle) + 48]
        print(f"{arg[:40]!r} at VA {va:#x} ({desc}) {mod}\n    {ctx!r}")
        i = d.find(needle, i + 1)
        k += 1
