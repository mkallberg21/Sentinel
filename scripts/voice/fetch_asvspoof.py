"""Fetch a fixed sample of ASVspoof 2019 LA without downloading the 7.6 GB archive.

ASVspoof 2019 (University of Edinburgh DataShare, https://datashare.ed.ac.uk/handle/10283/3336)
is released under the Open Data Commons Attribution License, which allows commercial use
with attribution. The archive is read over HTTP range requests: the zip directory first,
then only the chosen members.

Usage: python fetch_asvspoof.py OUT_DIR [--train-spoof 6000] [--eval-bona 2000] [--eval-spoof 4000]

Writes OUT_DIR/<split>/<id>.flac and OUT_DIR/protocol.tsv (split, id, attack, label).
The sample is chosen with a fixed seed, so the same command gives the same files.
"""

import argparse
import io
import os
import random
import sys
import zipfile

import struct
import zlib
from concurrent.futures import ThreadPoolExecutor

import requests

URL = "https://datashare.ed.ac.uk/bitstreams/a9f87c35-f055-4015-80e2-2fdff0d46269/download"
BLOCK = 128 << 10


class RangeFile(io.RawIOBase):
    def __init__(self, url):
        self.url = url
        self.s = requests.Session()
        r = self.s.get(url, headers={"Range": "bytes=0-0"}, timeout=60)
        r.raise_for_status()
        self.size = int(r.headers["Content-Range"].split("/")[1])
        self.url = r.url  # follow the redirect once
        self.pos = 0
        self.cache = {}

    def seekable(self):
        return True

    def readable(self):
        return True

    def tell(self):
        return self.pos

    def seek(self, off, whence=0):
        self.pos = {0: off, 1: self.pos + off, 2: self.size + off}[whence]
        return self.pos

    def _block(self, i):
        if i not in self.cache:
            if len(self.cache) > 64:
                self.cache.clear()
            a = i * BLOCK
            b = min(a + BLOCK, self.size) - 1
            for attempt in range(5):
                try:
                    r = self.s.get(self.url, headers={"Range": f"bytes={a}-{b}"}, timeout=120)
                    r.raise_for_status()
                    self.cache[i] = r.content
                    break
                except requests.RequestException:
                    if attempt == 4:
                        raise
        return self.cache[i]

    def read(self, n=-1):
        if n < 0:
            n = self.size - self.pos
        out = bytearray()
        while n > 0 and self.pos < self.size:
            i, o = divmod(self.pos, BLOCK)
            chunk = self._block(i)[o : o + n]
            out += chunk
            self.pos += len(chunk)
            n -= len(chunk)
        return bytes(out)

    def readinto(self, b):
        d = self.read(len(b))
        b[: len(d)] = d
        return len(d)


def protocol(z, name):
    rows = []
    for line in z.read(name).decode().splitlines():
        p = line.split()
        rows.append((p[1], p[3], p[4]))  # id, attack ('-' for bona fide), label
    return rows


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("out")
    ap.add_argument("--train-spoof", type=int, default=6000)
    ap.add_argument("--dev-bona", type=int, default=1200)
    ap.add_argument("--dev-spoof", type=int, default=2400)
    ap.add_argument("--eval-bona", type=int, default=2000)
    ap.add_argument("--eval-spoof", type=int, default=4000)
    a = ap.parse_args()
    f = RangeFile(URL)
    print(f"archive {f.size} bytes", flush=True)
    z = zipfile.ZipFile(io.BufferedReader(f, buffer_size=BLOCK))
    names = set(z.namelist())
    pfx = "LA/ASVspoof2019_LA_cm_protocols/ASVspoof2019.LA.cm."
    rng = random.Random(2019)
    plan = []
    for split, proto, nb, ns in [
        ("train", "train.trn.txt", None, a.train_spoof),
        ("dev", "dev.trl.txt", a.dev_bona, a.dev_spoof),
        ("eval", "eval.trl.txt", a.eval_bona, a.eval_spoof),
    ]:
        rows = protocol(z, pfx + proto)
        bona = [r for r in rows if r[2] == "bonafide"]
        spoof = [r for r in rows if r[2] == "spoof"]
        bona = bona if nb is None else rng.sample(bona, nb)
        spoof = rng.sample(spoof, ns)
        plan += [(split, *r) for r in bona + spoof]
    os.makedirs(a.out, exist_ok=True)
    with open(os.path.join(a.out, "protocol.tsv"), "w") as p:
        for row in plan:
            p.write("\t".join(row) + "\n")
    # fetch each member with one range request, many at a time
    info = {i.filename: i for i in z.infolist()}
    todo = []
    for split, uid, attack, label in plan:
        dst = os.path.join(a.out, split, uid + ".flac")
        src = f"LA/ASVspoof2019_LA_{split}/flac/{uid}.flac"
        if src not in info:
            sys.exit(f"missing {src}")
        if not os.path.exists(dst):
            todo.append((info[src], dst))

    def get(job):
        zi, dst = job
        s = requests.Session()
        a0 = zi.header_offset
        b0 = a0 + 30 + len(zi.filename.encode()) + 1024 + zi.compress_size
        for attempt in range(5):
            try:
                r = s.get(f.url, headers={"Range": f"bytes={a0}-{b0}"}, timeout=120)
                r.raise_for_status()
                raw = r.content
                break
            except requests.RequestException:
                if attempt == 4:
                    raise
        n, m = struct.unpack("<HH", raw[26:30])
        data = raw[30 + n + m : 30 + n + m + zi.compress_size]
        if zi.compress_type == zipfile.ZIP_DEFLATED:
            data = zlib.decompress(data, -15)
        elif zi.compress_type != zipfile.ZIP_STORED:
            raise SystemExit(f"compression {zi.compress_type}")
        if zlib.crc32(data) != zi.CRC:
            raise SystemExit(f"crc mismatch {zi.filename}")
        os.makedirs(os.path.dirname(dst), exist_ok=True)
        with open(dst + ".tmp", "wb") as o:
            o.write(data)
        os.replace(dst + ".tmp", dst)

    done = len(plan) - len(todo)
    with ThreadPoolExecutor(16) as ex:
        for _ in ex.map(get, todo):
            done += 1
            if done % 1000 == 0:
                print(f"{done} of {len(plan)}", flush=True)
    print(f"{done} files in {a.out}")


if __name__ == "__main__":
    main()
