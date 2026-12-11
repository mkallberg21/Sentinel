"""Frame features for the voice model v3 (a small CNN): log energies of 60 linearly spaced
triangular filters from 0 to 8 kHz, one row per 10 ms frame, up to 400 frames (4 s, the
desktop's window). Computed for each clip under three conditions (clean, phone band, Opus
16 kbit/s), as the v1 training does, and saved per split as float16.

  python extract_lfb.py DATA_DIR OUT_DIR [--workers 4]

Run with the venv that has PyAV (the Opus encoder). The Rust code computes the same rows
(crates/sentinel-core/src/voice.rs); a parity test checks it against vectors written here.
"""
import argparse
import os
import sys
from multiprocessing import Pool

import numpy as np

sys.path.insert(0, os.path.dirname(__file__))
from features import FRAME, HOP, NFFT, WIN  # noqa: E402
from train import load, opus, phone_band  # noqa: E402

NBANDS = 60
FRAMES = 400
CONDITIONS = {"clean": lambda x: x, "phone band": phone_band, "opus 16k": opus}


def filterbank(n=NBANDS):
    bins = NFFT // 2 + 1
    edges = np.linspace(0, bins - 1, n + 2)
    fb = np.zeros((n, bins))
    for m in range(n):
        lo, c, hi = edges[m], edges[m + 1], edges[m + 2]
        for k in range(bins):
            if lo < k <= c:
                fb[m, k] = (k - lo) / (c - lo)
            elif c < k < hi:
                fb[m, k] = (hi - k) / (hi - c)
    return fb


FB = filterbank()


def lfb(x):
    """[NBANDS, FRAMES] log filter-bank energies: pre-emphasis, Hamming window, low-energy
    frames dropped (as v1), then the first FRAMES frames, repeated if the clip is shorter."""
    x = np.asarray(x, dtype=np.float64)
    if len(x) < FRAME:
        x = np.concatenate([x, np.zeros(FRAME - len(x))])
    y = np.concatenate([[x[0]], x[1:] - 0.97 * x[:-1]])
    n = 1 + (len(y) - FRAME) // HOP
    idx = np.arange(FRAME)[None, :] + HOP * np.arange(n)[:, None]
    spec = np.abs(np.fft.rfft(y[idx] * WIN, NFFT)) ** 2
    e = spec.sum(axis=1)
    keep = e >= 1e-4 * e.max() if e.max() > 0 else np.ones(n, bool)
    m = np.log(spec[keep] @ FB.T + 1e-10)
    reps = int(np.ceil(FRAMES / len(m)))
    return np.tile(m, (reps, 1))[:FRAMES].T


def _job(job):
    data, split, uid = job
    x = load(os.path.join(data, split, uid + ".flac"))
    return uid, np.stack([lfb(f(x)) for f in CONDITIONS.values()]).astype(np.float16)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("data")
    ap.add_argument("out")
    ap.add_argument("--workers", type=int, default=4)
    a = ap.parse_args()
    os.makedirs(a.out, exist_ok=True)
    rows = [l.rstrip("\n").split("\t") for l in open(os.path.join(a.data, "protocol.tsv"))]
    for split in ("train", "dev", "eval"):
        path = os.path.join(a.out, f"lfb-{split}.npz")
        if os.path.exists(path):
            print("have", path, flush=True)
            continue
        sel = [r for r in rows if r[0] == split]
        X = np.zeros((len(sel), len(CONDITIONS), NBANDS, FRAMES), np.float16)
        pos = {r[1]: i for i, r in enumerate(sel)}
        with Pool(a.workers) as p:
            for k, (uid, f) in enumerate(p.imap_unordered(_job, [(a.data, split, r[1]) for r in sel], chunksize=8)):
                X[pos[uid]] = f
                if k % 1000 == 0:
                    print(f"{split}: {k} of {len(sel)}", flush=True)
        np.savez(path, X=X, uid=np.array([r[1] for r in sel]), attack=np.array([r[2] for r in sel]),
                 y=np.array([1 if r[3] == "spoof" else 0 for r in sel], np.int8))
        print("wrote", path, X.shape, flush=True)


if __name__ == "__main__":
    main()
