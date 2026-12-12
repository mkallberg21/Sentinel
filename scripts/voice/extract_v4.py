"""Features for voice model v4 from the manifest and the test sets (docs/VOICE-V4-PLAN.md).

  python scripts/voice/extract_v4.py <voice-data> --kind lfb|ssl --set train|dev|asv-eval|blind-parler|edge

Every clip is decoded, brought to 16 kHz, then cut to 6 s (resampling first, so clips at 24 or
44.1 kHz are not shortened). Conditions: clean, phone band, Opus 16 kbit/s. The training set
keeps clean plus one call condition chosen by hash (disk); every other set keeps all three.

  lfb: 60 log filter-bank bands x 400 frames (v3's features, extract_lfb.lfb)
  ssl: mean over time of each of the 13 layers of wav2vec2-base (revision 0b5b8e8)

Writes <voice-data>/v4/feat/<kind>-<set>.npz: X [n, conditions, ...] float16, cond (condition
index per slot), id, y (1 synthetic), group (generator or attack).
"""
import argparse
import glob
import hashlib
import os
import random
import sys
import time
from multiprocessing import Pool

import av
import numpy as np
from scipy.signal import resample_poly

sys.path.insert(0, os.path.dirname(__file__))
from train import opus, phone_band  # noqa: E402

SECONDS = 6
CONDS = [lambda x: x, phone_band, opus]
COND_NAMES = ["clean", "phone band", "opus 16k"]


def load16(path):
    with av.open(path) as c:
        st = c.streams.audio[0]
        sr, ch = st.rate, st.channels
        frames = [f.to_ndarray() for f in c.decode(audio=0)]
    if ch > 1:  # planar (channels, n) or packed (1, n * channels): average to mono
        frames = [f.mean(0) if f.shape[0] == ch else f.reshape(-1, ch).mean(1) for f in frames]
    s = np.concatenate([f.reshape(-1) for f in frames])
    if s.dtype.kind == "i":
        s = s.astype(np.float64) / 32768.0
    s = s.astype(np.float64)
    if sr != 16000:
        from math import gcd
        g = gcd(sr, 16000)
        s = resample_poly(s, 16000 // g, sr // g)
    return s[: SECONDS * 16000]


def h(s, mod):
    return int(hashlib.sha256(s.encode()).hexdigest()[:8], 16) % mod


def items(root, name, rnd="v4"):
    """(id, path, y, group) for a set."""
    if name in ("train", "dev"):
        out = []
        for line in open(os.path.join(root, rnd, "manifest.tsv")):
            cid, split, y, src, gen, path = line.rstrip("\r\n").replace("\\", "/").split("\t")[:6]
            if split == name:
                out.append((cid, os.path.join(root, path), int(y), gen if gen != "-" else src))
        return out
    if name == "asv-eval":
        return [(r[1], os.path.join(root, "asvspoof2019", "eval", r[1] + ".flac"), int(r[3] == "spoof"), r[2])
                for r in (l.rstrip("\r\n").split("\t") for l in open(os.path.join(root, "asvspoof2019", "protocol.tsv")))
                if r[0] == "eval"]
    if name == "blind-parler":
        out = []
        for line in open(os.path.join(root, "blind-parler", "pairs.tsv")):
            uid, real, wav, _ = line.rstrip("\r\n").replace("\\", "/").split("\t")
            out += [("real-" + uid, os.path.join(root, real), 0, "librispeech-test"),
                    ("parler-" + uid, os.path.join(root, wav), 1, "parler")]
        return out
    if name == "edge":  # the same 300 pairs as ood_compare.py
        libri = sorted(glob.glob(os.path.join(root, "librispeech", "**", "*.flac"), recursive=True))
        out = []
        for f in random.Random(11).sample(libri, 300):
            uid = os.path.basename(f)[:-5]
            out += [("real-" + uid, f, 0, "librispeech-test"), ("edge-" + uid, os.path.join(root, "edge-tts", uid + ".mp3"), 1, "edge-tts")]
        return out
    raise SystemExit(name)


def conds_for(setname, cid):
    return [0, 1 + h("cond" + cid, 2)] if setname == "train" else [0, 1, 2]


def _lfb_job(job):
    from extract_lfb import lfb
    cid, path, conds = job
    x = load16(path)
    return cid, np.stack([lfb(CONDS[c](x)) for c in conds]).astype(np.float16)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("root")
    ap.add_argument("--kind", choices=["lfb", "ssl"], required=True)
    ap.add_argument("--set", required=True)
    ap.add_argument("--workers", type=int, default=4)
    ap.add_argument("--round", default="v4", help="v4 or v5: which manifest the train/dev sets come from, and where features go")
    a = ap.parse_args()
    its = items(a.root, a.set, a.round)
    if a.round != "v4" and a.set in ("train", "dev"):  # clips a generator failed on are recorded and left out
        skipped = set()
        for f in glob.glob(os.path.join(a.root, a.round, "skipped-*.tsv")):
            skipped |= {l.split("\t")[0] for l in open(f)}
        print(f"left out (recorded generator failures): {sum(i[0] in skipped for i in its)}", flush=True)
        its = [i for i in its if i[0] not in skipped]
    missing = [i for i in its if not os.path.exists(i[1])]
    if missing and a.set in ("train", "dev"):
        # the training and tuning sets are fixed by the manifest; never train on a silent subset
        raise SystemExit(f"{len(missing)} {a.set} clips missing, e.g. {missing[0][1]}; generate them first")
    if missing:
        print(f"{len(missing)} clips missing, e.g. {missing[0][1]}; leaving them out", flush=True)
        its = [i for i in its if os.path.exists(i[1])]
    out = os.path.join(a.root, a.round, "feat")
    os.makedirs(out, exist_ok=True)
    nc = 2 if a.set == "train" else 3
    cond = np.array([conds_for(a.set, i[0]) for i in its], np.int8)
    t0 = time.time()
    if a.kind == "lfb":
        X = np.zeros((len(its), nc, 60, 400), np.float16)
        pos = {i[0]: k for k, i in enumerate(its)}
        with Pool(a.workers) as p:
            jobs = [(i[0], i[1], conds_for(a.set, i[0])) for i in its]
            for k, (cid, f) in enumerate(p.imap_unordered(_lfb_job, jobs, chunksize=8)):
                X[pos[cid]] = f
                if k % 2000 == 0:
                    print(f"lfb {a.set}: {k} of {len(its)}, {time.time() - t0:.0f} s", flush=True)
    else:
        import torch
        from transformers import Wav2Vec2Model

        from extract_ssl import REVISION
        dev = "cuda" if torch.cuda.is_available() else "cpu"
        torch.set_num_threads(os.cpu_count() or 4)
        m = Wav2Vec2Model.from_pretrained("facebook/wav2vec2-base", revision=REVISION).eval().to(dev)
        X = np.zeros((len(its), nc, 13, 768), np.float16)
        with torch.inference_mode():
            for k, (cid, path, _, _) in enumerate(its):
                x0 = load16(path)
                for j, c in enumerate(cond[k]):
                    x = CONDS[c](x0).astype(np.float32)
                    x = (x - x.mean()) / (x.std() + 1e-7)
                    hs = m(torch.from_numpy(x)[None].to(dev), output_hidden_states=True).hidden_states
                    X[k, j] = torch.stack([t[0].mean(0) for t in hs]).cpu().numpy().astype(np.float16)
                if k % 500 == 0:
                    print(f"ssl {a.set}: {k} of {len(its)}, {time.time() - t0:.0f} s", flush=True)
    np.savez(os.path.join(out, f"{a.kind}-{a.set}.npz"), X=X, cond=cond, id=np.array([i[0] for i in its]),
             y=np.array([i[2] for i in its], np.int8), group=np.array([i[3] for i in its]))
    print(f"wrote {a.kind}-{a.set}: {X.shape}, {time.time() - t0:.0f} s", flush=True)


if __name__ == "__main__":
    main()
