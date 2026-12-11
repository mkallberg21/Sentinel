"""Voice model v2: the ASVspoof 2019 LFCC-GMM baseline design, for the same fixed sample.

Frame features (features_v2.frames): pre-emphasis 0.97, 20 ms Hamming frames (320
samples) every 10 ms, 512-point power spectrum, frames quieter than 1e-4 of the loudest
dropped, 20 triangular filters evenly spaced 0 to 8 kHz, log, orthonormal DCT-II (20
coefficients), deltas and delta-deltas ((x[t+1] - x[t-1]) / 2, ends clamped): 60 numbers
per frame.

Model: one diagonal Gaussian mixture (512 components) for bona fide speech and one for
synthetic speech. Score of an utterance: mean over frames of log p(frame | synthetic) -
log p(frame | bona fide). Threshold on dev at 2% bona fide flagged; held-out eval reported.

  python train_gmm.py DATA_DIR [--components 512] [--workers 8]

Writes crates/sentinel-core/model/voice_gmm.bin (+ voice_gmm_params.rs),
testdata/voice-vectors-v2.json and docs/voice-model-v2-report.json.
"""

import argparse
import json
import os
import struct
import sys
from multiprocessing import Pool
import json
import pickle

import numpy as np
from sklearn.mixture import GaussianMixture

sys.path.insert(0, os.path.dirname(__file__))
from train import CONDITIONS, eer, load, rates  # noqa: E402

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
FRAME, HOP, NFFT, NFILT, NCEP = 320, 160, 512, 20, 20


def _fb():
    bins = NFFT // 2 + 1
    edges = np.linspace(0, bins - 1, NFILT + 2)
    fb = np.zeros((NFILT, bins))
    for m in range(NFILT):
        lo, c, hi = edges[m], edges[m + 1], edges[m + 2]
        for k in range(bins):
            if lo < k <= c:
                fb[m, k] = (k - lo) / (c - lo)
            elif c < k < hi:
                fb[m, k] = (hi - k) / (hi - c)
    return fb


FB = _fb()
N = np.arange(NFILT)
DCT = np.array([np.cos(np.pi * k * (2 * N + 1) / (2 * NFILT)) * (np.sqrt(1 / NFILT) if k == 0 else np.sqrt(2 / NFILT)) for k in range(NCEP)])
WIN = 0.54 - 0.46 * np.cos(2 * np.pi * np.arange(FRAME) / (FRAME - 1))


def _delta(c):
    p = np.vstack([c[:1], c, c[-1:]])
    return (p[2:] - p[:-2]) / 2


def frames(x):
    x = np.asarray(x, dtype=np.float64)
    y = np.concatenate([[x[0]], x[1:] - 0.97 * x[:-1]])
    if len(y) < FRAME:
        y = np.concatenate([y, np.zeros(FRAME - len(y))])
    n = 1 + (len(y) - FRAME) // HOP
    idx = np.arange(FRAME)[None, :] + HOP * np.arange(n)[:, None]
    spec = np.abs(np.fft.rfft(y[idx] * WIN, NFFT)) ** 2
    e = spec.sum(axis=1)
    keep = e >= 1e-4 * e.max() if e.max() > 0 else np.ones(n, bool)
    c = np.log(spec[keep] @ FB.T + 1e-10) @ DCT.T
    d = _delta(c)
    return np.hstack([c, d, _delta(d)])


def _train_frames(job):
    data, split, uid, seed = job
    x = load(os.path.join(data, split, uid + ".flac"))
    cname = list(CONDITIONS)[np.random.default_rng(seed).integers(3)]
    # every third frame is enough for fitting, and keeps memory small
    return uid, frames(x)[::3].astype(np.float32), frames(CONDITIONS[cname](x))[::3].astype(np.float32)


_GM = None


def _init(gm):
    global _GM
    _GM = gm
    # one math thread per worker: with the default every worker started one per core,
    # and the 8-core machine spent its time switching between them
    try:
        from threadpoolctl import threadpool_limits

        threadpool_limits(1)
    except ImportError:
        pass


def _score(fr):
    return float(np.mean(_GM["spoof"].score_samples(fr) - _GM["bonafide"].score_samples(fr)))


def _test_scores(job):
    data, split, uid = job
    x = load(os.path.join(data, split, uid + ".flac"))
    return uid, {c: _score(frames(fn(x))) for c, fn in CONDITIONS.items()}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("data")
    ap.add_argument("--components", type=int, default=512)
    ap.add_argument("--workers", type=int, default=8)
    ap.add_argument("--cache", default=os.path.join(os.environ.get("TMPDIR", "."), "gmm-cache"))
    a = ap.parse_args()
    os.makedirs(a.cache, exist_ok=True)
    model_file = os.path.join(a.cache, f"gmm-{a.components}.pkl")
    scores_file = os.path.join(a.cache, f"scores-{a.components}.jsonl")
    rows = [l.strip().split("\t") for l in open(os.path.join(a.data, "protocol.tsv"))]
    label = {u: l for s, u, _, l in rows}
    attack = {u: at for s, u, at, _ in rows}
    train = [(a.data, s, u, i) for i, (s, u, _, _) in enumerate(rows) if s == "train"]
    X = {"bonafide": [], "spoof": []}
    gm = None
    if os.path.exists(model_file):
        # fitting takes hours; a run killed while scoring resumes from the saved models
        gm = pickle.load(open(model_file, "rb"))
        print(f"loaded fitted models from {model_file}", flush=True)
    with Pool(a.workers) as p:
        if gm is not None:
            train = []
        for i, (u, c, g) in enumerate(p.imap_unordered(_train_frames, train, chunksize=16)):
            X[label[u]] += [c, g]
            if i % 1000 == 0:
                print(f"train frames {i} of {len(train)}", flush=True)
    rng = np.random.default_rng(0)
    for cls in ("bonafide", "spoof") if gm is None else ():
        gm = gm or {}
        Xc = np.vstack(X[cls])
        X[cls] = None
        if len(Xc) > 1_000_000:
            Xc = Xc[rng.choice(len(Xc), 1_000_000, replace=False)]
        print(f"training {cls} GMM on {len(Xc)} frames", flush=True)
        g = GaussianMixture(a.components, covariance_type="diag", max_iter=60, reg_covar=1e-3, random_state=0, verbose=1, verbose_interval=10)
        g.fit(Xc)
        gm[cls] = g
    if not os.path.exists(model_file):
        pickle.dump(gm, open(model_file, "wb"))
    _init(gm)
    test = [(a.data, s, u) for s, u, _, _ in rows if s in ("dev", "eval")]
    S = {}
    if os.path.exists(scores_file):
        for line in open(scores_file):
            r = json.loads(line)
            S[r["id"]] = r["scores"]
    todo = [t for t in test if t[2] not in S]
    print(f"scoring {len(todo)} of {len(test)} ({len(S)} already scored)", flush=True)
    with Pool(a.workers, initializer=_init, initargs=(gm,)) as p, open(scores_file, "a") as out:
        for i, (u, sc) in enumerate(p.imap_unordered(_test_scores, todo, chunksize=4)):
            S[u] = sc
            out.write(json.dumps({"id": u, "scores": sc}) + "\n")
            out.flush()
            if i % 250 == 0:
                print(f"scored {i} of {len(todo)}", flush=True)

    def split_scores(split, cond):
        keys = [u for s, u, _, _ in rows if s == split]
        return np.array([S[k][cond] for k in keys]), np.array([1 if label[k] == "spoof" else 0 for k in keys]), [attack[k] for k in keys]

    dev = {c: split_scores("dev", c) for c in CONDITIONS}
    ds = np.concatenate([d[0] for d in dev.values()])
    dy = np.concatenate([d[1] for d in dev.values()])
    thr = float(np.quantile(ds[dy == 0], 0.98))
    report = {"model": f"LFCC-GMM, {a.components} components each, diagonal", "threshold": thr, "dev": {}, "held_out_eval": {}, "held_out_by_attack_clean": {}}
    for c, (s, y, _) in dev.items():
        report["dev"][c] = rates(s, y, thr) | {"eer": eer(s, y)}
    for c in CONDITIONS:
        s, y, att = split_scores("eval", c)
        report["held_out_eval"][c] = rates(s, y, thr) | {"eer": eer(s, y), "bona_fide": int((y == 0).sum()), "synthetic": int((y == 1).sum())}
        if c == "clean":
            att = np.array(att)
            for at in sorted(set(att) - {"-"}):
                report["held_out_by_attack_clean"][at] = float((s[att == at] >= thr).mean())
    print(json.dumps(report, indent=1))
    with open(os.path.join(ROOT, "docs/voice-model-v2-report.json"), "w", newline="\n") as f:
        json.dump(report, f, indent=1)
    # model file: per class, per component: log weight, 60 means, 60 precisions (f32 LE)
    with open(os.path.join(ROOT, "crates/sentinel-core/model/voice_gmm.bin"), "wb") as f:
        for cls in ("bonafide", "spoof"):
            g = gm[cls]
            for k in range(a.components):
                f.write(struct.pack("<f", float(np.log(g.weights_[k]))))
                f.write(g.means_[k].astype("<f4").tobytes())
                f.write((1.0 / g.covariances_[k]).astype("<f4").tobytes())
    with open(os.path.join(ROOT, "crates/sentinel-core/model/voice_gmm_params.rs"), "w", newline="\n") as f:
        f.write("// Generated by scripts/voice/train_gmm.py. Do not edit.\n")
        f.write(f"pub const COMPONENTS: usize = {a.components};\npub const THRESHOLD: f64 = {thr!r};\n")
    # parity vectors: Rust must give the same frames and score (with f32 model weights)
    def f32score(fr):
        out = []
        for cls in ("spoof", "bonafide"):
            g = gm[cls]
            lw = np.log(g.weights_).astype(np.float32).astype(np.float64)
            mu = g.means_.astype(np.float32).astype(np.float64)
            pr = (1.0 / g.covariances_).astype(np.float32).astype(np.float64)
            ll = lw[None, :] - 0.5 * (((fr[:, None, :] - mu[None]) ** 2) * pr[None]).sum(-1) + 0.5 * np.log(pr).sum(-1)[None] - 0.5 * fr.shape[1] * np.log(2 * np.pi)
            m = ll.max(1, keepdims=True)
            out.append((m[:, 0] + np.log(np.exp(ll - m).sum(1))))
        return float(np.mean(out[0] - out[1]))
    vec = []
    picks = [r for r in rows if r[0] == "eval" and r[3] == "bonafide"][:2] + [r for r in rows if r[0] == "eval" and r[3] == "spoof"][:2]
    for s, u, at, l in picks:
        x = load(os.path.join(a.data, s, u + ".flac"))[:16000]
        pcm = np.round(x * 32767).astype(int)
        fr = frames(pcm / 32767.0)
        vec.append({"id": u, "label": l, "pcm16": pcm.tolist(), "frame0": fr[0].tolist(), "frames": len(fr), "score": f32score(fr)})
    with open(os.path.join(ROOT, "crates/sentinel-core/testdata/voice-vectors-v2.json"), "w", newline="\n") as f:
        json.dump(vec, f)


if __name__ == "__main__":
    main()
