"""Train the synthetic-voice model on the ASVspoof 2019 LA sample (fetch_asvspoof.py).

  python train.py DATA_DIR

- Training: the train split (attacks A01 to A06 and bona fide speech).
- Threshold: the dev split (same attacks, other speakers), at 2% bona fide flagged.
- Held-out test: the eval split, attacks A07 to A19 (most never seen in training), other
  speakers. Reported, never tuned on. Rates per condition: clean, phone band (8 kHz) and
  Opus at 16 kbit/s (a common VoIP codec), each applied to both classes.

Writes crates/sentinel-core/model/voice_params.rs, testdata/voice-vectors.json and
docs/voice-model-report.json.
"""

import json
import os
import sys
from fractions import Fraction

import av
import numpy as np
from scipy.signal import resample_poly
from sklearn.neural_network import MLPClassifier

sys.path.insert(0, os.path.dirname(__file__))
from features import DIM, features  # noqa: E402

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
HIDDEN = 32
MAX_SAMPLES = 6 * 16000


def load(path):
    with av.open(path) as c:
        s = np.concatenate([f.to_ndarray().reshape(-1) for f in c.decode(audio=0)])
    if s.dtype.kind == "i":
        s = s.astype(np.float64) / 32768.0
    return s.astype(np.float64)[:MAX_SAMPLES]


def phone_band(x):
    return resample_poly(resample_poly(x, 1, 2), 2, 1)[: len(x)]


def opus(x, bitrate=16000):
    pcm = (np.clip(x, -1, 1) * 32767).astype(np.int16)
    buf = __import__("io").BytesIO()
    with av.open(buf, "w", format="ogg") as o:
        st = o.add_stream("libopus", rate=16000)
        st.bit_rate = bitrate
        st.layout = "mono"
        for i in range(0, len(pcm), 960):
            fr = av.AudioFrame.from_ndarray(pcm[None, i : i + 960], format="s16", layout="mono")
            fr.sample_rate = 16000
            fr.pts = i
            fr.time_base = Fraction(1, 16000)
            for p in st.encode(fr):
                o.mux(p)
        for p in st.encode(None):
            o.mux(p)
    buf.seek(0)
    out = []
    with av.open(buf) as c:
        rs = av.AudioResampler(format="s16", layout="mono", rate=16000)
        for f in c.decode(audio=0):
            for g in rs.resample(f):
                out.append(g.to_ndarray().reshape(-1))
    y = np.concatenate(out).astype(np.float64) / 32768.0
    # PyAV's AudioResampler keeps FFmpeg filter-graph threads (sized to the visible CPUs) until
    # a full garbage collection frees it; without one, DataLoader workers on a 96-CPU host grew
    # to hundreds of threads each and hit the pod's thread limit. A full collection on every
    # call doubled the epoch time, so collect every 4th call (output is unchanged, checked).
    global _opus_calls
    _opus_calls += 1
    if _opus_calls % 4 == 0:
        __import__("gc").collect()
    return y[: len(x)]


_opus_calls = 0


CONDITIONS = {"clean": lambda x: x, "phone band": phone_band, "opus 16k": opus}


def rates(score, y, thr):
    spoof, bona = score[y == 1], score[y == 0]
    return {"caught": float((spoof >= thr).mean()), "false_alarm": float((bona >= thr).mean())}


def eer(score, y):
    best = (1.0, 0.0)
    for t in np.unique(score):
        fa = (score[y == 0] >= t).mean()
        miss = (score[y == 1] < t).mean()
        if abs(fa - miss) < best[0]:
            best = (abs(fa - miss), (fa + miss) / 2)
    return float(best[1])


def main():
    data = sys.argv[1]
    rows = [l.strip().split("\t") for l in open(os.path.join(data, "protocol.tsv"))]
    cache = os.path.join(data, "features-v1.npz")
    if os.path.exists(cache):
        z = np.load(cache, allow_pickle=True)
        feats = z["feats"].item()
    else:
        feats = {}
        rng = np.random.default_rng(7)
        for i, (split, uid, attack, label) in enumerate(rows):
            x = load(os.path.join(data, split, uid + ".flac"))
            if split == "train":
                # each training item under one randomly chosen condition, both classes alike
                cond = list(CONDITIONS)[rng.integers(3)]
                feats[(split, uid, "aug")] = features(CONDITIONS[cond](x))
                feats[(split, uid, "clean")] = features(x)
            else:
                for cond, fn in CONDITIONS.items():
                    feats[(split, uid, cond)] = features(fn(x))
            if i % 1000 == 0:
                print(f"features {i} of {len(rows)}", flush=True)
        np.savez(cache, feats=np.array(feats, dtype=object))

    def split(name, cond):
        r = [x for x in rows if x[0] == name]
        X = np.array([feats[(name, u, cond)] for _, u, _, _ in r])
        y = np.array([1 if l == "spoof" else 0 for _, _, _, l in r])
        return X, y, [a for _, _, a, _ in r]

    Xc, yc, _ = split("train", "clean")
    Xa, ya, _ = split("train", "aug")
    X = np.vstack([Xc, Xa])
    y = np.concatenate([yc, ya])
    mu, sd = X.mean(0), X.std(0) + 1e-9
    # balance classes by repeating bona fide
    rep = max(1, int(round((y == 1).sum() / (y == 0).sum())))
    Xb = np.vstack([X[y == 1]] + [X[y == 0]] * rep)
    yb = np.concatenate([y[y == 1]] + [y[y == 0]] * rep)
    clf = MLPClassifier(hidden_layer_sizes=(HIDDEN,), alpha=1e-3, max_iter=300, random_state=0, early_stopping=True)
    clf.fit((Xb - mu) / sd, yb)

    def score(X):
        return clf.predict_proba((X - mu) / sd)[:, 1]

    # threshold on dev, all three conditions pooled, at 2% bona fide flagged
    dev = [split("dev", c) for c in CONDITIONS]
    ds = np.concatenate([score(d[0]) for d in dev])
    dy = np.concatenate([d[1] for d in dev])
    thr = float(np.quantile(ds[dy == 0], 0.98))
    report = {
        "data": "ASVspoof 2019 LA (Open Data Commons Attribution License), fixed sample, see protocol.tsv",
        "threshold": thr,
        "dev": {c: rates(score(d[0]), d[1], thr) | {"eer": eer(score(d[0]), d[1])} for c, d in zip(CONDITIONS, dev)},
        "held_out_eval": {},
        "held_out_by_attack_clean": {},
    }
    for c in CONDITIONS:
        Xe, ye, att = split("eval", c)
        s = score(Xe)
        report["held_out_eval"][c] = rates(s, ye, thr) | {"eer": eer(s, ye), "bona_fide": int((ye == 0).sum()), "synthetic": int((ye == 1).sum())}
        if c == "clean":
            att = np.array(att)
            for a in sorted(set(att) - {"-"}):
                report["held_out_by_attack_clean"][a] = float((s[att == a] >= thr).mean())
    print(json.dumps(report, indent=1))

    W1, b1 = clf.coefs_[0], clf.intercepts_[0]
    W2, b2 = clf.coefs_[1][:, 0], clf.intercepts_[1][0]

    def arr(name, v):
        v = np.asarray(v).reshape(-1)
        return f"pub static {name}: [f64; {len(v)}] = [\n" + ",\n".join(", ".join(repr(float(t)) for t in v[i : i + 6]) for i in range(0, len(v), 6)) + ",\n];\n"

    with open(os.path.join(ROOT, "crates/sentinel-core/model/voice_params.rs"), "w", newline="\n") as f:
        f.write("// Generated by scripts/voice/train.py. Do not edit.\n")
        f.write(f"pub const DIM: usize = {DIM};\npub const HIDDEN: usize = {HIDDEN};\npub const THRESHOLD: f64 = {thr!r};\npub const B2: f64 = {float(b2)!r};\n")
        f.write(arr("MEAN", mu) + arr("SCALE", sd) + arr("W1", W1) + arr("B1", b1) + arr("W2", W2))
    # parity vectors: a few real utterances, features and scores
    vec = []
    for split_name, uid, attack, label in rows[:2] + [r for r in rows if r[0] == "eval"][:2] + [r for r in rows if r[3] == "spoof"][:2]:
        x = load(os.path.join(data, split_name, uid + ".flac"))[: 16000]
        pcm = np.round(x * 32767).astype(int)
        xf = pcm / 32767.0
        vec.append({"id": uid, "label": label, "pcm16": pcm.tolist(), "features": features(xf).tolist(), "score": float(score(features(xf)[None])[0])})
    with open(os.path.join(ROOT, "crates/sentinel-core/testdata/voice-vectors.json"), "w", newline="\n") as f:
        json.dump(vec, f)
    with open(os.path.join(ROOT, "docs/voice-model-report.json"), "w", newline="\n") as f:
        json.dump(report, f, indent=1)


if __name__ == "__main__":
    main()
