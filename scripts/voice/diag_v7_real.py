"""Why do real Multilingual LibriSpeech clips set off the v7 (and v6) detectors?

  python scripts/voice/diag_v7_real.py <voice-data with v7/blind/real> <v7 results dir> <v6 models dir> <out.json>

Diagnosis only, after the fact: scores the 600 real clips of the v7 blind test (clean
condition, the same pipeline as eval_v7.py: first 6 s, per-clip normalisation, the band
threshold) with v6 ft-xlsr and v7 ft-xlsr on the CPU, first checks that it reproduces the
false-alarm counts the pod reported, then describes each clip (length, level, clipping, share
of energy above 4.6 kHz, upper band edge, silence share) and compares flagged with unflagged
clips, by corpus and by speaker. These are blind-test clips: nothing here may tune a model or
a threshold; a later round needs a new blind test.
"""
import json
import os
import sys

import numpy as np
import torch

sys.path.insert(0, os.path.dirname(__file__))
import channels  # noqa: E402
from eval_v6 import load_ft  # noqa: E402
from extract_v4 import load16  # noqa: E402
from train_v5 import norm  # noqa: E402

FULL = 6 * 16000


def describe(x):
    x = np.asarray(x, np.float64)
    X = np.abs(np.fft.rfft(x)) ** 2
    f = np.fft.rfftfreq(len(x), 1 / 16000)
    tot = X.sum() + 1e-20
    cum = np.cumsum(X) / tot
    frame = 400
    n = len(x) // frame
    rms = np.sqrt((x[: n * frame].reshape(n, frame) ** 2).mean(1) + 1e-20)
    return {
        "seconds": round(len(x) / 16000, 2),
        "rms_db": round(float(20 * np.log10(np.sqrt((x ** 2).mean()) + 1e-12)), 1),
        "peak": round(float(np.abs(x).max()), 3),
        "clipped_share": round(float((np.abs(x) > 0.99).mean()), 5),
        "share_above_4k6": round(float(X[f >= 4600].sum() / tot), 5),
        "edge_99_hz": int(f[np.searchsorted(cum, 0.99)]),
        "edge_999_hz": int(f[min(np.searchsorted(cum, 0.999), len(f) - 1)]),
        "silent_share": round(float((20 * np.log10(rms) < -50).mean()), 3),
        "narrow": bool(channels.narrowband(x)),
    }


def main():
    root, res, v6dir, out = sys.argv[1:5]
    torch.set_num_threads(max(1, (os.cpu_count() or 4) - 2))
    models = {"v6 ft-xlsr": load_ft(os.path.join(v6dir, "ft-xlsr.pt"), "cpu"),
              "v7 ft-xlsr": load_ft(os.path.join(res, "models", "ft-xlsr.pt"), "cpu")}
    rows = []
    for line in open(os.path.join(res, "blind", "pairs.tsv"), encoding="utf-8"):
        uid, corpus, spk, _, real, _ = line.rstrip("\r\n").split("\t")
        x = load16(os.path.join(root, real))[:FULL]
        d = describe(x)
        xn = torch.from_numpy(norm(x))[None]
        with torch.no_grad():
            for k, (m, thr) in models.items():
                s = float(m(xn).float())
                d[k] = {"score": round(s, 3), "flagged": s > (thr["narrow"] if d["narrow"] else thr["wide"])}
        rows.append({"uid": uid, "corpus": corpus, "speaker": spk, **d})
        if len(rows) % 50 == 0:
            print(f"{len(rows)} of 600", flush=True)
    rep = {"clips": rows, "by_corpus": {}, "by_speaker": {}, "compare": {}}
    for k in models:
        for c in ("voxpopuli", "mls", "librispeech"):
            r = [x for x in rows if x["corpus"] == c]
            rep["by_corpus"].setdefault(k, {})[c] = sum(x[k]["flagged"] for x in r)
        mls = [x for x in rows if x["corpus"] == "mls"]
        spk = {}
        for x in mls:
            spk.setdefault(x["speaker"], [0, 0])
            spk[x["speaker"]][0] += x[k]["flagged"]
            spk[x["speaker"]][1] += 1
        rep["by_speaker"][k] = {s: v for s, v in sorted(spk.items(), key=lambda kv: -kv[1][0]) if v[0]}
        cmp = {}
        for feat in ("seconds", "rms_db", "peak", "clipped_share", "share_above_4k6", "edge_99_hz", "edge_999_hz", "silent_share"):
            for c in ("mls", "librispeech", "voxpopuli"):
                f1 = [x[feat] for x in rows if x["corpus"] == c and x[k]["flagged"]]
                f0 = [x[feat] for x in rows if x["corpus"] == c and not x[k]["flagged"]]
                cmp.setdefault(feat, {})[c] = {"flagged_median": float(np.median(f1)) if f1 else None,
                                               "unflagged_median": float(np.median(f0)) if f0 else None}
        rep["compare"][k] = cmp
    json.dump(rep, open(out, "w", newline="\n"), indent=1)
    print("flagged by corpus (pod reported, clean: v6 mls 9, vox 1, libri 0; v7 mls 14, vox 1, libri 0)")
    print(json.dumps(rep["by_corpus"]))
    for k in models:
        print(k, "MLS speakers with flags:", json.dumps(rep["by_speaker"][k]))
        for feat, v in rep["compare"][k].items():
            print(f"  {feat:16s} mls flagged {v['mls']['flagged_median']}  unflagged {v['mls']['unflagged_median']}  |  libri {v['librispeech']['unflagged_median']}  vox {v['voxpopuli']['unflagged_median']}")


if __name__ == "__main__":
    main()
