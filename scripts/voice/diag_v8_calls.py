"""Why do real Earnings-22 call recordings set off the v8 (and v7) detectors?

  python scripts/voice/diag_v8_calls.py <work dir> <earnings22 parquet dir> <v8 results dir> <v7 models dir> <out.json>

Diagnosis only, after the fact, on the CPU. Rebuilds the 200 real Earnings-22 clips of the v8
blind test from the pinned parquet shards exactly as prep_v8.py named and cut them (an id that
does not match is an error), scores them in the clean condition with v8 ft-xlsr and v7 ft-xlsr
(same pipeline as eval_v8.py: first 6 s, per-clip normalisation, the band threshold), first
checks that it reproduces the counts the pod reported (v8 91, v7 98 of 200), then describes each
clip and compares flagged with unflagged clips, overall and by call. These are blind-test clips:
nothing here may tune a model or a threshold; a later round needs a new blind test.
"""
import collections
import glob
import json
import os
import sys

import numpy as np
import torch

sys.path.insert(0, os.path.dirname(__file__))
import prep_v6  # noqa: E402
from diag_v7_real import describe  # noqa: E402
from eval_v6 import load_ft  # noqa: E402
from extract_v4 import load16  # noqa: E402
from prep_v6 import short  # noqa: E402
from prep_v8 import earnings_rows  # noqa: E402
from train_v5 import norm  # noqa: E402

FULL = 6 * 16000
POD = {"v8 ft-xlsr": 91, "v7 ft-xlsr": 98}


def more(x):
    """Call-audio features beyond diag_v7_real.describe."""
    x = np.asarray(x, np.float64)
    X = np.abs(np.fft.rfft(x)) ** 2
    f = np.fft.rfftfreq(len(x), 1 / 16000)
    tot = X.sum() + 1e-20
    frame = 400
    n = len(x) // frame
    fr = x[: n * frame].reshape(n, frame)
    db = 20 * np.log10(np.sqrt((fr ** 2).mean(1) + 1e-20))
    spec = np.abs(np.fft.rfft(fr * np.hanning(frame), axis=1)) ** 2 + 1e-20
    flat = np.exp(np.log(spec).mean(1)) / spec.mean(1)
    zero_run = 0
    run = 0
    for v in (np.abs(x) < 1e-6):
        run = run + 1 if v else 0
        if run == 160:  # 10 ms of digital silence inside the clip: a dropout or a gate
            zero_run += 1
    return {
        "share_below_300": round(float(X[f < 300].sum() / tot), 4),
        "share_300_3400": round(float(X[(f >= 300) & (f < 3400)].sum() / tot), 4),
        "share_above_3400": round(float(X[f >= 3400].sum() / tot), 5),
        "noise_floor_db": round(float(np.percentile(db, 10)), 1),
        "dynamic_range_db": round(float(np.percentile(db, 90) - np.percentile(db, 10)), 1),
        "flatness_median": round(float(np.median(flat)), 4),
        "dropouts_10ms": zero_run,
    }


def main():
    work, e22, res, v7dir, out = sys.argv[1:6]
    torch.set_num_threads(max(1, (os.cpu_count() or 4) - 2))
    pairs = [l.rstrip("\r\n").split("\t") for l in open(os.path.join(res, "blind", "pairs.tsv"), encoding="utf-8")]
    want = {p[0]: p for p in pairs if p[1] == "earnings22"}
    files = sorted(glob.glob(os.path.join(e22, "test-*.parquet")))
    wanted, call_of = {}, {}
    for p, i, seg, call, _ in earnings_rows(files):
        cid = "ea-" + short("b8" + f"{os.path.basename(p)}#{i}")
        if cid in want:
            wanted[(p, i)] = want[cid][4]
            call_of[cid] = call
    missing = set(want) - set(call_of)
    if missing:
        raise SystemExit(f"{len(missing)} blind clips not found in the shards (ids do not match prep_v8.py)")
    prep_v6.SECONDS = 6
    prep_v6.write_clips(work, wanted)
    models = {"v8 ft-xlsr": load_ft(os.path.join(res, "models", "ft-xlsr.pt"), "cpu"),
              "v7 ft-xlsr": load_ft(os.path.join(v7dir, "ft-xlsr.pt"), "cpu")}
    rows = []
    for uid, p in want.items():
        x = load16(os.path.join(work, p[4]))[:FULL]
        d = {**describe(x), **more(x)}
        xn = torch.from_numpy(norm(x))[None]
        with torch.no_grad():
            for k, (m, thr) in models.items():
                s = float(m(xn).float())
                d[k] = {"score": round(s, 3), "flagged": s > (thr["narrow"] if d["narrow"] else thr["wide"])}
        rows.append({"uid": uid, "call": call_of[uid], **d})
        if len(rows) % 50 == 0:
            print(f"{len(rows)} of {len(want)}", flush=True)
    rep = {"reproduced": {}, "by_call": {}, "compare": {}, "clips": rows}
    feats = [k for k in rows[0] if k not in ("uid", "call", "narrow", *models)]
    for k in models:
        rep["reproduced"][k] = {"here": sum(r[k]["flagged"] for r in rows), "pod": POD[k]}
        calls = collections.defaultdict(lambda: [0, 0])
        for r in rows:
            calls[r["call"]][0] += r[k]["flagged"]
            calls[r["call"]][1] += 1
        rep["by_call"][k] = dict(sorted(calls.items(), key=lambda kv: -kv[1][0] / kv[1][1]))
        f1 = [r for r in rows if r[k]["flagged"]]
        f0 = [r for r in rows if not r[k]["flagged"]]
        rep["compare"][k] = {ft: {"flagged_median": float(np.median([r[ft] for r in f1])) if f1 else None,
                                  "unflagged_median": float(np.median([r[ft] for r in f0])) if f0 else None}
                             for ft in feats}
        rep["compare"][k]["narrow_share"] = {"flagged": round(float(np.mean([r["narrow"] for r in f1])), 3) if f1 else None,
                                             "unflagged": round(float(np.mean([r["narrow"] for r in f0])), 3) if f0 else None}
    json.dump(rep, open(out, "w", newline="\n", encoding="utf-8"), indent=1)
    print("reproduced:", json.dumps(rep["reproduced"]))
    for k in models:
        allc = rep["by_call"][k]
        print(k, f"calls: {len(allc)}; all clips flagged in {sum(1 for v in allc.values() if v[0] == v[1])}, "
                 f"none in {sum(1 for v in allc.values() if v[0] == 0)}")
        for ft, v in rep["compare"][k].items():
            print(f"  {ft:18s} flagged {v['flagged_median'] if 'flagged_median' in v else v['flagged']}  "
                  f"unflagged {v['unflagged_median'] if 'unflagged_median' in v else v['unflagged']}")


if __name__ == "__main__":
    main()
