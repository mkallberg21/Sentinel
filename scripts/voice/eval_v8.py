"""Score the voice v8 candidate on the test sets, once, after training is final (docs/VOICE-V8-PLAN.md).

  python scripts/voice/eval_v8.py <voice-data> <report.json> [sets]

Sets: blind-v8 (the new held-out speakers and the clone system absent from all training;
<voice-data>/v8/blind/pairs.tsv, same layout as v7's), then asv-eval and edge (reported, not blind).
Models: v3 (shipped), v7 ft-xlsr (comparison, if present) and v8 ft-xlsr.

The band-limited real stratum is chosen from the audio alone, before any model scores it: real
blind clips with under STRATUM_SHARE of their clean energy above 4.6 kHz. It is reported as its own
group in every condition. The adoption rule is v7's plus the stratum, applied mechanically: in
every condition on blind-v8, at most 2% of real clips flagged, at most 2% of the stratum flagged,
and more synthetic clips caught than v3. The signed milestone 5 target is checked on asv-eval, clean.
"""
import glob
import json
import os
import sys

import numpy as np
import torch

sys.path.insert(0, os.path.dirname(__file__))
import channels  # noqa: E402
from eval_v6 import load_ft  # noqa: E402
from extract_lfb import lfb  # noqa: E402
from extract_v4 import items, load16  # noqa: E402
from train_cnn import Net  # noqa: E402
from train_v4 import eer  # noqa: E402
from train_v5 import norm  # noqa: E402

SETS = ["blind-v8", "asv-eval", "edge"]
NAMES = [n for n, _ in channels.EVAL]
FULL = 6 * 16000
DOCS = os.path.join(os.path.dirname(__file__), "..", "..", "docs")
TARGET_FA = 0.02
STRATUM_SHARE = 0.0025  # fixed in the plan before training
SIGNED = {"caught_at_least": 0.80, "false_alarms_at_most": 0.02, "set": "asv-eval", "condition": "clean"}


def high_share(x, from_hz=channels.NARROW_FROM_HZ):
    """Share of the clip's energy above from_hz (the diagnosis's measure)."""
    X = np.abs(np.fft.rfft(np.asarray(x, np.float64))) ** 2
    f = np.fft.rfftfreq(len(x), 1 / 16000)
    return float(X[f >= from_hz].sum() / (X.sum() + 1e-20))


def blind_items(root):
    failed = set()
    for f in glob.glob(os.path.join(root, "v8", "blind", "failed-*.tsv")):
        failed |= {l.strip() for l in open(f) if l.strip()}
    out = []
    for line in open(os.path.join(root, "v8", "blind", "pairs.tsv"), encoding="utf-8"):
        uid, corpus, spk, ref, real, _ = line.rstrip("\r\n").replace("\\", "/").split("\t")
        if uid in failed:
            continue
        out += [("real-" + uid, os.path.join(root, real), 0, corpus),
                ("clone-" + uid, os.path.join(root, "v8", "blind", "clone", uid + ".wav"), 1, corpus)]
    return out, len(failed)


def rates(F, y, mask=None):
    m = np.ones(len(y), bool) if mask is None else mask
    real, syn = m & (y == 0), m & (y == 1)
    return {"caught": round(float(F[syn].mean()), 4) if syn.any() else None,
            "false_alarms": round(float(F[real].mean()), 4) if real.any() else None,
            "false_alarm_count": int(F[real].sum()), "real": int(real.sum())}


def main():
    root, report = sys.argv[1:3]
    sets = sys.argv[3].split(",") if len(sys.argv) > 3 else SETS  # smoke tests only; the run scores all
    dev = "cuda" if torch.cuda.is_available() else "cpu"
    v3 = Net(np.zeros(60), np.ones(60))
    v3.load_state_dict(torch.load(os.path.join(root, "lfb", "voice-cnn.pt"), map_location="cpu"))
    v3.eval()
    t3 = json.load(open(os.path.join(DOCS, "voice-model-v3-report.json")))["threshold"]
    thr = {"v3 (shipped)": {"wide": t3, "narrow": t3}}
    fts = {}
    for name, p in (("v7 ft-xlsr", os.path.join(root, "v7", "models", "ft-xlsr.pt")),
                    ("v8 ft-xlsr", os.path.join(root, "v8", "models", "ft-xlsr.pt"))):
        if os.path.exists(p):
            fts[name], thr[name] = load_ft(p, dev)
    print("models", json.dumps(thr), flush=True)
    rep = {"conditions": NAMES, "thresholds": thr, "stratum_share_above_4600_hz_under": STRATUM_SHARE, "sets": {}}
    for st in sets:
        failed = 0
        its, failed = blind_items(root) if st == "blind-v8" else (items(root, st), 0)
        absent = [i for i in its if not os.path.exists(i[1])]
        its = [i for i in its if os.path.exists(i[1])]
        if st == "blind-v8" and absent:
            raise SystemExit(f"blind test incomplete: {len(absent)} clips missing, e.g. {absent[0][1]}")
        y = np.array([i[2] for i in its])
        g = np.array([i[3] for i in its])
        S = {k: np.zeros((len(its), len(NAMES))) for k in thr}
        NB = np.zeros((len(its), len(NAMES)), bool)
        share = np.zeros(len(its))
        with torch.no_grad():
            for n, (_, path, _, _) in enumerate(its):
                x0 = load16(path)
                share[n] = high_share(x0[:FULL])
                for c, (_, fn) in enumerate(channels.EVAL):
                    x = fn(x0)[:FULL]
                    NB[n, c] = channels.narrowband(x)
                    S["v3 (shipped)"][n, c] = float(v3(torch.from_numpy(lfb(x).astype(np.float32))[None, None]))
                    xn = torch.from_numpy(norm(x))[None].to(dev)
                    for k, m in fts.items():
                        S[k][n, c] = float(m(xn).float())
                if n % 500 == 0:
                    print(f"{st}: {n} of {len(its)}", flush=True)
        stratum = (y == 0) & (share < STRATUM_SHARE)
        rep["sets"][st] = {"real": int((y == 0).sum()), "synthetic": int((y == 1).sum()), "pairs_left_out_clone_failed": failed,
                           "band_limited_real": int(stratum.sum()),
                           "share_narrow_by_condition": {NAMES[c]: round(float(NB[:, c].mean()), 4) for c in range(len(NAMES))}}
        for k in thr:
            F = np.where(NB, S[k] > thr[k]["narrow"], S[k] > thr[k]["wide"])
            r = {}
            for c, cn in enumerate(NAMES):
                r[cn] = rates(F[:, c], y) | {"eer": round(eer(y, S[k][:, c]), 4)}
                r[cn]["band_limited_real"] = rates(F[:, c], y, stratum)
            r["clean_by_group"] = {grp: rates(F[:, 0], y, g == grp) for grp in sorted(set(g))}
            rep["sets"][st][k] = r
            print(st, k, json.dumps({c: {kk: r[c][kk] for kk in ("caught", "false_alarms")} for c in NAMES}), flush=True)
        json.dump(rep, open(report, "w", newline="\n"), indent=1)
    rep["adoption"], rep["signed_target"] = {}, {"rule": SIGNED}
    for k in thr:
        if not k.startswith("v8"):
            continue
        if "blind-v8" in rep["sets"]:
            b = rep["sets"]["blind-v8"]
            per = {}
            for c in NAMES:
                strat = b[k][c]["band_limited_real"]["false_alarms"]
                per[c] = {"false_alarms_ok": b[k][c]["false_alarms"] <= TARGET_FA,
                          # an empty stratum cannot show the change works: the rule then fails
                          "band_limited_ok": strat is not None and strat <= TARGET_FA,
                          "catches_more_than_v3": b[k][c]["caught"] > b["v3 (shipped)"][c]["caught"]}
            rep["adoption"][k] = {"passes": all(all(v.values()) for v in per.values()), "by_condition": per}
        if "asv-eval" in rep["sets"]:
            r = rep["sets"]["asv-eval"][k]["clean"]
            rep["signed_target"][k] = {"caught": r["caught"], "false_alarms": r["false_alarms"],
                                       "meets": r["caught"] >= SIGNED["caught_at_least"] and r["false_alarms"] <= SIGNED["false_alarms_at_most"]}
    print("adoption", json.dumps({k: v["passes"] for k, v in rep["adoption"].items()}), flush=True)
    print("signed target", json.dumps({k: v["meets"] for k, v in rep["signed_target"].items() if k != "rule"}), flush=True)
    json.dump(rep, open(report, "w", newline="\n"), indent=1)


if __name__ == "__main__":
    main()
