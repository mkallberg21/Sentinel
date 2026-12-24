"""Score the voice v9 candidate on the test sets, once, after training is final (docs/VOICE-V9-PLAN.md).

  python scripts/voice/eval_v9.py <voice-data> <report.json> [sets]

Sets: blind-v9, then asv-eval and edge (reported, not blind). blind-v9 is
  - the audiobook pairs of <voice-data>/v9/blind/pairs.tsv (real clip and its clone, clone in
    v9/blind/clone/<uid>.wav; a pair whose clone failed is left out and counted), and
  - the real Earnings-21 call windows of <voice-data>/v9/blind/calls.tsv (real only, never cloned).
Models: v3 (shipped), v7 ft-xlsr and v8 ft-xlsr (comparison, if present) and v9 ft-xlsr.

Strata, chosen from the audio and the lists alone before any model scores them: the real calls,
and the band-limited real clips (under STRATUM_SHARE of clean energy above 4.6 kHz, as in v8).
The adoption rule, applied mechanically: in every condition on blind-v9, at most 2% of all real
clips, at most 2% of the real calls and at most 2% of the band-limited stratum flagged, and more
synthetic clips caught than v3. An empty stratum fails. The signed milestone 5 target is checked on
asv-eval, clean.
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
from eval_v8 import DOCS, FULL, NAMES, SIGNED, STRATUM_SHARE, TARGET_FA, high_share, rates  # noqa: E402
from extract_lfb import lfb  # noqa: E402
from extract_v4 import items, load16  # noqa: E402
from train_cnn import Net  # noqa: E402
from train_v4 import eer  # noqa: E402
from train_v5 import norm  # noqa: E402

SETS = ["blind-v9", "asv-eval", "edge"]
CANDIDATE = "v9 ft-xlsr"


def blind_items(root):
    b = os.path.join(root, "v9", "blind")
    failed = set()
    for f in glob.glob(os.path.join(b, "failed-*.tsv")):
        failed |= {l.strip() for l in open(f) if l.strip()}
    out = []
    for line in open(os.path.join(b, "pairs.tsv"), encoding="utf-8"):
        uid, corpus, spk, ref, real, _ = line.rstrip("\r\n").replace("\\", "/").split("\t")
        if uid in failed:
            continue
        out += [("real-" + uid, os.path.join(root, real), 0, corpus),
                ("clone-" + uid, os.path.join(b, "clone", uid + ".wav"), 1, corpus)]
    for line in open(os.path.join(b, "calls.tsv"), encoding="utf-8"):
        uid, corpus, call, start, real = line.rstrip("\r\n").replace("\\", "/").split("\t")
        out.append(("real-" + uid, os.path.join(root, real), 0, corpus))
    return out, len(failed)


def adoption(b, k):
    per = {}
    for c in NAMES:
        calls = b[k][c]["real_calls"]["false_alarms"]
        strat = b[k][c]["band_limited_real"]["false_alarms"]
        per[c] = {"false_alarms_ok": b[k][c]["false_alarms"] <= TARGET_FA,
                  "real_calls_ok": calls is not None and calls <= TARGET_FA,
                  "band_limited_ok": strat is not None and strat <= TARGET_FA,
                  "catches_more_than_v3": b[k][c]["caught"] > b["v3 (shipped)"][c]["caught"]}
    return {"passes": all(all(v.values()) for v in per.values()), "by_condition": per}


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
    for name, rnd in (("v7 ft-xlsr", "v7"), ("v8 ft-xlsr", "v8"), (CANDIDATE, "v9")):
        p = os.path.join(root, rnd, "models", "ft-xlsr.pt")
        if os.path.exists(p):
            fts[name], thr[name] = load_ft(p, dev)
    if CANDIDATE not in fts and os.environ.get("EVAL_V9_SMOKE") != "1":
        raise SystemExit("no v9 model")
    print("models", json.dumps(thr), flush=True)
    rep = {"conditions": NAMES, "thresholds": thr, "stratum_share_above_4600_hz_under": STRATUM_SHARE, "sets": {}}
    for st in sets:
        its, failed = blind_items(root) if st == "blind-v9" else (items(root, st), 0)
        absent = [i for i in its if not os.path.exists(i[1])]
        its = [i for i in its if os.path.exists(i[1])]
        if st == "blind-v9" and absent:
            raise SystemExit(f"blind test incomplete: {len(absent)} clips missing, e.g. {absent[0][1]}")
        y = np.array([i[2] for i in its])
        g = np.array([i[3] for i in its])
        S = {k: np.zeros((len(its), len(NAMES))) for k in thr}
        NB = np.zeros((len(its), len(NAMES)), bool)
        share = np.zeros(len(its))
        with torch.no_grad():
            for n, (_, path, _, _) in enumerate(its):
                x0 = load16(path)
                if np.abs(x0).max(initial=0) > 1.5:
                    raise SystemExit(f"{path}: peak far above full scale (F-30)")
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
        calls = (y == 0) & (g == "earnings21")
        rep["sets"][st] = {"real": int((y == 0).sum()), "synthetic": int((y == 1).sum()), "pairs_left_out_clone_failed": failed,
                           "band_limited_real": int(stratum.sum()), "real_calls": int(calls.sum()),
                           "share_narrow_by_condition": {NAMES[c]: round(float(NB[:, c].mean()), 4) for c in range(len(NAMES))}}
        for k in thr:
            F = np.where(NB, S[k] > thr[k]["narrow"], S[k] > thr[k]["wide"])
            r = {}
            for c, cn in enumerate(NAMES):
                r[cn] = rates(F[:, c], y) | {"eer": round(eer(y, S[k][:, c]), 4) if (y == 1).any() else None}
                r[cn]["band_limited_real"] = rates(F[:, c], y, stratum)
                r[cn]["real_calls"] = rates(F[:, c], y, calls)
            r["clean_by_group"] = {grp: rates(F[:, 0], y, g == grp) for grp in sorted(set(g))}
            rep["sets"][st][k] = r
            print(st, k, json.dumps({c: {kk: r[c][kk] for kk in ("caught", "false_alarms")} for c in NAMES}), flush=True)
        json.dump(rep, open(report, "w", newline="\n"), indent=1)
    rep["adoption"], rep["signed_target"] = {}, {"rule": SIGNED}
    if CANDIDATE in thr:
        if "blind-v9" in rep["sets"]:
            rep["adoption"][CANDIDATE] = adoption(rep["sets"]["blind-v9"], CANDIDATE)
        if "asv-eval" in rep["sets"]:
            r = rep["sets"]["asv-eval"][CANDIDATE]["clean"]
            rep["signed_target"][CANDIDATE] = {"caught": r["caught"], "false_alarms": r["false_alarms"],
                                               "meets": r["caught"] >= SIGNED["caught_at_least"] and r["false_alarms"] <= SIGNED["false_alarms_at_most"]}
    print("adoption", json.dumps({k: v["passes"] for k, v in rep["adoption"].items()}), flush=True)
    print("signed target", json.dumps({k: v["meets"] for k, v in rep["signed_target"].items() if k != "rule"}), flush=True)
    json.dump(rep, open(report, "w", newline="\n"), indent=1)


if __name__ == "__main__":
    main()
