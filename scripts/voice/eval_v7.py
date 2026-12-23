"""Score the voice models on the test sets, once, after training is final (docs/VOICE-V7-PLAN.md).

  python scripts/voice/eval_v7.py <voice-data> <report.json> [sets]

Sets: blind-v7 (CosyVoice2 clones of held-out VoxPopuli, MLS and LibriSpeech test-other speakers
against their real recordings; the blind test), then asv-eval and edge (reported, not blind).
A blind pair whose clone failed (v7/blind/failed-*.tsv) is left out on both sides and counted.
Each clip is loaded once and put through the five scored conditions (channels.EVAL); every model
scores the same audio. Models: v3 (shipped), v6 ft-xlsr (for comparison, if present), v7 ft-base
and ft-xlsr (wide-band and narrow-band thresholds). Two rules are applied mechanically and
written into the report: the plan's adoption rule on the blind test, and the signed milestone 5
target (docs/M1-SCOPE-CONFIRMATION.md) on asv-eval, clean.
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

SETS = ["blind-v7", "asv-eval", "edge"]
NAMES = [n for n, _ in channels.EVAL]
FULL = 6 * 16000
DOCS = os.path.join(os.path.dirname(__file__), "..", "..", "docs")
TARGET_FA = 0.02
SIGNED = {"caught_at_least": 0.80, "false_alarms_at_most": 0.02, "set": "asv-eval", "condition": "clean"}


def blind_items(root):
    failed = set()
    for f in glob.glob(os.path.join(root, "v7", "blind", "failed-*.tsv")):
        failed |= {l.strip() for l in open(f) if l.strip()}
    out = []
    for line in open(os.path.join(root, "v7", "blind", "pairs.tsv"), encoding="utf-8"):
        uid, corpus, spk, ref, real, _ = line.rstrip("\r\n").replace("\\", "/").split("\t")
        if uid in failed:
            continue
        out += [("real-" + uid, os.path.join(root, real), 0, corpus),
                ("clone-" + uid, os.path.join(root, "v7", "blind", "clone", uid + ".wav"), 1, corpus)]
    return out, len(failed)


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
    for name, p in (("v6 ft-xlsr", os.path.join(root, "v6", "models", "ft-xlsr.pt")),
                    ("v7 ft-base", os.path.join(root, "v7", "models", "ft-base.pt")),
                    ("v7 ft-xlsr", os.path.join(root, "v7", "models", "ft-xlsr.pt"))):
        if os.path.exists(p):
            fts[name], thr[name] = load_ft(p, dev)
    print("models", json.dumps(thr), flush=True)
    rep = {"conditions": NAMES, "thresholds": thr, "sets": {}}
    for st in sets:
        failed = 0
        if st == "blind-v7":
            its, failed = blind_items(root)
        else:
            its = items(root, st)
        absent = [i for i in its if not os.path.exists(i[1])]
        its = [i for i in its if os.path.exists(i[1])]
        if st == "blind-v7" and absent:
            raise SystemExit(f"blind test incomplete: {len(absent)} clips missing, e.g. {absent[0][1]}")
        y = np.array([i[2] for i in its])
        g = np.array([i[3] for i in its])
        S = {k: np.zeros((len(its), len(NAMES))) for k in thr}
        NB = np.zeros((len(its), len(NAMES)), bool)
        with torch.no_grad():
            for n, (_, path, _, _) in enumerate(its):
                x0 = load16(path)
                for c, (_, fn) in enumerate(channels.EVAL):
                    x = fn(x0)[:FULL]
                    NB[n, c] = channels.narrowband(x)
                    S["v3 (shipped)"][n, c] = float(v3(torch.from_numpy(lfb(x).astype(np.float32))[None, None]))
                    xn = torch.from_numpy(norm(x))[None].to(dev)
                    for k, m in fts.items():
                        S[k][n, c] = float(m(xn).float())
                if n % 500 == 0:
                    print(f"{st}: {n} of {len(its)}", flush=True)
        rep["sets"][st] = {"real": int((y == 0).sum()), "synthetic": int((y == 1).sum()), "pairs_left_out_clone_failed": failed,
                           "share_narrow_by_condition": {NAMES[c]: round(float(NB[:, c].mean()), 4) for c in range(len(NAMES))}}
        for k in thr:
            F = np.where(NB, S[k] > thr[k]["narrow"], S[k] > thr[k]["wide"])
            r = {}
            for c, cn in enumerate(NAMES):
                r[cn] = {"caught": round(float(F[y == 1, c].mean()), 4), "false_alarms": round(float(F[y == 0, c].mean()), 4),
                         "false_alarm_count": int(F[y == 0, c].sum()), "eer": round(eer(y, S[k][:, c]), 4)}
            r["clean_by_group"] = {grp: {"caught": round(float(F[(g == grp) & (y == 1), 0].mean()), 3) if ((g == grp) & (y == 1)).any() else None,
                                         "false_alarms": round(float(F[(g == grp) & (y == 0), 0].mean()), 3) if ((g == grp) & (y == 0)).any() else None}
                                   for grp in sorted(set(g))}
            rep["sets"][st][k] = r
            print(st, k, json.dumps({c: r[c] for c in NAMES}), flush=True)
        json.dump(rep, open(report, "w", newline="\n"), indent=1)
    rep["adoption"], rep["signed_target"] = {}, {"rule": SIGNED}
    for k in thr:
        if not k.startswith("v7"):
            continue
        if "blind-v7" in rep["sets"]:
            b = rep["sets"]["blind-v7"]
            per = {c: {"false_alarms_ok": b[k][c]["false_alarms"] <= TARGET_FA,
                       "catches_more_than_v3": b[k][c]["caught"] > b["v3 (shipped)"][c]["caught"]} for c in NAMES}
            rep["adoption"][k] = {"passes": all(v["false_alarms_ok"] and v["catches_more_than_v3"] for v in per.values()), "by_condition": per}
        if "asv-eval" in rep["sets"]:
            r = rep["sets"]["asv-eval"][k]["clean"]
            rep["signed_target"][k] = {"caught": r["caught"], "false_alarms": r["false_alarms"],
                                       "meets": r["caught"] >= SIGNED["caught_at_least"] and r["false_alarms"] <= SIGNED["false_alarms_at_most"]}
    print("adoption", json.dumps({k: v["passes"] for k, v in rep["adoption"].items()}), flush=True)
    print("signed target", json.dumps({k: v["meets"] for k, v in rep["signed_target"].items() if k != "rule"}), flush=True)
    json.dump(rep, open(report, "w", newline="\n"), indent=1)


if __name__ == "__main__":
    main()
