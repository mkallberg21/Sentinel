"""Score the shipped v3 model and the v4 candidates on the test sets (docs/VOICE-V4-PLAN.md).

  python scripts/voice/eval_v4.py <voice-data> <report.json>

Test sets (features from extract_v4.py): blind-parler (the blind test), asv-eval (ASVspoof 2019
attacks A07 to A19; informed earlier choices), edge (Microsoft Edge voices; informed the data
decision). Each model uses the threshold chosen on its own dev data. Per set and condition:
share of synthetic clips caught, share of real clips flagged, equal error rate; per generator
or attack for clean audio. Run once, after training is final.
"""
import json
import os
import sys

import numpy as np
import torch

sys.path.insert(0, os.path.dirname(__file__))
from train_cnn import Net  # noqa: E402
from train_v4 import SSLHead, eer, scores  # noqa: E402

SETS = ["blind-parler", "asv-eval", "edge"]
CONDS = ["clean", "phone band", "opus 16k"]


def load_models(root):
    ms = {}
    v3 = Net(np.zeros(60), np.ones(60))
    v3.load_state_dict(torch.load(os.path.join(root, "lfb", "voice-cnn.pt"), map_location="cpu"))
    thr3 = json.load(open(os.path.join(os.path.dirname(__file__), "..", "..", "docs", "voice-model-v3-report.json")))["threshold"]
    ms["v3 (shipped)"] = ("lfb", v3, thr3)
    for name, kind in (("cnn", "lfb"), ("ssl", "ssl")):
        p = os.path.join(root, "v4", "models", name + ".pt")
        if not os.path.exists(p):
            continue
        ck = torch.load(p, map_location="cpu")
        m = Net(np.zeros(60), np.ones(60)) if name == "cnn" else SSLHead(np.zeros((13, 768)), np.ones((13, 768)))
        m.load_state_dict(ck["state"])
        ms[f"v4-{name}"] = (kind, m, ck["threshold"])
    return ms


def main():
    root, out = sys.argv[1:3]
    torch.set_num_threads(os.cpu_count() or 4)
    ms = load_models(root)
    rep = {"sets": {}, "thresholds": {k: v[2] for k, v in ms.items()}}
    for st in SETS:
        rep["sets"][st] = {}
        for name, (kind, m, thr) in ms.items():
            p = os.path.join(root, "v4", "feat", f"{kind}-{st}.npz")
            if not os.path.exists(p):
                continue
            d = np.load(p)
            y, g = d["y"], d["group"].astype(str)
            r = {"real": int((y == 0).sum()), "synthetic": int((y == 1).sum())}
            for c, cn in enumerate(CONDS):
                s = scores(m, d["X"], c)
                r[cn] = {"caught": round(float((s[y == 1] > thr).mean()), 4),
                         "false_alarms": round(float((s[y == 0] > thr).mean()), 4), "eer": round(eer(y, s), 4)}
                if c == 0 and len(set(g[y == 1])) > 1:
                    r["clean_caught_by_group"] = {k: round(float((s[(g == k) & (y == 1)] > thr).mean()), 3)
                                                  for k in sorted(set(g[y == 1]))}
            rep["sets"][st][name] = r
            print(st, name, json.dumps({k: r[k] for k in CONDS}), flush=True)
    json.dump(rep, open(out, "w", newline="\n"), indent=1)


if __name__ == "__main__":
    main()
