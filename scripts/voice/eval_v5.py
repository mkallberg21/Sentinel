"""Score every voice model on the test sets, once, after training is final (docs/VOICE-V5-PLAN.md).

  python scripts/voice/eval_v5.py <voice-data> <report.json>

Sets: blind-v5 (Chatterbox clones of held-out people against their real recordings; the blind
test), blind-parler, asv-eval and edge (reported, not blind). Each clip is loaded once and put
through the three conditions (clean, phone band, Opus 16 kbit/s); every model scores the same
audio. Models: v3 (shipped), v4-ssl, v5-frozen (v4-ssl's design retrained on v5 data, if present),
ft-base and ft-xlsr (if present); each uses the threshold chosen on its own dev data.
"""
import json
import os
import sys

import numpy as np
import torch

sys.path.insert(0, os.path.dirname(__file__))
from extract_lfb import lfb  # noqa: E402
from extract_v4 import CONDS, items, load16  # noqa: E402
from train_cnn import Net  # noqa: E402
from train_v4 import SSLHead, eer  # noqa: E402
from train_v5 import MODELS, Detector, norm  # noqa: E402

SETS = ["blind-v5", "blind-parler", "asv-eval", "edge"]
COND_NAMES = ["clean", "phone band", "opus 16k"]
FULL = 6 * 16000
DOCS = os.path.join(os.path.dirname(__file__), "..", "..", "docs")


def blind_v5_items(root):
    out = []
    for line in open(os.path.join(root, "v5", "blind", "pairs.tsv"), encoding="utf-8"):
        uid, grp, spk, ref, real, _ = line.rstrip("\r\n").replace("\\", "/").split("\t")
        out += [("real-" + uid, os.path.join(root, real), 0, grp),
                ("clone-" + uid, os.path.join(root, "v5", "blind", "clone", uid + ".wav"), 1, grp)]
    return out


def main():
    root, report = sys.argv[1:3]
    dev = "cuda" if torch.cuda.is_available() else "cpu"
    # frozen-feature models share one wav2vec2-base pass
    from transformers import Wav2Vec2Model

    from extract_ssl import REVISION
    w2v = Wav2Vec2Model.from_pretrained("facebook/wav2vec2-base", revision=REVISION).eval().to(dev)
    v3 = Net(np.zeros(60), np.ones(60))
    v3.load_state_dict(torch.load(os.path.join(root, "lfb", "voice-cnn.pt"), map_location="cpu"))
    v3.eval()
    thr = {"v3 (shipped)": json.load(open(os.path.join(DOCS, "voice-model-v3-report.json")))["threshold"]}
    heads = {}
    for name, p in (("v4-ssl", os.path.join(root, "v4", "models", "ssl.pt")), ("v5-frozen", os.path.join(root, "v5", "models", "ssl.pt"))):
        if os.path.exists(p):
            ck = torch.load(p, map_location="cpu")
            m = SSLHead(np.zeros((13, 768)), np.ones((13, 768)))
            m.load_state_dict(ck["state"])
            heads[name] = m.eval()
            thr[name] = ck["threshold"]
    fts = {}
    for k in MODELS:
        p = os.path.join(root, "v5", "models", f"ft-{k}.pt")
        if os.path.exists(p):
            ck = torch.load(p, map_location="cpu")
            m = Detector(*MODELS[k])
            m.load_state_dict({n: v.float() for n, v in ck["state"].items()})
            fts[f"ft-{k}"] = m.eval().to(dev)
            thr[f"ft-{k}"] = ck["threshold"]
    print("models", list(thr), flush=True)
    rep = {"thresholds": thr, "sets": {}}
    for st in SETS:
        its = blind_v5_items(root) if st == "blind-v5" else items(root, st)
        its = [i for i in its if os.path.exists(i[1])]
        y = np.array([i[2] for i in its])
        g = np.array([i[3] for i in its])
        S = {k: np.zeros((len(its), 3)) for k in thr}
        with torch.no_grad():
            for n, (_, path, _, _) in enumerate(its):
                x0 = load16(path)
                for c in range(3):
                    x = CONDS[c](x0)[:FULL]
                    f = torch.from_numpy(lfb(x).astype(np.float32))[None, None]
                    S["v3 (shipped)"][n, c] = float(v3(f))
                    xn = torch.from_numpy(norm(x))[None].to(dev)
                    if heads:
                        hs = w2v(xn, output_hidden_states=True).hidden_states
                        feat = torch.stack([t[0].mean(0) for t in hs]).float().cpu()[None]
                        for k, m in heads.items():
                            S[k][n, c] = float(m(feat))
                    for k, m in fts.items():
                        S[k][n, c] = float(m(xn).float())
                if n % 500 == 0:
                    print(f"{st}: {n} of {len(its)}", flush=True)
        rep["sets"][st] = {"real": int((y == 0).sum()), "synthetic": int((y == 1).sum())}
        for k in thr:
            r = {}
            for c, cn in enumerate(COND_NAMES):
                s = S[k][:, c]
                r[cn] = {"caught": round(float((s[y == 1] > thr[k]).mean()), 4),
                         "false_alarms": round(float((s[y == 0] > thr[k]).mean()), 4), "eer": round(eer(y, s), 4)}
            r["clean_by_group"] = {grp: {"caught": round(float((S[k][(g == grp) & (y == 1), 0] > thr[k]).mean()), 3) if ((g == grp) & (y == 1)).any() else None,
                                         "false_alarms": round(float((S[k][(g == grp) & (y == 0), 0] > thr[k]).mean()), 3) if ((g == grp) & (y == 0)).any() else None}
                                   for grp in sorted(set(g))}
            rep["sets"][st][k] = r
            print(st, k, json.dumps({c: r[c] for c in COND_NAMES}), flush=True)
        json.dump(rep, open(report, "w", newline="\n"), indent=1)


if __name__ == "__main__":
    main()
