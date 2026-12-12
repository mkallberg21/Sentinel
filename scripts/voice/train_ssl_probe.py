"""Voice-model probe: does a pretrained speech model's representation separate real voices
from cloned ones better than the shipped CNN (v3) on the held-out attacks?

  python scripts/voice/train_ssl_probe.py <dir with ssl-*-clean.npz> <report.json>

For each of the 13 wav2vec 2.0 layers, a standardised logistic regression is trained on
the training set. The layer, and the threshold that keeps false alarms at 2% or less, are
chosen on the dev set only; the eval set (attacks A07 to A19, never seen in training) is
scored once with those choices. Reports equal error rate, the share of cloned clips caught
at the chosen threshold and its false alarms, and the catch rate per attack.
"""
import json
import sys

import numpy as np
from sklearn.linear_model import LogisticRegression
from sklearn.preprocessing import StandardScaler


def eer(y, s):
    o = np.argsort(-s)
    y = y[o]
    tp = np.cumsum(y) / max(y.sum(), 1)
    fp = np.cumsum(1 - y) / max((1 - y).sum(), 1)
    i = np.argmin(np.abs((1 - tp) - fp))
    return float(((1 - tp[i]) + fp[i]) / 2)


def at_far(y, s, far=0.02):
    """Threshold on bona fide scores so at most `far` of them are at or above it."""
    real = np.sort(np.asarray(s, np.float64)[y == 0])[::-1]
    k = int(np.floor(far * len(real)))
    # a clip is flagged when its score is strictly above this (scores may be float32,
    # where adding a tiny margin is lost)
    return float(real[k]) if k < len(real) else float(real[-1])


def rates(y, s, t):
    s = np.asarray(s, np.float64)
    return float((s[y == 1] > t).mean()), float((s[y == 0] > t).mean())


def main():
    d, out = sys.argv[1:3]
    load = lambda s: np.load(f"{d}/ssl-{s}-clean.npz")  # noqa: E731
    tr, dv, ev = load("train"), load("dev"), load("eval")
    layers = []
    for L in range(13):
        sc = StandardScaler().fit(tr["X"][:, L].astype(np.float32))
        clf = LogisticRegression(C=0.1, max_iter=2000, class_weight="balanced")
        clf.fit(sc.transform(tr["X"][:, L].astype(np.float32)), tr["y"])
        s_dev = clf.decision_function(sc.transform(dv["X"][:, L].astype(np.float32)))
        t = at_far(dv["y"], s_dev)
        caught, fa = rates(dv["y"], s_dev, t)
        layers.append({"layer": L, "dev_eer": eer(dv["y"], s_dev), "dev_caught_at_2pct": caught, "model": (sc, clf), "t": t})
        print(f"layer {L:2d}: dev EER {layers[-1]['dev_eer']:.4f}, caught {caught:.3f} at {fa:.3f} false alarms", flush=True)
    best = max(layers, key=lambda r: (r["dev_caught_at_2pct"], -r["dev_eer"]))
    sc, clf = best["model"]
    s_ev = clf.decision_function(sc.transform(ev["X"][:, best["layer"]].astype(np.float32)))
    caught, fa = rates(ev["y"], s_ev, best["t"])
    per = {}
    for a in sorted(set(ev["attack"]) - {"-"}):
        m = ev["attack"] == a
        per[a] = round(float((np.asarray(s_ev[m], np.float64) > best["t"]).mean()), 3)
    rep = {
        "what": "probe, not shipped: frozen facebook/wav2vec2-base (revision 0b5b8e8), mean-pooled layer, logistic regression",
        "condition": "clean",
        "chosen_on_dev": {"layer": best["layer"], "threshold": best["t"]},
        "dev": {"eer": round(best["dev_eer"], 4), "caught_at_2pct": round(best["dev_caught_at_2pct"], 4)},
        "eval_held_out": {"eer": round(eer(ev["y"], s_ev), 4), "caught": round(caught, 4), "false_alarms": round(fa, 4), "by_attack": per},
        "layers_dev": [{k: round(v, 4) if isinstance(v, float) else v for k, v in r.items() if k in ("layer", "dev_eer", "dev_caught_at_2pct")} for r in layers],
        "compare_v3_cnn_eval_clean": {"eer": 0.178, "caught": 0.4985, "false_alarms": 0.0025},
    }
    json.dump(rep, open(out, "w"), indent=2)
    print(json.dumps(rep["eval_held_out"], indent=1))


if __name__ == "__main__":
    main()
