"""Train voice model v4 candidates on the v4 features (docs/VOICE-V4-PLAN.md).

  python scripts/voice/train_v4.py <voice-data> --model cnn|ssl [--epochs N] [--threads T]

cnn: v3's architecture (25k weights, runs inside the erasure gate on every platform) on 60-band
     log filter-bank features.
ssl: a learned weighting of the 13 wav2vec2-base layers (mean-pooled), then a small MLP.

Training batches are balanced across groups (each generator, each ASVspoof attack family as one
group, each real-speech source), so no single source dominates. Each example uses one of its
stored conditions at random. The epoch and the threshold (2% of real dev speech flagged, all
conditions pooled) are chosen on dev only. Nothing from the test sets is read here.

Writes <voice-data>/v4/models/<model>.pt and <model>-dev.json.
"""
import argparse
import json
import os
import sys
import time

import numpy as np
import torch
from torch import nn

sys.path.insert(0, os.path.dirname(__file__))
from train_cnn import Net  # noqa: E402

TARGET_FA = 0.02
DEV = "cuda" if torch.cuda.is_available() else "cpu"


def eer(y, s, w=None):
    """Equal error rate; with w, each example counts with its weight (groups balanced)."""
    w = np.ones(len(y)) if w is None else w
    o = np.argsort(-s)
    y, w = y[o], w[o]
    tp = np.cumsum(w * y) / max((w * y).sum(), 1e-12)
    fp = np.cumsum(w * (1 - y)) / max((w * (1 - y)).sum(), 1e-12)
    i = np.argmin(np.abs((1 - tp) - fp))
    return float(((1 - tp[i]) + fp[i]) / 2)


def balance(y, g):
    """Weights giving every group the same total within each label."""
    w = np.zeros(len(y))
    for lab in (0, 1):
        gs = sorted(set(g[y == lab]))
        for k in gs:
            m = (g == k) & (y == lab)
            w[m] = 1.0 / len(gs) / m.sum()
    return w


class SSLHead(nn.Module):
    def __init__(self, mean, std, hidden=128):
        super().__init__()
        self.register_buffer("mean", torch.tensor(mean, dtype=torch.float32))
        self.register_buffer("std", torch.tensor(std, dtype=torch.float32))
        self.layer_w = nn.Parameter(torch.zeros(13))
        self.mlp = nn.Sequential(nn.Dropout(0.2), nn.Linear(768, hidden), nn.ReLU(), nn.Dropout(0.2), nn.Linear(hidden, 1))

    def forward(self, x):  # [B, 13, 768]
        x = (x - self.mean) / self.std
        w = torch.softmax(self.layer_w, 0)
        return self.mlp((x * w[None, :, None]).sum(1)).squeeze(1)


def groups_of(d):
    g = d["group"].astype(str)
    # ASVspoof attacks A01..A06 form one group, as each vocoder or TTS does
    return np.array(["asvspoof-attacks" if s.startswith("A") else s for s in g])


def scores(model, X, slot, batch=256):
    model.eval()
    dev = next(model.parameters()).device
    out = []
    with torch.no_grad():
        for i in range(0, len(X), batch):
            x = torch.from_numpy(X[i : i + batch, slot].astype(np.float32))
            if x.ndim == 3 and x.shape[1] == 60:
                x = x.unsqueeze(1)
            out.append(model(x.to(dev)).cpu().numpy())
    return np.concatenate(out).astype(np.float64)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("root")
    ap.add_argument("--model", choices=["cnn", "ssl"], required=True)
    ap.add_argument("--epochs", type=int, default=0)
    ap.add_argument("--threads", type=int, default=6)
    ap.add_argument("--round", default="v4", help="v4 or v5: where features are read and the model is written")
    a = ap.parse_args()
    torch.set_num_threads(a.threads)
    torch.manual_seed(0)
    rng = np.random.default_rng(0)
    kind = "lfb" if a.model == "cnn" else "ssl"
    feat = os.path.join(a.root, a.round, "feat")
    tr = np.load(os.path.join(feat, f"{kind}-train.npz"))
    dv = np.load(os.path.join(feat, f"{kind}-dev.npz"))
    Xtr, ytr, gtr = tr["X"], tr["y"].astype(np.float32), groups_of(tr)
    Xdv, ydv = dv["X"], dv["y"]
    wdv = balance(ydv, groups_of(dv))
    epochs = a.epochs or (30 if a.model == "cnn" else 40)

    sample = Xtr[rng.choice(len(Xtr), min(2000, len(Xtr)), replace=False), 0].astype(np.float32)
    if a.model == "cnn":
        model = Net(sample.mean(axis=(0, 2)), sample.std(axis=(0, 2)) + 1e-3)
        lr, bs = 2e-3, 64
    else:
        model = SSLHead(sample.mean(0), sample.std(0) + 1e-3)
        lr, bs = 1e-3, 128
    model.to(DEV)
    print("device", DEV, flush=True)
    print("weights", sum(p.numel() for p in model.parameters()), "train", Xtr.shape, "dev", Xdv.shape, flush=True)

    # balanced sampling: every group gets the same share of each label's draws
    weights = balance(ytr, gtr) / 2
    print("groups", {g: int((gtr == g).sum()) for g in sorted(set(gtr))}, flush=True)
    per_epoch = len(ytr)
    opt = torch.optim.AdamW(model.parameters(), lr=lr, weight_decay=1e-3)
    sched = torch.optim.lr_scheduler.CosineAnnealingLR(opt, epochs)
    loss_fn = nn.BCEWithLogitsLoss()
    best = (9.0, None, -1)
    out = os.path.join(a.root, a.round, "models")
    os.makedirs(out, exist_ok=True)
    T = Xtr.shape[-1]
    for epoch in range(epochs):
        model.train()
        t0, total = time.time(), 0.0
        draw = rng.choice(len(ytr), per_epoch, p=weights)
        for i in range(0, per_epoch, bs):
            idx = np.sort(draw[i : i + bs])
            slot = rng.integers(0, Xtr.shape[1], len(idx))
            x = Xtr[idx, slot].astype(np.float32)
            if a.model == "cnn":
                x = np.roll(x, int(rng.integers(0, T)), axis=-1)
                x = torch.from_numpy(x).unsqueeze(1)
            else:
                x = torch.from_numpy(x)
            y = torch.from_numpy(ytr[idx]).to(DEV)
            x = x.to(DEV)
            opt.zero_grad()
            loss = loss_fn(model(x), y)
            loss.backward()
            opt.step()
            total += loss.item() * len(idx)
        sched.step()
        dev = [eer(ydv, scores(model, Xdv, c), wdv) for c in range(Xdv.shape[1])]
        print(f"epoch {epoch + 1}: loss {total / per_epoch:.4f} dev balanced EER clean {dev[0]:.4f} phone {dev[1]:.4f} opus {dev[2]:.4f} ({time.time() - t0:.0f} s)", flush=True)
        if np.mean(dev) < best[0]:
            best = (float(np.mean(dev)), {k: v.detach().cpu().clone() for k, v in model.state_dict().items()}, epoch + 1)
    model.load_state_dict(best[1])
    s = [scores(model, Xdv, c) for c in range(Xdv.shape[1])]
    real = np.sort(np.concatenate([x[ydv == 0] for x in s]))[::-1]
    thr = float(real[int(np.floor(TARGET_FA * len(real)))])  # flagged when strictly above
    rep = {"model": a.model, "weights": sum(p.numel() for p in model.parameters()), "chosen_epoch": best[2],
           "threshold": thr, "dev": {}}
    for c, name in enumerate(["clean", "phone band", "opus 16k"]):
        rep["dev"][name] = {"caught": round(float((s[c][ydv == 1] > thr).mean()), 4),
                            "false_alarms": round(float((s[c][ydv == 0] > thr).mean()), 4), "eer": round(eer(ydv, s[c]), 4),
                            "balanced_eer": round(eer(ydv, s[c], wdv), 4)}
    gdv = groups_of(dv)
    rep["dev_caught_by_group_clean"] = {k: round(float((s[0][(gdv == k) & (ydv == 1)] > thr).mean()), 4)
                                         for k in sorted(set(gdv[ydv == 1]))}
    rep["dev_flagged_by_real_source_clean"] = {k: round(float((s[0][(gdv == k) & (ydv == 0)] > thr).mean()), 4)
                                                for k in sorted(set(gdv[ydv == 0]))}
    torch.save({"state": best[1], "threshold": thr, "model": a.model}, os.path.join(out, f"{a.model}.pt"))
    json.dump(rep, open(os.path.join(out, f"{a.model}-dev.json"), "w"), indent=1)
    print(json.dumps(rep, indent=1), flush=True)


if __name__ == "__main__":
    main()
