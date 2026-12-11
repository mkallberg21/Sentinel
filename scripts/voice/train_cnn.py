"""Voice model v3: a small CNN over log filter-bank frames (extract_lfb.py).

  python train_cnn.py LFB_DIR [--epochs 30]

Run with a venv that has PyTorch (CPU is enough: about 25,000 weights).
- Training: the train split (attacks A01 to A06 and bona fide speech); each example uses one
  of its three conditions (clean, phone band, Opus) at random, and a random time shift.
- Choosing the epoch and the threshold: the dev split only (same attacks, other speakers),
  threshold at 2% of bona fide dev clips flagged.
- Held-out test: the eval split, attacks A07 to A19 (most never seen in training), other
  speakers. Reported per condition and per attack, never used for any choice.

Writes docs/voice-model-v3-report.json and, under OUT (default LFB_DIR), the weights
(voice-cnn.pt, voice-cnn.bin: little-endian f32 in model order) and parity vectors.
"""
import argparse
import json
import os
import time

import numpy as np
import torch
from torch import nn

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
CONDS = ["clean", "phone band", "opus 16k"]
TARGET_FA = 0.02


class Net(nn.Module):
    """Four conv blocks (3x3, batch norm, ReLU, 2x2 max pool), then mean and standard
    deviation over time of each channel and band, then one linear layer. Input [B, 1, 60, T].
    Per-band normalisation is part of the model (fixed mean and std from the train split)."""

    def __init__(self, mean, std):
        super().__init__()
        self.register_buffer("mean", torch.tensor(mean, dtype=torch.float32).view(1, 1, -1, 1))
        self.register_buffer("std", torch.tensor(std, dtype=torch.float32).view(1, 1, -1, 1))
        ch = [1, 16, 24, 32, 48]
        layers = []
        for a, b in zip(ch, ch[1:]):
            layers += [nn.Conv2d(a, b, 3, padding=1, bias=False), nn.BatchNorm2d(b), nn.ReLU(), nn.MaxPool2d(2)]
        self.conv = nn.Sequential(*layers)
        # 60 bands -> 30 -> 15 -> 7 -> 3
        self.fc = nn.Linear(2 * 48 * 3, 1)
        self.drop = nn.Dropout(0.3)

    def forward(self, x):
        x = (x - self.mean) / self.std
        h = self.conv(x)  # [B, 48, 3, T/16]
        h = h.flatten(1, 2)  # [B, 144, T']
        z = torch.cat([h.mean(-1), h.std(-1)], 1)
        return self.fc(self.drop(z)).squeeze(1)


def eer(scores, y):
    s1, s0 = np.sort(scores[y == 1]), np.sort(scores[y == 0])
    best = 1.0
    for t in np.quantile(scores, np.linspace(0, 1, 2001)):
        far = (s0 >= t).mean()
        frr = (s1 < t).mean()
        best = min(best, max(far, frr))
    return float(best)


def scores_of(model, X, cond, batch=256):
    model.eval()
    out = []
    with torch.no_grad():
        for i in range(0, len(X), batch):
            x = torch.from_numpy(X[i : i + batch, cond].astype(np.float32)).unsqueeze(1)
            out.append(model(x).numpy())
    return np.concatenate(out)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("lfb")
    ap.add_argument("--epochs", type=int, default=30)
    ap.add_argument("--out", default=None)
    ap.add_argument("--threads", type=int, default=4)
    a = ap.parse_args()
    out = a.out or a.lfb
    torch.set_num_threads(a.threads)
    torch.manual_seed(0)
    rng = np.random.default_rng(0)
    tr, dv, ev = (np.load(os.path.join(a.lfb, f"lfb-{s}.npz")) for s in ("train", "dev", "eval"))
    Xtr, ytr = tr["X"], tr["y"].astype(np.float32)
    Xdv, ydv = dv["X"], dv["y"]
    Xev, yev, att = ev["X"], ev["y"], ev["attack"]
    sample = Xtr[rng.choice(len(Xtr), 1000, replace=False), 0].astype(np.float32)
    mean, std = sample.mean(axis=(0, 2)), sample.std(axis=(0, 2)) + 1e-3
    model = Net(mean, std)
    print("weights", sum(p.numel() for p in model.parameters()), flush=True)
    opt = torch.optim.AdamW(model.parameters(), lr=2e-3, weight_decay=1e-3)
    sched = torch.optim.lr_scheduler.CosineAnnealingLR(opt, a.epochs)
    pos_weight = torch.tensor([(ytr == 0).sum() / (ytr == 1).sum()])
    loss_fn = nn.BCEWithLogitsLoss(pos_weight=pos_weight)
    best = (9.0, None, -1)
    T = Xtr.shape[-1]
    for epoch in range(a.epochs):
        model.train()
        t0 = time.time()
        order = rng.permutation(len(Xtr))
        total = 0.0
        for i in range(0, len(order), 64):
            idx = np.sort(order[i : i + 64])
            cond = rng.integers(0, 3, len(idx))
            x = Xtr[idx, cond].astype(np.float32)
            shift = rng.integers(0, T)
            x = np.roll(x, shift, axis=-1)
            x = torch.from_numpy(x).unsqueeze(1)
            y = torch.from_numpy(ytr[idx])
            opt.zero_grad()
            loss = loss_fn(model(x), y)
            loss.backward()
            opt.step()
            total += loss.item() * len(idx)
        sched.step()
        dev_eer = float(np.mean([eer(scores_of(model, Xdv, c), ydv) for c in range(3)]))
        print(f"epoch {epoch + 1}: loss {total / len(Xtr):.4f} dev EER (mean of conditions) {dev_eer:.4f} ({time.time() - t0:.0f} s)", flush=True)
        if dev_eer < best[0]:
            best = (dev_eer, {k: v.clone() for k, v in model.state_dict().items()}, epoch + 1)
            torch.save(best[1], os.path.join(out, "voice-cnn.pt"))
    model.load_state_dict(best[1])
    # threshold from dev bona fide, all conditions together, at TARGET_FA flagged
    dev_scores = {CONDS[c]: scores_of(model, Xdv, c) for c in range(3)}
    bona = np.concatenate([s[ydv == 0] for s in dev_scores.values()])
    thr = float(np.quantile(bona, 1 - TARGET_FA))
    rep = {"model": "CNN on 60 log filter-bank bands, 4 conv blocks", "weights": sum(p.numel() for p in model.parameters()),
           "chosen_epoch": best[2], "threshold": thr, "dev": {}, "held_out_eval": {}, "held_out_by_attack_clean": {}}
    for c, name in enumerate(CONDS):
        s = dev_scores[name]
        rep["dev"][name] = {"caught": float((s[ydv == 1] >= thr).mean()), "false_alarm": float((s[ydv == 0] >= thr).mean()), "eer": eer(s, ydv)}
        s = scores_of(model, Xev, c)
        rep["held_out_eval"][name] = {"caught": float((s[yev == 1] >= thr).mean()), "false_alarm": float((s[yev == 0] >= thr).mean()),
                                      "eer": eer(s, yev), "bona_fide": int((yev == 0).sum()), "synthetic": int((yev == 1).sum())}
        if c == 0:
            for at in sorted(set(att[yev == 1])):
                rep["held_out_by_attack_clean"][at] = float((s[att == at] >= thr).mean())
    print(json.dumps(rep, indent=1), flush=True)
    with open(os.path.join(ROOT, "docs", "voice-model-v3-report.json"), "w", newline="\n") as f:
        json.dump(rep, f, indent=1)
    # weights for the Rust port, in state_dict order, and parity vectors
    flat = np.concatenate([v.detach().numpy().astype("<f4").ravel() for k, v in model.state_dict().items() if v.dtype == torch.float32])
    flat.tofile(os.path.join(out, "voice-cnn.bin"))
    vec = []
    for i in range(3):
        x = Xev[i, 0].astype(np.float32)
        vec.append({"uid": str(ev["uid"][i]), "input": x.tolist(), "score": float(scores_of(model, Xev[i : i + 1], 0)[0])})
    with open(os.path.join(out, "voice-cnn-vectors.json"), "w") as f:
        json.dump({"layout": [[k, list(v.shape)] for k, v in model.state_dict().items() if v.dtype == torch.float32], "vectors": vec}, f)


if __name__ == "__main__":
    main()
