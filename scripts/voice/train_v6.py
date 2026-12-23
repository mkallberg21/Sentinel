"""Fine-tune a wav2vec2 detector for voice v6 (docs/VOICE-V6-PLAN.md).

  python scripts/voice/train_v6.py <voice-data> --model base|xlsr [--epochs 6] [--batch 32] [--workers 7]

As v5 (train_v5.py: same model, rooms, noise, gain, group-balanced batches), with v6's changes:
  - data: v6/manifest.tsv (v5 plus VoxPopuli and MLS real speech and vocoded copies)
  - channels: one draw per clip from channels.TRAIN (half narrow-band), both classes alike
  - dev: every dev clip through each of channels.EVAL (5 conditions)
  - two thresholds, chosen on dev only: wide-band and narrow-band, each at 2% of the real dev
    clips in that band flagged; the band is measured from the audio (channels.narrowband)
The epoch is chosen on dev (mean balanced equal error rate over the 5 conditions). No test set is read.

Writes <voice-data>/v6/models/ft-<model>.pt and ft-<model>-dev.json.
v7 (docs/VOICE-V7-PLAN.md) runs the same script with --round v7 --dev-fa 0.015: its manifest adds
the training clones, and each band's threshold leaves 1.5% of real dev clips flagged.
"""
import argparse
import glob
import json
import os
import sys
import time

import numpy as np
import torch
from torch import nn

sys.path.insert(0, os.path.dirname(__file__))
import channels  # noqa: E402
import train_v5 as v5  # noqa: E402
from extract_v4 import load16  # noqa: E402
from train_v4 import TARGET_FA, balance, eer  # noqa: E402

NC = len(channels.EVAL)


class Augment(v5.Augment):
    """v5's room, noise and gain, then one v6 channel."""

    def __call__(self, x):
        rng = self.rng
        saved = v5.CONDS
        v5.CONDS = [lambda y: y] * 3  # run v5's room, noise and gain without its channel
        try:
            x = super().__call__(x)
        finally:
            v5.CONDS = saved
        probs = np.array([p for _, p, _ in channels.TRAIN])
        k = rng.choice(len(channels.TRAIN), p=probs / probs.sum())
        out = channels.TRAIN[k][2](np.clip(x, -1, 1), rng)
        if channels.TRAIN[k][0] == "opus 16k" and rng.random() < 0.25:
            import gc  # PyAV resampler threads (see the GPU runs skill): collect now and then
            gc.collect()
        return out


class TrainSet(v5.TrainSet):
    def __getitem__(self, k):
        if self.aug is None:
            info = torch.utils.data.get_worker_info()
            self.aug = Augment(self.root, 1000 + (info.id if info else 0) + int(time.time()))
        return super().__getitem__(k)


class DevSet(torch.utils.data.Dataset):
    """Each dev clip through each scored condition, first 6 s; also whether it is narrow-band."""

    def __init__(self, root, items):
        self.root, self.items = root, items

    def __len__(self):
        return len(self.items) * NC

    def __getitem__(self, k):
        path, _ = self.items[k // NC]
        x = channels.EVAL[k % NC][1](load16(os.path.join(self.root, path)))[: v5.FULL]
        n = len(x)
        nb = channels.narrowband(x)
        if k % NC == 0 and k % 40 == 0:
            import gc
            gc.collect()
        return torch.from_numpy(v5.norm(np.pad(x, (0, v5.FULL - n)))), n, nb


def dev_scores(model, loader, dev):
    model.eval()
    out, bands = [], []
    with torch.no_grad(), torch.autocast("cuda", dtype=torch.bfloat16, enabled=dev == "cuda"):
        for x, n, nb in loader:
            out.append(model(x.to(dev), n.to(dev)).float().cpu().numpy())
            bands.append(nb.numpy())
    s = np.concatenate(out).astype(np.float64).reshape(-1, NC)
    return s, np.concatenate(bands).reshape(-1, NC)


def band_thresholds(s, nb, y, fa=TARGET_FA):
    """At most fa (2% unless set) of the real dev clips in each band flagged."""
    out = {}
    for name, mask in (("wide", ~nb), ("narrow", nb)):
        real = np.sort(s[(y[:, None] == 0) & mask])[::-1]
        out[name] = float(real[int(np.floor(fa * len(real)))]) if len(real) else float("inf")
    return out


def flagged(s, nb, thr):
    return np.where(nb, s > thr["narrow"], s > thr["wide"])


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("root")
    ap.add_argument("--model", choices=sorted(v5.MODELS), required=True)
    ap.add_argument("--epochs", type=int, default=6)
    ap.add_argument("--batch", type=int, default=32)
    ap.add_argument("--workers", type=int, default=7)
    ap.add_argument("--lr", type=float, default=2e-5)
    ap.add_argument("--limit", type=int, default=0, help="smoke test: this many clips per split, from those on disk")
    ap.add_argument("--round", default="v6", choices=["v6", "v7", "v8"])
    ap.add_argument("--dev-fa", type=float, default=TARGET_FA, help="share of real dev clips flagged at the threshold")
    a = ap.parse_args()
    torch.manual_seed(0)
    rng = np.random.default_rng(0)
    dev = "cuda" if torch.cuda.is_available() else "cpu"
    rows = [l.rstrip("\r\n").replace("\\", "/").split("\t") for l in open(os.path.join(a.root, a.round, "manifest.tsv"))]
    tr = [r for r in rows if r[1] == "train"]
    dv = [r for r in rows if r[1] == "dev"]
    if a.limit:
        tr = [r for r in tr if os.path.exists(os.path.join(a.root, r[5]))]
        dv = [r for r in dv if os.path.exists(os.path.join(a.root, r[5]))]
        tr = [tr[i] for i in rng.choice(len(tr), min(a.limit, len(tr)), replace=False)]
        dv = [dv[i] for i in rng.choice(len(dv), min(a.limit, len(dv)), replace=False)]
    skipped = set()
    for f in glob.glob(os.path.join(a.root, "v5", "skipped-*.tsv")) + glob.glob(os.path.join(a.root, "v6", "skipped-*.tsv")) + (
            glob.glob(os.path.join(a.root, "v7", "skipped-*.tsv")) if a.round == "v7" else []):
        skipped |= {l.split("\t")[0] for l in open(f)}
    tr = [r for r in tr if r[0] not in skipped]
    dv = [r for r in dv if r[0] not in skipped]
    print("left out (generator failed on them, recorded):", len(skipped), flush=True)
    missing = [r[5] for r in tr + dv if not os.path.exists(os.path.join(a.root, r[5]))]
    if missing:
        raise SystemExit(f"{len(missing)} clips missing, e.g. {missing[0]}; generate them first")
    ytr = np.array([int(r[2]) for r in tr])
    gtr = np.array([v5.group_of(r) for r in tr])
    ydv = np.array([int(r[2]) for r in dv])
    gdv = np.array([v5.group_of(r) for r in dv])
    wdv = balance(ydv, gdv)
    print("device", dev, "train", len(tr), "dev", len(dv), flush=True)
    print("train groups", {g: int((gtr == g).sum()) for g in sorted(set(gtr))}, flush=True)

    model = v5.Detector(*v5.MODELS[a.model]).to(dev)
    sampler = torch.utils.data.WeightedRandomSampler(torch.tensor(balance(ytr, gtr)), num_samples=len(tr), replacement=True)
    train_loader = torch.utils.data.DataLoader(TrainSet(a.root, [(r[5], int(r[2])) for r in tr]), batch_size=a.batch,
                                               sampler=sampler, num_workers=a.workers, drop_last=True,
                                               persistent_workers=a.workers > 0)
    dev_loader = torch.utils.data.DataLoader(DevSet(a.root, [(r[5], int(r[2])) for r in dv]), batch_size=a.batch * 2,
                                             num_workers=a.workers, persistent_workers=a.workers > 0)
    head = [p for n, p in model.named_parameters() if n.startswith("head")]
    body = [p for n, p in model.named_parameters() if not n.startswith("head") and p.requires_grad]
    opt = torch.optim.AdamW([{"params": body, "lr": a.lr}, {"params": head, "lr": 1e-3}], weight_decay=1e-2)
    sched = torch.optim.lr_scheduler.OneCycleLR(opt, max_lr=[a.lr, 1e-3], total_steps=a.epochs * len(train_loader), pct_start=0.1)
    loss_fn = nn.BCEWithLogitsLoss()
    best = (9.0, None, -1, None, None)
    out = os.path.join(a.root, a.round, "models")
    os.makedirs(out, exist_ok=True)
    names = [n for n, _ in channels.EVAL]
    for epoch in range(a.epochs):
        model.train()
        t0, total, n = time.time(), 0.0, 0
        for x, y in train_loader:
            x, y = x.to(dev, non_blocking=True), y.to(dev, non_blocking=True)
            with torch.autocast("cuda", dtype=torch.bfloat16, enabled=dev == "cuda"):
                logit = model(x)
            loss = loss_fn(logit.float(), y)
            opt.zero_grad(set_to_none=True)
            loss.backward()
            torch.nn.utils.clip_grad_norm_(model.parameters(), 1.0)
            opt.step()
            sched.step()
            total += loss.item() * len(y)
            n += len(y)
        s, nb = dev_scores(model, dev_loader, dev)
        bal = [eer(ydv, s[:, c], wdv) for c in range(NC)]
        print(f"epoch {epoch + 1}: loss {total / max(n, 1):.4f} dev balanced EER "
              + " ".join(f"{names[c]} {bal[c]:.4f}" for c in range(NC))
              + f" ({time.time() - t0:.0f} s; threads in use {v5.pids_now()})", flush=True)
        if np.mean(bal) < best[0]:
            best = (float(np.mean(bal)), {k: v.detach().cpu().to(torch.float16) for k, v in model.state_dict().items()},
                    epoch + 1, s, nb)
    _, state, ep, s, nb = best
    thr = band_thresholds(s, nb, ydv, a.dev_fa)
    fl = flagged(s, nb, thr)
    rep = {"model": f"{a.round}-ft-{a.model}", "dev_fa": a.dev_fa, "base": v5.MODELS[a.model], "chosen_epoch": ep, "thresholds": thr,
           "narrow_share_rule": channels.NARROW_SHARE, "train_clips": len(tr), "dev_clips": len(dv), "dev": {}}
    for c, name in enumerate(names):
        rep["dev"][name] = {"caught": round(float(fl[ydv == 1, c].mean()), 4), "false_alarms": round(float(fl[ydv == 0, c].mean()), 4),
                            "share_narrow": round(float(nb[:, c].mean()), 4), "balanced_eer": round(eer(ydv, s[:, c], wdv), 4)}
    rep["dev_flagged_by_real_source_clean"] = {k: round(float(fl[(gdv == k) & (ydv == 0), 0].mean()), 4) for k in sorted(set(gdv[ydv == 0]))}
    rep["dev_caught_by_group_clean"] = {k: round(float(fl[(gdv == k) & (ydv == 1), 0].mean()), 4) for k in sorted(set(gdv[ydv == 1]))}
    if not a.limit:
        torch.save({"state": state, "thresholds": thr, "model": a.model, "base": v5.MODELS[a.model]}, os.path.join(out, f"ft-{a.model}.pt"))
        json.dump(rep, open(os.path.join(out, f"ft-{a.model}-dev.json"), "w"), indent=1)
    print(json.dumps(rep, indent=1), flush=True)


if __name__ == "__main__":
    main()
