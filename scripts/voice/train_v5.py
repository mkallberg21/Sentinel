"""Fine-tune a wav2vec2 model as a synthetic-speech detector (voice v5, docs/VOICE-V5-PLAN.md).

  python scripts/voice/train_v5.py <voice-data> --model base|xlsr [--epochs 6] [--batch 32] [--workers 7]

Training: every clip in v5/manifest.tsv with split "train"; each draw is cropped to 4 s and gets,
independently and for both classes alike, a room (p 0.3), background noise at 5 to 25 dB (p 0.3),
a random gain, and one of: clean, 8 kHz phone band, Opus 16 kbit/s. Batches are balanced across
groups (each generator; each real source), as in v4. The epoch and the threshold (2% of real dev
clips flagged, the three conditions pooled) are chosen on dev only; no test set is read.

Writes <voice-data>/v5/models/ft-<model>.pt (head and backbone, float16) and ft-<model>-dev.json.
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
from extract_v4 import CONDS, load16  # noqa: E402
from train_v4 import TARGET_FA, balance, eer  # noqa: E402

MODELS = {"base": ("facebook/wav2vec2-base", "0b5b8e868dd84f03fd87d01f9c4ff0f080fecfe8"),
          "xlsr": ("facebook/wav2vec2-xls-r-300m", "1a640f32ac3e39899438a2931f9924c02f080a54")}
CROP = 4 * 16000
FULL = 6 * 16000


def read_manifest(root):
    rows = []
    for line in open(os.path.join(root, "v5", "manifest.tsv")):
        r = line.rstrip("\r\n").replace("\\", "/").split("\t")
        rows.append(r)
    return rows


def group_of(r):
    cid, split, y, src, gen, path = r[:6]
    if y == "0":
        return src
    return "asvspoof-attacks" if gen.startswith("A") else gen


class Augment:
    def __init__(self, root, seed):
        base = os.path.join(root, "v5-src", "rir", "RIRS_NOISES")
        self.rirs = sorted(glob.glob(os.path.join(base, "simulated_rirs", "*", "*", "*.wav"))
                           + glob.glob(os.path.join(base, "real_rirs_isotropic_noises", "*rir*.wav")))
        self.noises = sorted(glob.glob(os.path.join(base, "pointsource_noises", "*.wav")))
        self.rng = np.random.default_rng(seed)

    def __call__(self, x):
        rng = self.rng
        if self.rirs and rng.random() < 0.3:
            import soundfile as sf
            from scipy.signal import fftconvolve
            r, _ = sf.read(self.rirs[rng.integers(len(self.rirs))], dtype="float64", always_2d=True)
            r = r[:, 0]
            r = r / (np.abs(r).max() + 1e-9)
            y = fftconvolve(x, r)[: len(x)]
            x = y * (np.abs(x).max() / (np.abs(y).max() + 1e-9))
        if self.noises and rng.random() < 0.3:
            n = load16(self.noises[rng.integers(len(self.noises))])
            if len(n) < len(x):
                n = np.tile(n, len(x) // max(len(n), 1) + 1)
            o = rng.integers(0, len(n) - len(x) + 1)
            n = n[o : o + len(x)]
            snr = rng.uniform(5, 25)
            px, pn = np.mean(x ** 2) + 1e-12, np.mean(n ** 2) + 1e-12
            x = x + n * np.sqrt(px / (pn * 10 ** (snr / 10)))
        x = x * 10 ** (rng.uniform(-6, 6) / 20)
        x = CONDS[rng.integers(3)](np.clip(x, -1, 1))
        return x


class TrainSet(torch.utils.data.Dataset):
    def __init__(self, root, items):
        self.root, self.items, self.aug = root, items, None

    def __len__(self):
        return len(self.items)

    def __getitem__(self, k):
        if self.aug is None:
            info = torch.utils.data.get_worker_info()
            self.aug = Augment(self.root, 1000 + (info.id if info else 0) + int(time.time()))
        path, y = self.items[k]
        x = load16(os.path.join(self.root, path))
        rng = self.aug.rng
        if len(x) > CROP:
            o = rng.integers(0, len(x) - CROP + 1)
            x = x[o : o + CROP]
        x = self.aug(x)[:CROP]
        x = np.pad(x, (0, CROP - len(x)))
        return torch.from_numpy(norm(x)), torch.tensor(float(y))


def norm(x):
    x = x.astype(np.float32)
    return (x - x.mean()) / (x.std() + 1e-7)


class DevSet(torch.utils.data.Dataset):
    """Each dev clip in each of the three conditions, first 6 s, no other augmentation."""

    def __init__(self, root, items):
        self.root, self.items = root, items

    def __len__(self):
        return len(self.items) * 3

    def __getitem__(self, k):
        path, _ = self.items[k // 3]
        x = CONDS[k % 3](load16(os.path.join(self.root, path)))[:FULL]
        n = len(x)
        return torch.from_numpy(norm(np.pad(x, (0, FULL - n)))), n


class Detector(nn.Module):
    def __init__(self, name, rev):
        super().__init__()
        from transformers import Wav2Vec2Model
        self.w = Wav2Vec2Model.from_pretrained(name, revision=rev)
        self.w.freeze_feature_encoder()
        hd = self.w.config.hidden_size
        self.head = nn.Sequential(nn.Dropout(0.1), nn.Linear(hd, 1))

    def forward(self, x, lengths=None):
        hs = self.w(x).last_hidden_state  # [B, T, H]
        if lengths is not None:
            frames = torch.clamp((lengths.float() / x.shape[1] * hs.shape[1]).long(), min=1)
            mask = (torch.arange(hs.shape[1], device=hs.device)[None] < frames[:, None]).float()[..., None]
            pooled = (hs * mask).sum(1) / mask.sum(1)
        else:
            pooled = hs.mean(1)
        return self.head(pooled).squeeze(1)


def dev_scores(model, loader, dev):
    model.eval()
    out = []
    with torch.no_grad(), torch.autocast("cuda", dtype=torch.bfloat16, enabled=dev == "cuda"):
        for x, n in loader:
            out.append(model(x.to(dev), n.to(dev)).float().cpu().numpy())
    s = np.concatenate(out).astype(np.float64)
    return s.reshape(-1, 3)  # [clip, condition]


def pids_now():
    """Threads and processes in this container (cgroup pids.current), or '?' where unavailable."""
    try:
        return open("/sys/fs/cgroup/pids.current").read().strip()
    except OSError:
        return "?"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("root")
    ap.add_argument("--model", choices=sorted(MODELS), required=True)
    ap.add_argument("--epochs", type=int, default=6)
    ap.add_argument("--batch", type=int, default=32)
    ap.add_argument("--workers", type=int, default=7)
    ap.add_argument("--lr", type=float, default=2e-5)
    ap.add_argument("--limit", type=int, default=0, help="smoke test: use this many clips per split")
    a = ap.parse_args()
    torch.manual_seed(0)
    rng = np.random.default_rng(0)
    dev = "cuda" if torch.cuda.is_available() else "cpu"
    rows = read_manifest(a.root)
    tr = [r for r in rows if r[1] == "train"]
    dv = [r for r in rows if r[1] == "dev"]
    if a.limit:  # smoke test: only clips already on disk (synthetic clips are made on the GPU)
        tr = [r for r in tr if os.path.exists(os.path.join(a.root, r[5]))]
        dv = [r for r in dv if os.path.exists(os.path.join(a.root, r[5]))]
        tr = [tr[i] for i in rng.choice(len(tr), a.limit, replace=False)]
        dv = [dv[i] for i in rng.choice(len(dv), a.limit, replace=False)]
    skipped = set()
    for f in glob.glob(os.path.join(a.root, "v5", "skipped-*.tsv")):
        skipped |= {l.split("\t")[0] for l in open(f)}
    tr = [r for r in tr if r[0] not in skipped]
    dv = [r for r in dv if r[0] not in skipped]
    print("left out (generator failed on them, recorded):", len(skipped), flush=True)
    missing = [r[5] for r in tr + dv if not os.path.exists(os.path.join(a.root, r[5]))]
    if missing:
        raise SystemExit(f"{len(missing)} clips missing, e.g. {missing[0]}; generate them first")
    ytr = np.array([int(r[2]) for r in tr])
    gtr = np.array([group_of(r) for r in tr])
    ydv = np.array([int(r[2]) for r in dv])
    gdv = np.array([group_of(r) for r in dv])
    wdv = balance(ydv, gdv)
    print("device", dev, "train", len(tr), "dev", len(dv), flush=True)
    print("train groups", {g: int((gtr == g).sum()) for g in sorted(set(gtr))}, flush=True)

    model = Detector(*MODELS[a.model]).to(dev)
    print("weights", sum(p.numel() for p in model.parameters()), flush=True)
    sampler = torch.utils.data.WeightedRandomSampler(torch.tensor(balance(ytr, gtr)), num_samples=len(tr), replacement=True)
    train_loader = torch.utils.data.DataLoader(TrainSet(a.root, [(r[5], int(r[2])) for r in tr]), batch_size=a.batch,
                                               sampler=sampler, num_workers=a.workers, drop_last=True, persistent_workers=True)
    # persistent: new dev workers every epoch, on top of the training workers, helped exhaust the
    # pod's thread limit in the first v5 run
    dev_loader = torch.utils.data.DataLoader(DevSet(a.root, [(r[5], int(r[2])) for r in dv]), batch_size=a.batch * 2,
                                             num_workers=a.workers, persistent_workers=a.workers > 0)
    head = [p for n, p in model.named_parameters() if n.startswith("head")]
    body = [p for n, p in model.named_parameters() if not n.startswith("head") and p.requires_grad]
    opt = torch.optim.AdamW([{"params": body, "lr": a.lr}, {"params": head, "lr": 1e-3}], weight_decay=1e-2)
    steps = a.epochs * len(train_loader)
    sched = torch.optim.lr_scheduler.OneCycleLR(opt, max_lr=[a.lr, 1e-3], total_steps=steps, pct_start=0.1)
    loss_fn = nn.BCEWithLogitsLoss()
    best = (9.0, None, -1, None)
    out = os.path.join(a.root, "v5", "models")
    os.makedirs(out, exist_ok=True)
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
        s = dev_scores(model, dev_loader, dev)
        bal = [eer(ydv, s[:, c], wdv) for c in range(3)]
        print(f"epoch {epoch + 1}: loss {total / max(n, 1):.4f} dev balanced EER clean {bal[0]:.4f} phone {bal[1]:.4f} "
              f"opus {bal[2]:.4f} ({time.time() - t0:.0f} s; threads in use {pids_now()})", flush=True)
        if np.mean(bal) < best[0]:
            best = (float(np.mean(bal)), {k: v.detach().cpu().to(torch.float16) for k, v in model.state_dict().items()},
                    epoch + 1, s)
    s = best[3]
    real = np.sort(s[ydv == 0].reshape(-1))[::-1]
    thr = float(real[int(np.floor(TARGET_FA * len(real)))])
    rep = {"model": f"ft-{a.model}", "base": MODELS[a.model], "weights": sum(p.numel() for p in model.parameters()),
           "chosen_epoch": best[2], "threshold": thr, "train_clips": len(tr), "dev_clips": len(dv), "dev": {}}
    for c, name in enumerate(["clean", "phone band", "opus 16k"]):
        rep["dev"][name] = {"caught": round(float((s[ydv == 1, c] > thr).mean()), 4),
                            "false_alarms": round(float((s[ydv == 0, c] > thr).mean()), 4),
                            "eer": round(eer(ydv, s[:, c]), 4), "balanced_eer": round(eer(ydv, s[:, c], wdv), 4)}
    rep["dev_caught_by_group_clean"] = {k: round(float((s[(gdv == k) & (ydv == 1), 0] > thr).mean()), 4)
                                         for k in sorted(set(gdv[ydv == 1]))}
    rep["dev_flagged_by_real_source_clean"] = {k: round(float((s[(gdv == k) & (ydv == 0), 0] > thr).mean()), 4)
                                                for k in sorted(set(gdv[ydv == 0]))}
    if not a.limit:
        torch.save({"state": best[1], "threshold": thr, "model": a.model, "base": MODELS[a.model]},
                   os.path.join(out, f"ft-{a.model}.pt"))
        json.dump(rep, open(os.path.join(out, f"ft-{a.model}-dev.json"), "w"), indent=1)
    print(json.dumps(rep, indent=1), flush=True)


if __name__ == "__main__":
    main()
