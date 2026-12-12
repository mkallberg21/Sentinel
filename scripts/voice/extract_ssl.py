"""Pooled wav2vec 2.0 features for the voice-model probe (not used by the shipped model).

For every clip in the ASVspoof 2019 LA subset (protocol.tsv), and for each listening
condition (clean, phone band, Opus 16 kbit/s, as in train.py), run the pretrained
facebook/wav2vec2-base (Apache 2.0, revision 0b5b8e8) and keep the mean over time of every
layer's output: 13 x 768 values per clip and condition, float16.

  python scripts/voice/extract_ssl.py <data> <out> [--conditions clean,phone,opus] [--limit N]

Writes <out>/ssl-<split>-<condition>.npz with X (n, 13, 768), uid, attack, y. Resumes per file.
"""
import argparse
import os
import sys
import time

import numpy as np
import torch

sys.path.insert(0, os.path.dirname(__file__))
from train import load, opus, phone_band  # noqa: E402

REVISION = "0b5b8e868dd84f03fd87d01f9c4ff0f080fecfe8"
CONDITIONS = {"clean": lambda x: x, "phone": phone_band, "opus": opus}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("data")
    ap.add_argument("out")
    ap.add_argument("--conditions", default="clean")
    ap.add_argument("--splits", default="train,dev,eval")
    ap.add_argument("--limit", type=int, default=0)
    a = ap.parse_args()
    from transformers import Wav2Vec2Model

    torch.set_num_threads(os.cpu_count() or 4)
    m = Wav2Vec2Model.from_pretrained("facebook/wav2vec2-base", revision=REVISION).eval()
    os.makedirs(a.out, exist_ok=True)
    rows = [l.rstrip("\r\n").split("\t") for l in open(os.path.join(a.data, "protocol.tsv"))]
    for cond in a.conditions.split(","):
        f = CONDITIONS[cond]
        for split in a.splits.split(","):
            path = os.path.join(a.out, f"ssl-{split}-{cond}.npz")
            if os.path.exists(path) and not a.limit:
                print("have", path, flush=True)
                continue
            sel = [r for r in rows if r[0] == split]
            if a.limit:
                sel = sel[: a.limit]
            X = np.zeros((len(sel), 13, 768), np.float16)
            t0 = time.time()
            with torch.inference_mode():
                for i, r in enumerate(sel):
                    x = f(load(os.path.join(a.data, split, r[1] + ".flac"))).astype(np.float32)
                    x = (x - x.mean()) / (x.std() + 1e-7)
                    h = m(torch.from_numpy(x)[None], output_hidden_states=True).hidden_states
                    X[i] = torch.stack([t[0].mean(0) for t in h]).numpy().astype(np.float16)
                    if i % 500 == 0:
                        print(f"{cond} {split}: {i} of {len(sel)}, {time.time() - t0:.0f} s", flush=True)
            np.savez(path, X=X, uid=np.array([r[1] for r in sel]), attack=np.array([r[2] for r in sel]),
                     y=np.array([1 if r[3] == "spoof" else 0 for r in sel], np.int8))
            print("wrote", path, X.shape, f"{time.time() - t0:.0f} s", flush=True)


if __name__ == "__main__":
    main()
