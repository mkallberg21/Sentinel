"""Out-of-domain test of the shipped voice model (weights read from voice_params.rs).

  python ood_test.py DATA_ROOT [--n 200]

Bona fide: LibriSpeech test-clean (audiobook recordings, CC BY 4.0), never used in training.
Synthetic: the same sentences read by Microsoft Edge neural text-to-speech voices (edge-tts),
a generator family absent from ASVspoof 2019. Audio is generated into DATA_ROOT and not
committed. Each condition (clean, phone band, Opus 16k) is applied to both classes.
Writes docs/voice-ood-report.json.
"""

import argparse
import glob
import json
import os
import random
import re
import subprocess
import sys

import numpy as np

sys.path.insert(0, os.path.dirname(__file__))
from features import features  # noqa: E402
from train import CONDITIONS, eer, load, rates  # noqa: E402

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))


def params():
    src = open(os.path.join(ROOT, "crates/sentinel-core/model/voice_params.rs")).read()
    def arr(name):
        body = re.search(rf"pub const {name}: \[f64; \d+\] = \[(.*?)\];", src, re.S).group(1)
        return np.array([float(t) for t in body.replace("\n", " ").split(",") if t.strip()])
    def num(name):
        return float(re.search(rf"pub const {name}: (?:f64|usize) = ([^;]+);", src).group(1))
    h = int(num("HIDDEN"))
    return dict(mean=arr("MEAN"), scale=arr("SCALE"), w1=arr("W1").reshape(-1, h), b1=arr("B1"), w2=arr("W2"), b2=num("B2"), thr=num("THRESHOLD"))


def score(p, f):
    z = np.maximum(((f - p["mean"]) / p["scale"]) @ p["w1"] + p["b1"], 0) @ p["w2"] + p["b2"]
    return 1 / (1 + np.exp(-z))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("root")
    ap.add_argument("--n", type=int, default=200)
    a = ap.parse_args()
    libri = sorted(glob.glob(os.path.join(a.root, "librispeech", "**", "*.flac"), recursive=True))
    trans = {}
    for t in glob.glob(os.path.join(a.root, "librispeech", "**", "*.trans.txt"), recursive=True):
        for line in open(t):
            k, v = line.strip().split(" ", 1)
            trans[k] = v.capitalize()
    rng = random.Random(11)
    pick = rng.sample(libri, a.n)
    voices = [v for v in subprocess.run(["uvx", "edge-tts", "--list-voices"], capture_output=True, text=True).stdout.split("\n") if v.startswith("en-")]
    voices = [v.split()[0] for v in voices]
    tts_dir = os.path.join(a.root, "edge-tts")
    os.makedirs(tts_dir, exist_ok=True)
    jobs = []
    for i, f in enumerate(pick):
        uid = os.path.basename(f)[:-5]
        out = os.path.join(tts_dir, uid + ".mp3")
        if not os.path.exists(out):
            jobs.append((trans[uid], voices[i % len(voices)], out))

    for text, voice, out in jobs:
        subprocess.run(["uvx", "edge-tts", "--text", text, "--voice", voice, "--write-media", out], check=True, capture_output=True)
    p = params()
    report = {"bona_fide": "LibriSpeech test-clean (CC BY 4.0)", "synthetic": "Microsoft Edge neural TTS (edge-tts), %d voices" % len(set(voices[i % len(voices)] for i in range(a.n))), "n_each": a.n, "threshold": p["thr"], "conditions": {}}
    from scipy.signal import resample_poly
    for cond, fn in CONDITIONS.items():
        s, y = [], []
        for f in pick:
            uid = os.path.basename(f)[:-5]
            x = load(f)
            s.append(score(p, features(fn(x))))
            y.append(0)
            t = load(os.path.join(tts_dir, uid + ".mp3"))
            # edge-tts gives 24 kHz mp3: bring it to 16 kHz like the app does
            t = resample_poly(t, 2, 3)[: 6 * 16000]
            s.append(score(p, features(fn(t))))
            y.append(1)
        s, y = np.array(s), np.array(y)
        report["conditions"][cond] = rates(s, y, p["thr"]) | {"eer": eer(s, y)}
    print(json.dumps(report, indent=1))
    with open(os.path.join(ROOT, "docs/voice-ood-report.json"), "w", newline="\n") as f:
        json.dump(report, f, indent=1)


if __name__ == "__main__":
    main()
