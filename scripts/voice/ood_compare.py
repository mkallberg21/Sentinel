"""Out-of-domain comparison of the shipped voice model (v3 CNN) and the wav2vec 2.0 probe.

  python scripts/voice/ood_compare.py <voice-data> <ssl-dir> <report.json> [--n 300] [--layer L]

Real speech: LibriSpeech test-clean (audiobooks, CC BY 4.0), never used for training or for
any choice. Synthetic: the same sentences read by Microsoft Edge neural text-to-speech voices
(edge-tts, all English voices in turn), a generator family absent from ASVspoof 2019. The
generated audio stays in <voice-data>/edge-tts and is not committed; it is used for testing
only. Each condition (clean, phone band, Opus 16 kbit/s) is applied to both classes.

Neither model is changed here: v3 uses its weights and dev threshold (voice-cnn.pt,
docs/voice-model-v3-report.json); the probe is refit on the training features of the layer
chosen on dev (train_ssl_probe.py) with its threshold at 2% of dev real speech flagged.
"""
import argparse
import glob
import json
import os
import random
import subprocess
import time
import sys

import numpy as np
import torch
from scipy.signal import resample_poly
from sklearn.linear_model import LogisticRegression
from sklearn.preprocessing import StandardScaler

sys.path.insert(0, os.path.dirname(__file__))
from extract_lfb import lfb  # noqa: E402
from extract_ssl import REVISION  # noqa: E402
from train import load, opus, phone_band  # noqa: E402
from train_cnn import Net  # noqa: E402
from train_ssl_probe import at_far, eer  # noqa: E402

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
CONDITIONS = {"clean": lambda x: x, "phone band": phone_band, "opus 16k": opus}
SECONDS = 6


def rates(y, s, t):
    s = np.asarray(s, np.float64)
    return {"caught": round(float((s[y == 1] > t).mean()), 4), "false_alarms": round(float((s[y == 0] > t).mean()), 4),
            "eer": round(eer(y, s), 4)}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("data")
    ap.add_argument("ssl")
    ap.add_argument("out")
    ap.add_argument("--n", type=int, default=300)
    ap.add_argument("--layer", type=int, default=None)
    a = ap.parse_args()

    # the clips and their sentences
    libri = sorted(glob.glob(os.path.join(a.data, "librispeech", "**", "*.flac"), recursive=True))
    trans = {}
    for t in glob.glob(os.path.join(a.data, "librispeech", "**", "*.trans.txt"), recursive=True):
        for line in open(t):
            k, v = line.strip().split(" ", 1)
            trans[k] = v.capitalize()
    pick = random.Random(11).sample(libri, a.n)
    voices = subprocess.run(["uvx", "edge-tts", "--list-voices"], capture_output=True, text=True).stdout.split("\n")
    voices = sorted(v.split()[0] for v in voices if v.startswith("en-"))
    tts = os.path.join(a.data, "edge-tts")
    os.makedirs(tts, exist_ok=True)
    pairs = []
    for i, f in enumerate(pick):
        uid = os.path.basename(f)[:-5]
        out = os.path.join(tts, uid + ".mp3")
        voice = voices[i % len(voices)]
        if not os.path.exists(out) or os.path.getsize(out) == 0:
            for attempt in range(4):
                r = subprocess.run(["uvx", "edge-tts", "--text", trans[uid], "--voice", voice, "--write-media", out],
                                   capture_output=True)
                if r.returncode == 0 and os.path.exists(out) and os.path.getsize(out) > 0:
                    break
                if os.path.exists(out):
                    os.remove(out)
                time.sleep(10 * (attempt + 1))
            else:
                raise SystemExit(f"text-to-speech failed 4 times for {uid}: {r.stderr.decode(errors='replace')[-300:]}")
        pairs.append((f, out, voice))
        if i % 50 == 0:
            print(f"audio {i} of {a.n}", flush=True)

    def clips():
        for real, synth, _ in pairs:
            yield 0, load(real)[: SECONDS * 16000]
            # edge-tts gives 24 kHz: bring it to 16 kHz as the app does
            yield 1, resample_poly(load(synth), 2, 3)[: SECONDS * 16000]

    # v3, unchanged
    v3rep = json.load(open(os.path.join(ROOT, "docs/voice-model-v3-report.json")))
    state = torch.load(os.path.join(a.data, "lfb", "voice-cnn.pt"), map_location="cpu")
    net = Net(np.zeros(60), np.ones(60))
    net.load_state_dict(state)
    net.eval()

    # the probe, refit on train with the dev-chosen layer
    probe_rep = json.load(open(os.path.join(a.data, "ssl-probe-report.json")))
    L = a.layer if a.layer is not None else probe_rep["chosen_on_dev"]["layer"]
    tr = np.load(os.path.join(a.ssl, "ssl-train-clean.npz"))
    dv = np.load(os.path.join(a.ssl, "ssl-dev-clean.npz"))
    sc = StandardScaler().fit(tr["X"][:, L].astype(np.float32))
    clf = LogisticRegression(C=0.1, max_iter=2000, class_weight="balanced")
    clf.fit(sc.transform(tr["X"][:, L].astype(np.float32)), tr["y"])
    t_probe = at_far(dv["y"], clf.decision_function(sc.transform(dv["X"][:, L].astype(np.float32))))
    from transformers import Wav2Vec2Model

    torch.set_num_threads(os.cpu_count() or 4)
    w2v = Wav2Vec2Model.from_pretrained("facebook/wav2vec2-base", revision=REVISION).eval()

    report = {
        "real": "LibriSpeech test-clean (CC BY 4.0), %d clips" % a.n,
        "synthetic": "Microsoft Edge neural text-to-speech, same sentences, %d English voices in turn" % len(set(v for *_, v in pairs)),
        "seconds_per_clip": SECONDS,
        "v3": {"threshold_from_dev": v3rep["threshold"]},
        "probe": {"layer_from_dev": L, "threshold_from_dev": t_probe},
        "conditions": {},
    }
    for cond, fn in CONDITIONS.items():
        y, s3, sp = [], [], []
        with torch.inference_mode():
            for label, x in clips():
                x = fn(x).astype(np.float64)
                y.append(label)
                s3.append(float(net(torch.from_numpy(lfb(x).astype(np.float32))[None, None])[0]))
                z = ((x - x.mean()) / (x.std() + 1e-7)).astype(np.float32)
                h = w2v(torch.from_numpy(z)[None], output_hidden_states=True).hidden_states[L][0].mean(0).numpy()
                sp.append(float(clf.decision_function(sc.transform(h.astype(np.float16).astype(np.float32)[None]))[0]))
        y = np.array(y)
        report["conditions"][cond] = {"v3": rates(y, s3, v3rep["threshold"]), "probe": rates(y, sp, t_probe)}
        print(cond, json.dumps(report["conditions"][cond]), flush=True)
    json.dump(report, open(a.out, "w", newline="\n"), indent=1)


if __name__ == "__main__":
    main()
