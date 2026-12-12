"""Build the v4 voice training data (docs/VOICE-V4-PLAN.md).

  python scripts/voice/gen_v4.py manifest <voice-data>
  python scripts/voice/gen_v4.py generate <voice-data> --worker I --of N

`manifest` lists every clip once, deterministically: real speech (ASVspoof 2019 bona fide train
and dev, LibriSpeech dev-clean and dev-other split by speaker), one vocoded copy of every real
clip (vocoder chosen by hash: Vocos 60%, SpeechT5 HiFi-GAN 35%, BigVGAN 5%, BigVGAN being 100
times slower on CPU), and text-to-speech clips (Kokoro, Piper, SpeechT5) reading LibriSpeech
sentences, split like the speakers who read them. ASVspoof's own synthetic clips are listed too.
Writes <voice-data>/v4/manifest.tsv: id, split, label (1 synthetic), source, generator, path.

`generate` writes the missing clips (16 kHz, 16-bit WAV, at most 6 s) for its share of the
manifest; it can be stopped and restarted. Generated audio stays outside the repo.
"""
import argparse
import glob
import hashlib
import os
import sys
import time

import numpy as np
import soundfile as sf

sys.path.insert(0, os.path.dirname(__file__))
SECONDS = 6
TTS_PER_GENERATOR = 1500


def h(s, mod):
    return int(hashlib.sha256(s.encode()).hexdigest()[:8], 16) % mod


def manifest(root):
    rows = []
    # ASVspoof 2019 (train, dev): bona fide and its own attacks A01 to A06
    for line in open(os.path.join(root, "asvspoof2019", "protocol.tsv")):
        split, uid, attack, key = line.rstrip("\r\n").split("\t")[:4]
        if split not in ("train", "dev"):
            continue
        rows.append((uid, split, int(key == "spoof"), "asvspoof2019", attack if key == "spoof" else "-",
                     os.path.join("asvspoof2019", split, uid + ".flac")))
    # LibriSpeech dev-clean and dev-other: a quarter of the speakers go to dev
    libri = sorted(glob.glob(os.path.join(root, "libri-dev", "LibriSpeech", "dev-*", "*", "*", "*.flac")))
    texts = {}
    for t in glob.glob(os.path.join(root, "libri-dev", "LibriSpeech", "dev-*", "*", "*", "*.trans.txt")):
        for line in open(t):
            k, v = line.strip().split(" ", 1)
            texts[k] = v.capitalize()
    for f in libri:
        uid = os.path.basename(f)[:-5]
        spk = uid.split("-")[0]
        split = "dev" if h("spk" + spk, 4) == 0 else "train"
        rows.append((uid, split, 0, "librispeech", "-", os.path.relpath(f, root)))
    # one vocoded copy of every real clip
    real = [r for r in rows if r[2] == 0]
    for uid, split, _, src, _, _ in real:
        k = h("voc" + uid, 20)
        voc = "bigvgan" if k == 0 else ("speecht5-hifigan" if k < 8 else "vocos")
        rows.append((f"voc-{voc}-{uid}", split, 1, "vocoded:" + src, voc, os.path.join("v4", "audio", split, f"voc-{voc}-{uid}.wav")))
    # text to speech reading LibriSpeech sentences, split like their readers
    sent = sorted(texts.items())
    for gen in ("kokoro", "piper", "speecht5"):
        pick = [sent[i] for i in np.random.default_rng(h(gen, 1000)).choice(len(sent), TTS_PER_GENERATOR, replace=False)]
        for uid, _ in pick:
            split = "dev" if h("spk" + uid.split("-")[0], 4) == 0 else "train"
            rows.append((f"tts-{gen}-{uid}", split, 1, "tts", gen, os.path.join("v4", "audio", split, f"tts-{gen}-{uid}.wav")))
    os.makedirs(os.path.join(root, "v4"), exist_ok=True)
    with open(os.path.join(root, "v4", "manifest.tsv"), "w", newline="\n") as f:
        for r in rows:
            f.write("\t".join(map(str, r)) + "\n")
    with open(os.path.join(root, "v4", "texts.tsv"), "w", newline="\n", encoding="utf-8") as f:
        for k, v in sorted(texts.items()):
            f.write(f"{k}\t{v}\n")
    from collections import Counter
    c = Counter((r[1], r[2], r[4] if r[3] in ("tts",) or r[3].startswith("vocoded") else r[3]) for r in rows)
    for k in sorted(c):
        print(k, c[k])


def generate(root, worker, of):
    import torch
    if not torch.cuda.is_available():
        torch.set_num_threads(max(1, (os.cpu_count() or 4) // of))
    from train import load

    import generators as g

    # paths may be stored with Windows separators; normalise so the same manifest works on Linux
    rows = [l.rstrip("\r\n").replace("\\", "/").split("\t") for l in open(os.path.join(root, "v4", "manifest.tsv"))]
    texts = dict(l.rstrip("\r\n").split("\t", 1) for l in open(os.path.join(root, "v4", "texts.tsv"), encoding="utf-8"))
    real_path = {r[0]: r[5] for r in rows if r[2] == "0"}
    todo = [r for i, r in enumerate(rows) if r[5].startswith("v4") and i % of == worker
            and not os.path.exists(os.path.join(root, r[5]))]
    # one generator at a time, so each model is loaded once
    order = ["vocos", "speecht5-hifigan", "piper", "kokoro", "speecht5", "bigvgan"]
    todo.sort(key=lambda r: order.index(r[4]))
    print(f"worker {worker}: {len(todo)} clips to make", flush=True)
    models, t0 = {}, time.time()
    for n, (cid, split, _, src, gen, path) in enumerate(todo):
        rng = np.random.default_rng(h(cid, 2**31))
        if gen not in models:
            models.clear()
            models[gen] = {"vocos": g.VocosV, "speecht5-hifigan": g.SpeechT5, "bigvgan": g.BigVGAN,
                           "piper": g.PiperV, "kokoro": g.KokoroV, "speecht5": g.SpeechT5}[gen]()
        m = models[gen]
        try:
            if src.startswith("vocoded"):
                uid = cid.split("-", 2)[2] if gen != "speecht5-hifigan" else cid[len("voc-speecht5-hifigan-"):]
                x = load(os.path.join(root, real_path[uid]))[: SECONDS * 16000].astype(np.float32)
                y = m.vocode(x)
            else:
                text = texts[cid.split("-", 2)[2]]
                r = m.say(text, rng)
                y = r[0] if isinstance(r, tuple) else r
        except Exception as e:  # a generator failing on one sentence must not stop the run
            print(f"skip {cid}: {e}", flush=True)
            continue
        y = np.clip(np.asarray(y, np.float32)[: SECONDS * 16000], -1, 1)
        out = os.path.join(root, path)
        os.makedirs(os.path.dirname(out), exist_ok=True)
        sf.write(out + ".tmp.wav", y, 16000, subtype="PCM_16")
        os.replace(out + ".tmp.wav", out)
        if n % 200 == 0:
            print(f"worker {worker}: {n} of {len(todo)} ({gen}), {time.time() - t0:.0f} s", flush=True)
    print(f"worker {worker}: done, {time.time() - t0:.0f} s", flush=True)


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("cmd", choices=["manifest", "generate"])
    ap.add_argument("root")
    ap.add_argument("--worker", type=int, default=0)
    ap.add_argument("--of", type=int, default=1)
    a = ap.parse_args()
    manifest(a.root) if a.cmd == "manifest" else generate(a.root, a.worker, a.of)
