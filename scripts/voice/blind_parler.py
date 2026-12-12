"""Blind test for voice model v4 (docs/VOICE-V4-PLAN.md): Parler-TTS mini v1 (Apache 2.0),
a generator family absent from training, reading LibriSpeech test-clean sentences; the real
side is the LibriSpeech test-clean recordings of those sentences (CC BY 4.0, speakers absent
from training). Nothing here is used for any choice.

Runs in its own environment (parler-venv: parler-tts at commit d108732, transformers 4.46):
  python scripts/voice/blind_parler.py <voice-data> [--n 300]

Writes <voice-data>/blind-parler/<uid>.wav (16 kHz) and pairs.tsv (uid, real flac, wav, description).
"""
import argparse
import glob
import os
import random

import numpy as np
import soundfile as sf
import torch
from scipy.signal import resample_poly

REVISION = "0392b9451a"  # parler-tts/parler-tts-mini-v1
SEED = 23
# speaker descriptions in Parler's own vocabulary; chosen before any result
GENDER = ["A female speaker", "A male speaker", "A woman", "A man"]
PACE = ["speaks at a moderate speed", "speaks slightly fast", "speaks slowly", "delivers her words quickly"]
PITCH = ["with a moderate pitch", "with a low pitch", "with a high pitch", "with an expressive and animated tone"]
QUALITY = ["The recording is very clear and close-sounding.", "The recording is of very high quality.",
           "The recording is slightly distant and has some background noise.", "The audio is clear."]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("root")
    ap.add_argument("--n", type=int, default=300)
    a = ap.parse_args()
    from parler_tts import ParlerTTSForConditionalGeneration
    from transformers import AutoTokenizer

    libri = sorted(glob.glob(os.path.join(a.root, "librispeech", "**", "*.flac"), recursive=True))
    trans = {}
    for t in glob.glob(os.path.join(a.root, "librispeech", "**", "*.trans.txt"), recursive=True):
        for line in open(t):
            k, v = line.strip().split(" ", 1)
            trans[k] = v.capitalize()
    rnd = random.Random(SEED)
    pick = rnd.sample(libri, a.n)
    out = os.path.join(a.root, "blind-parler")
    os.makedirs(out, exist_ok=True)
    DEV = "cuda" if torch.cuda.is_available() else "cpu"
    torch.set_num_threads(max(1, (os.cpu_count() or 4) // 2))
    model = ParlerTTSForConditionalGeneration.from_pretrained("parler-tts/parler-tts-mini-v1", revision=REVISION).eval().to(DEV)
    tok = AutoTokenizer.from_pretrained("parler-tts/parler-tts-mini-v1", revision=REVISION)
    sr = model.config.sampling_rate
    # generation is left to right, so stopping at 6.5 s yields the same first 6 s (all the test
    # uses) as voicing the whole sentence, at a fraction of the CPU time
    fps = getattr(model.config.audio_encoder, "frame_rate", 86)
    max_tokens = int(6.5 * fps) + model.decoder.config.num_codebooks
    rows = []
    for i, f in enumerate(pick):
        uid = os.path.basename(f)[:-5]
        desc = f"{rnd.choice(GENDER)} {rnd.choice(PACE)} {rnd.choice(PITCH)}. {rnd.choice(QUALITY)}"
        wav = os.path.join(out, uid + ".wav")
        if not os.path.exists(wav):
            torch.manual_seed(SEED + i)
            with torch.inference_mode():
                y = model.generate(input_ids=tok(desc, return_tensors="pt").input_ids.to(DEV),
                                   prompt_input_ids=tok(trans[uid], return_tensors="pt").input_ids.to(DEV),
                                   do_sample=True, temperature=1.0,
                                   max_new_tokens=max_tokens).cpu().numpy().squeeze()
            y = resample_poly(y.astype(np.float64), 16000, sr) if sr != 16000 else y
            sf.write(wav + ".tmp.wav", np.clip(y, -1, 1).astype(np.float32), 16000, subtype="PCM_16")
            os.replace(wav + ".tmp.wav", wav)
        rows.append((uid, os.path.relpath(f, a.root), os.path.relpath(wav, a.root), desc))
        if i % 25 == 0:
            print(f"{i} of {a.n}", flush=True)
    with open(os.path.join(out, "pairs.tsv"), "w", newline="\n") as fh:
        for r in rows:
            fh.write("\t".join(r) + "\n")
    print("done", len(rows))


if __name__ == "__main__":
    main()
