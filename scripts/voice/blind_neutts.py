"""Blind test for voice v9 (docs/VOICE-V9-PLAN.md): NeuTTS Air voice clones of held-out audiobook readers.

Runs in its own environment (neuphonic/neutts at github commit 13bfaf3, the last Apache 2.0 code;
weights neuphonic/neutts-air at b301ad6 and neuphonic/neucodec at a940021, Apache 2.0; espeak-ng
for the phonemizer):
  python scripts/voice/blind_neutts.py <voice-data> [first n rows, smoke test only]
  python scripts/voice/blind_neutts.py --sample <neutts checkout> <out.wav>   (PC check, Neuphonic's own sample voice)

For each row of v9/blind/pairs.tsv (uid, corpus, speaker, reference clip, real clip, text),
NeuTTS Air encodes the reference clip, hears its transcript (v9/blind/ref-texts.tsv) and reads the
real clip's sentence (first 20 words; the test reads 6 s). A pair is left out and counted when its
reference has no transcript or is longer than REF_MAX_S (NeuTTS asks for 3 to 15 s). The Perth
watermark is off (the plan: a fraudster would not add one). Writes v9/blind/clone/<uid>.wav at
16 kHz and v9/blind/failed-neutts.tsv. Real calls are never cloned. Nothing here is used for any choice.
"""
import hashlib
import os
import sys
import time

import numpy as np
import soundfile as sf
import torch
from scipy.signal import resample_poly

OUT_SR = 24000
REF_MAX_S = 15.0
BACKBONE = "neuphonic/neutts-air"
CODEC = "neuphonic/neucodec"


def model():
    from neuttsair.neutts import NeuTTSAir
    dev = "cuda" if torch.cuda.is_available() else "cpu"
    tts = NeuTTSAir(backbone_repo=BACKBONE, backbone_device=dev, codec_repo=CODEC, codec_device=dev)
    tts.watermarker = None  # watermark off (plan)
    return tts


def to16(y):
    y = resample_poly(np.asarray(y, np.float64).reshape(-1), 2, 3)
    return np.clip(y, -1, 1).astype(np.float32)


def sample(checkout, out):
    tts = model()
    ref = os.path.join(checkout, "samples", "dave.wav")
    text = open(os.path.join(checkout, "samples", "dave.txt"), encoding="utf-8").read().strip()
    torch.manual_seed(0)
    t0 = time.time()
    y = tts.infer("Hello, this is a short check that the cloning system runs on this computer.",
                  tts.encode_reference(ref), text)
    sf.write(out, to16(y), 16000, subtype="PCM_16")
    print(f"sample: {len(y) / OUT_SR:.2f} s of audio in {time.time() - t0:.0f} s, peak {np.abs(y).max():.3f}", flush=True)


def main():
    if sys.argv[1] == "--sample":
        return sample(sys.argv[2], sys.argv[3])
    root = sys.argv[1]
    limit = int(sys.argv[2]) if len(sys.argv) > 2 else 0
    tts = model()
    base = os.path.join(root, "v9", "blind")
    rows = [l.rstrip("\r\n").replace("\\", "/").split("\t") for l in open(os.path.join(base, "pairs.tsv"), encoding="utf-8")]
    ref_text = dict(l.rstrip("\r\n").split("\t", 1) for l in open(os.path.join(base, "ref-texts.tsv"), encoding="utf-8"))
    if limit:
        rows = rows[:limit]
    out_dir = os.path.join(base, "clone")
    os.makedirs(out_dir, exist_ok=True)
    failed, t0 = [], time.time()
    for n, (uid, corpus, spk, ref, real, text) in enumerate(rows):
        out = os.path.join(out_dir, uid + ".wav")
        if os.path.exists(out):
            continue
        rp = os.path.join(root, ref)
        if not ref_text.get(uid, "").strip():
            print(f"skip {uid}: reference has no transcript", flush=True)
            failed.append(uid)
            continue
        if sf.info(rp).duration > REF_MAX_S:
            print(f"skip {uid}: reference over {REF_MAX_S:.0f} s", flush=True)
            failed.append(uid)
            continue
        torch.manual_seed(int(hashlib.sha256(uid.encode()).hexdigest()[:8], 16))
        try:
            y = tts.infer(" ".join(text.split()[:20]), tts.encode_reference(rp), ref_text[uid].strip())
        except Exception as e:  # noqa: BLE001
            print(f"skip {uid}: {type(e).__name__}: {e}", flush=True)
            failed.append(uid)
            continue
        if y is None or len(y) < OUT_SR:
            print(f"skip {uid}: under 1 s of audio", flush=True)
            failed.append(uid)
            continue
        sf.write(out + ".tmp.wav", to16(y), 16000, subtype="PCM_16")
        os.replace(out + ".tmp.wav", out)
        if n % 25 == 0:
            print(f"{n} of {len(rows)}, {time.time() - t0:.0f} s", flush=True)
    with open(os.path.join(base, "failed-neutts.tsv"), "w", newline="\n") as f:
        f.writelines(u + "\n" for u in failed)
    print(f"done {len(rows) - len(failed)} of {len(rows)}, {time.time() - t0:.0f} s", flush=True)
    sys.exit(1 if len(failed) > 0.01 * len(rows) + 3 else 0)


if __name__ == "__main__":
    main()
