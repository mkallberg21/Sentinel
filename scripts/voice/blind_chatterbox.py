"""Blind test for voice v5 (docs/VOICE-V5-PLAN.md): Chatterbox voice clones of held-out people.

Runs in its own environment (chatterbox-tts at github commit ab55923, weights ResembleAI/chatterbox
at 5bb1f6e):
  python scripts/voice/blind_chatterbox.py <voice-data>

For each row of v5/blind/pairs.tsv (uid, group, speaker, reference clip, real clip, text), clones
the speaker from the reference clip and has the clone read the real clip's sentence (first 20
words; the test reads 6 s). Chatterbox's watermark step is replaced by a pass-through (an attacker
would remove it). Writes v5/blind/clone/<uid>.wav at 16 kHz. Nothing here is used for any choice.
"""
import hashlib
import os
import sys
import time

import numpy as np
import soundfile as sf
import torch
from scipy.signal import resample_poly

WEIGHTS = ("ResembleAI/chatterbox", "5bb1f6ee58e50c3b8d408bc82a6d3740c2db6e18")
FILES = ["ve.safetensors", "t3_cfg.safetensors", "s3gen.safetensors", "tokenizer.json", "conds.pt"]


def main():
    root = sys.argv[1]
    from chatterbox.tts import ChatterboxTTS
    from huggingface_hub import snapshot_download
    d = snapshot_download(WEIGHTS[0], revision=WEIGHTS[1], allow_patterns=FILES)
    dev = "cuda" if torch.cuda.is_available() else "cpu"
    m = ChatterboxTTS.from_local(d, dev)
    m.watermarker.apply_watermark = lambda wav, sample_rate=None: wav  # pass-through
    rows = [l.rstrip("\r\n").replace("\\", "/").split("\t") for l in open(os.path.join(root, "v5", "blind", "pairs.tsv"), encoding="utf-8")]
    out_dir = os.path.join(root, "v5", "blind", "clone")
    os.makedirs(out_dir, exist_ok=True)
    t0, failed = time.time(), 0
    for n, (uid, grp, spk, ref, real, text) in enumerate(rows):
        out = os.path.join(out_dir, uid + ".wav")
        if os.path.exists(out):
            continue
        seed = int(hashlib.sha256(uid.encode()).hexdigest()[:8], 16)
        torch.manual_seed(seed)
        words = " ".join(text.split()[:20])
        try:
            y = m.generate(words, audio_prompt_path=os.path.join(root, ref)).squeeze(0).cpu().numpy().astype(np.float64)
        except Exception as e:  # noqa: BLE001
            print(f"skip {uid}: {type(e).__name__}: {e}", flush=True)
            failed += 1
            continue
        if m.sr != 16000:
            from math import gcd
            g = gcd(int(m.sr), 16000)
            y = resample_poly(y, 16000 // g, int(m.sr) // g)
        sf.write(out + ".tmp.wav", np.clip(y, -1, 1).astype(np.float32), 16000, subtype="PCM_16")
        os.replace(out + ".tmp.wav", out)
        if n % 25 == 0:
            print(f"{n} of {len(rows)}, {time.time() - t0:.0f} s", flush=True)
    print(f"done {len(rows) - failed} of {len(rows)}", flush=True)
    sys.exit(1 if failed > 3 else 0)


if __name__ == "__main__":
    main()
