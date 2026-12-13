"""Blind test for voice v6 (docs/VOICE-V6-PLAN.md): Zonos voice clones of held-out people.

Runs in its own environment (Zyphra/Zonos at github commit bc40d98, Apache 2.0; weights
Zyphra/Zonos-v0.1-transformer at 9d8331f; its speaker-embedding model is fetched by the library):
  python scripts/voice/blind_zonos.py <voice-data>

For each row of v6/blind/pairs.tsv (uid, corpus, speaker, reference clip, real clip, text), clones
the speaker from the reference clip and reads the real clip's sentence (first 20 words; the test
reads 6 s). Zonos adds no watermark. Writes v6/blind/clone/<uid>.wav at 16 kHz.
Nothing here is used for any choice.
"""
import hashlib
import os
import sys
import time

import numpy as np
import soundfile as sf
import torch
from scipy.signal import resample_poly

WEIGHTS = ("Zyphra/Zonos-v0.1-transformer", "9d8331fc49cb5ba8aad2bb56cafd809c66598f4e")


def main():
    root = sys.argv[1]
    limit = int(sys.argv[2]) if len(sys.argv) > 2 else 0  # smoke test on the pod: first n rows
    from zonos.conditioning import make_cond_dict
    from zonos.model import Zonos
    from zonos.speaker_cloning import SpeakerEmbeddingLDA
    dev = "cuda" if torch.cuda.is_available() else "cpu"
    m = Zonos.from_pretrained(WEIGHTS[0], revision=WEIGHTS[1], device=dev)
    m.requires_grad_(False).eval()
    # built on the CPU: under a CUDA device context Zonos's mel filterbank mixes devices and fails
    spk_model = SpeakerEmbeddingLDA(device="cpu")
    rows = [l.rstrip("\r\n").replace("\\", "/").split("\t") for l in open(os.path.join(root, "v6", "blind", "pairs.tsv"), encoding="utf-8")]
    if limit:
        rows = rows[:limit]
    out_dir = os.path.join(root, "v6", "blind", "clone")
    os.makedirs(out_dir, exist_ok=True)
    sr_out = m.autoencoder.sampling_rate
    t0, failed = time.time(), 0
    for n, (uid, corpus, spk, ref, real, text) in enumerate(rows):
        out = os.path.join(out_dir, uid + ".wav")
        if os.path.exists(out):
            continue
        torch.manual_seed(int(hashlib.sha256(uid.encode()).hexdigest()[:8], 16))
        words = " ".join(text.split()[:20])
        try:
            wav, sr = sf.read(os.path.join(root, ref), dtype="float32", always_2d=True)
            _, spk_emb = spk_model(torch.from_numpy(wav.T.copy()), sr)
            spk_emb = spk_emb.unsqueeze(0).to(dev, torch.bfloat16)
            cond = m.prepare_conditioning(make_cond_dict(text=words, speaker=spk_emb, language="en-us"))
            codes = m.generate(cond, max_new_tokens=86 * 12, progress_bar=False)
            y = m.autoencoder.decode(codes).cpu()[0].float().numpy()
            y = y.mean(0) if y.ndim > 1 else y
        except Exception as e:  # noqa: BLE001
            print(f"skip {uid}: {type(e).__name__}: {e}", flush=True)
            failed += 1
            continue
        if sr_out != 16000:
            from math import gcd
            g = gcd(int(sr_out), 16000)
            y = resample_poly(y.astype(np.float64), 16000 // g, int(sr_out) // g)
        if len(y) < 16000:
            print(f"skip {uid}: under 1 s of audio", flush=True)
            failed += 1
            continue
        sf.write(out + ".tmp.wav", np.clip(y, -1, 1).astype(np.float32), 16000, subtype="PCM_16")
        os.replace(out + ".tmp.wav", out)
        if n % 25 == 0:
            print(f"{n} of {len(rows)}, {time.time() - t0:.0f} s", flush=True)
    print(f"done {len(rows) - failed} of {len(rows)}", flush=True)
    sys.exit(1 if failed > 0.01 * len(rows) + 3 else 0)


if __name__ == "__main__":
    main()
