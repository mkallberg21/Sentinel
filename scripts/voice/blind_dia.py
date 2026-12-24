"""Blind test for voice v8 (docs/VOICE-V8-PLAN.md, amendment 1): Dia voice clones of held-out people.

Runs in its own environment (nari-labs/dia at github commit 876125e, Apache 2.0, torch 2.6;
weights nari-labs/Dia-1.6B-0626 at ef2795f, Apache 2.0, downloaded to a local folder first):
  python scripts/voice/blind_dia.py <voice-data> <weights dir> [first n rows, smoke test only]

For each row of v8/blind/pairs.tsv (uid, corpus, speaker, reference clip, real clip, text), Dia
hears the reference clip with its transcript (v8/blind/ref-texts.tsv) and continues in that voice
reading the real clip's sentence (first 20 words; the test reads 6 s). Dia returns only the new
speech. A pair whose reference has no transcript (cut at 30 s) is left out and counted, as the
plan fixes. Dia adds no watermark (none in its README or package code at 876125e, checked 23 Dec 2026). Sampling settings are Dia's
own voice-cloning example's. Writes v8/blind/clone/<uid>.wav at 16 kHz and
v8/blind/failed-dia.tsv (the ids left out). Nothing here is used for any choice.
"""
import hashlib
import os
import sys
import time

import numpy as np
import soundfile as sf
import torch
from scipy.signal import resample_poly

SETTINGS = {"cfg_scale": 4.0, "temperature": 1.8, "top_p": 0.90, "cfg_filter_top_k": 50}
OUT_SR = 44100


def main():
    root, weights = sys.argv[1], sys.argv[2]
    limit = int(sys.argv[3]) if len(sys.argv) > 3 else 0
    from dia.model import Dia
    dev = torch.device("cuda" if torch.cuda.is_available() else "cpu")
    dtype = "float16" if dev.type == "cuda" else "float32"
    m = Dia.from_pretrained(weights, compute_dtype=dtype, device=dev)
    base = os.path.join(root, "v8", "blind")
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
        if not ref_text.get(uid, "").strip():
            print(f"skip {uid}: reference has no transcript", flush=True)
            failed.append(uid)
            continue
        torch.manual_seed(int(hashlib.sha256(uid.encode()).hexdigest()[:8], 16))
        # one speaker: one [S1] tag over transcript and new sentence (Dia's README: never [S1] ... [S1])
        prompt = f"[S1] {ref_text[uid].strip()} {' '.join(text.split()[:20])}"
        try:
            y = m.generate(prompt, audio_prompt=os.path.join(root, ref), use_torch_compile=False, **SETTINGS)
        except Exception as e:  # noqa: BLE001
            print(f"skip {uid}: {type(e).__name__}: {e}", flush=True)
            failed.append(uid)
            continue
        if y is None or len(y) < OUT_SR:
            print(f"skip {uid}: under 1 s of audio", flush=True)
            failed.append(uid)
            continue
        y = resample_poly(np.asarray(y, np.float64).reshape(-1), 160, 441)
        sf.write(out + ".tmp.wav", np.clip(y, -1, 1).astype(np.float32), 16000, subtype="PCM_16")
        os.replace(out + ".tmp.wav", out)
        if n % 25 == 0:
            print(f"{n} of {len(rows)}, {time.time() - t0:.0f} s", flush=True)
    with open(os.path.join(base, "failed-dia.tsv"), "w", newline="\n") as f:
        f.writelines(u + "\n" for u in failed)
    print(f"done {len(rows) - len(failed)} of {len(rows)}, {time.time() - t0:.0f} s", flush=True)
    sys.exit(1 if len(failed) > 0.01 * len(rows) + 3 else 0)


if __name__ == "__main__":
    main()
