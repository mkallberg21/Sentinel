"""Check prep_v6.decode against soundfile on synthetic WAV files (F-30).

  python scripts/voice/test_decode.py

Mono and stereo, 16-bit and 32-bit integer PCM and 32-bit float, 16 and 24 kHz: the decoded
signal must match soundfile's own reading (resampled the same way) and stay within full scale.
Before the F-30 fix, stereo 16-bit came out about 32768 times too loud.
"""
import io
import os
import sys

import numpy as np
import soundfile as sf
from scipy.signal import resample_poly

sys.path.insert(0, os.path.dirname(__file__))
from prep_v6 import decode  # noqa: E402


def main():
    rng = np.random.default_rng(0)
    bad = 0
    for sr in (16000, 24000):
        t = np.arange(sr) / sr
        sig = 0.5 * np.sin(2 * np.pi * 440 * t) + 0.05 * rng.standard_normal(sr)
        for ch in (1, 2):
            data = np.stack([sig, 0.8 * sig], 1)[:, :ch]
            for subtype in ("PCM_16", "PCM_32", "FLOAT"):
                buf = io.BytesIO()
                sf.write(buf, data, sr, subtype=subtype, format="WAV")
                b = buf.getvalue()
                got = decode(b)
                ref, rsr = sf.read(io.BytesIO(b), dtype="float64", always_2d=True)
                ref = ref.mean(1)
                if rsr != 16000:
                    ref = resample_poly(ref, 16000 // 8000, rsr // 8000)
                err = float(np.abs(got[: len(ref)] - ref[: len(got)]).max())
                ok = err < 1e-3 and np.abs(got).max() <= 1.0
                bad += not ok
                print(f"{'ok  ' if ok else 'FAIL'} {sr} Hz, {ch} ch, {subtype}: max error {err:.2e}, peak {np.abs(got).max():.3f}")
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
