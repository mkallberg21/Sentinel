"""Train the voice v9 candidate (docs/VOICE-V9-PLAN.md).

  python scripts/voice/train_v9.py <voice-data> --model xlsr [train_v6 options]

v8's recipe (train_v8.py: v6 data and augmentation, random band limiting before the channel) on
the v9 manifest (v6 plus real Earnings-22 call clips, prep_v9.py), with the plan's one addition:
with probability CONF_P, a training clip, real or synthetic alike, goes through a conference
bridge chain instead of the usual channel. The same rate on both classes is the point: sounding
like a call must not tell real from synthetic. Dev thresholds leave 1.5% of real dev clips
flagged in each band, as in v7 and v8.

Conference bridge chain: light noise (SNR 25 to 40 dB), automatic gain (20 ms frames toward
-20 dBFS, at most 12 dB of gain, smoothed), 300 to 3400 Hz band pass, then G.711 or Opus 16 kbit/s.

Writes <voice-data>/v9/models/ft-<model>.pt and ft-<model>-dev.json.
"""
import os
import sys

import numpy as np
from scipy.signal import butter, sosfiltfilt

sys.path.insert(0, os.path.dirname(__file__))
import channels  # noqa: E402
import train_v6 as v6  # noqa: E402
import train_v8 as v8  # noqa: E402

CONF_P = 0.15
SR = 16000
_BP = butter(4, [300, 3400], btype="band", fs=SR, output="sos")


def agc(x, target_db=-20.0, max_gain_db=12.0, frame=320):
    x = np.asarray(x, np.float64)
    n = len(x) // frame
    if n == 0:
        return x
    rms = np.sqrt((x[: n * frame].reshape(n, frame) ** 2).mean(1) + 1e-12)
    g_db = np.clip(target_db - 20 * np.log10(rms), -12.0, max_gain_db)
    for i in range(1, n):  # smoothing: gain moves at most 1.5 dB per frame
        g_db[i] = g_db[i - 1] + np.clip(g_db[i] - g_db[i - 1], -1.5, 1.5)
    g = np.repeat(10 ** (g_db / 20), frame)
    g = np.pad(g, (0, len(x) - len(g)), mode="edge")
    return x * g


def conference(x, rng):
    x = np.asarray(x, np.float64)
    px = np.mean(x ** 2) + 1e-12
    x = x + rng.standard_normal(len(x)) * np.sqrt(px / 10 ** (rng.uniform(25, 40) / 10))
    x = agc(x)
    x = sosfiltfilt(_BP, x)
    x = np.clip(x, -1, 1)
    return channels.g711(x) if rng.random() < 0.5 else channels.opus16(x)


class Augment(v8.Augment):
    def __call__(self, x):
        if self.rng.random() < CONF_P:
            saved = v8.channels.TRAIN
            v8.channels.TRAIN = [("conference", 1.0, lambda x, r: conference(x, r))]
            try:
                return super().__call__(x)
            finally:
                v8.channels.TRAIN = saved
        return super().__call__(x)


def main():
    root = sys.argv[1]
    if not os.path.exists(os.path.join(root, "v9", "manifest.tsv")):
        raise SystemExit("no v9/manifest.tsv: run prep_v9.py first")
    v6.Augment = Augment
    args = sys.argv[1:]
    if "--round" not in args:
        args += ["--round", "v9"]
    if "--dev-fa" not in args:
        args += ["--dev-fa", "0.015"]
    sys.argv = [sys.argv[0]] + args
    v6.main()


if __name__ == "__main__":
    main()
