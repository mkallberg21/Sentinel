"""Train the voice v8 candidate (docs/VOICE-V8-PLAN.md).

  python scripts/voice/train_v8.py <voice-data> --model xlsr [train_v6 options]

v6's ft-xlsr recipe (train_v6.py, unchanged: v6 data, rooms, noise, gain, one v6 channel per clip,
dev thresholds per band) with the plan's one change: before the channel, each training clip, real
or synthetic alike, is low-passed with probability BAND_P at a cut-off drawn uniformly from
CUT_LO_HZ to CUT_HI_HZ. The same rate on both classes is the point: band limiting alone must not
tell real from synthetic. The v7 training clones are not used (the v8 manifest is v6's).
Dev thresholds leave 1.5% of real dev clips flagged in each band, as in v7.

Writes <voice-data>/v8/models/ft-<model>.pt and ft-<model>-dev.json.
"""
import os
import shutil
import sys

import numpy as np
from scipy.signal import butter, sosfiltfilt

sys.path.insert(0, os.path.dirname(__file__))
import channels  # noqa: E402
import train_v5 as v5  # noqa: E402
import train_v6 as v6  # noqa: E402

BAND_P = 0.5
CUT_LO_HZ = 3400.0
CUT_HI_HZ = 7000.0
SR = 16000


def band_limit(x, rng):
    """With probability BAND_P, an 8th-order zero-phase low-pass at a random cut-off."""
    if rng.random() >= BAND_P:
        return x
    cut = rng.uniform(CUT_LO_HZ, CUT_HI_HZ)
    sos = butter(8, cut, btype="low", fs=SR, output="sos")
    return sosfiltfilt(sos, np.asarray(x, np.float64)).astype(x.dtype, copy=False)


class Augment(v5.Augment):
    """v6's Augment (room, noise, gain, then one channel) with the band limiter before the channel."""

    def __call__(self, x):
        rng = self.rng
        saved = v5.CONDS
        v5.CONDS = [lambda y: y] * 3
        try:
            x = super().__call__(x)
        finally:
            v5.CONDS = saved
        x = band_limit(np.clip(x, -1, 1), rng)
        probs = np.array([p for _, p, _ in channels.TRAIN])
        k = rng.choice(len(channels.TRAIN), p=probs / probs.sum())
        out = channels.TRAIN[k][2](np.clip(x, -1, 1), rng)
        if channels.TRAIN[k][0] == "opus 16k" and rng.random() < 0.25:
            import gc
            gc.collect()
        return out


def main():
    root = sys.argv[1]
    src, dst = os.path.join(root, "v6", "manifest.tsv"), os.path.join(root, "v8", "manifest.tsv")
    if not os.path.exists(dst):
        os.makedirs(os.path.dirname(dst), exist_ok=True)
        shutil.copyfile(src, dst)
    v6.Augment = Augment  # TrainSet builds its Augment from train_v6's module globals
    args = sys.argv[1:]
    if "--round" not in args:
        args += ["--round", "v8"]
    if "--dev-fa" not in args:
        args += ["--dev-fa", "0.015"]
    sys.argv = [sys.argv[0]] + args
    v6.main()


if __name__ == "__main__":
    main()
