"""Phone channels for voice v6 (docs/VOICE-V6-PLAN.md), applied to real and synthetic clips alike.

All take and return 16 kHz float audio in [-1, 1] of the same length.

  phone_band   8 kHz band (as v5)
  opus16       Opus at 16 kbit/s (as v5)
  g711         8 kHz band, then G.711 mu-law 8-bit companding (landline and most VoIP gateways)
  g711_loss    G.711 with 20 ms packets lost at random, each replaced by the previous packet at
               half level (a simple form of packet loss concealment)
  g722         G.722 wideband (HD voice), through FFmpeg's encoder (training only)

AMR and GSM encoders are not in PyAV's FFmpeg build, so those channels are not simulated (a gap
recorded in the plan). Bandwidth: `narrowband(x)` is computed from the audio alone (share of energy
above 4.6 kHz) and decides which of the two thresholds applies.
"""
import io
from fractions import Fraction

import av
import numpy as np
from scipy.signal import resample_poly

from train import opus, phone_band  # noqa: F401  (v5's channels, unchanged)

MU = 255.0
FRAME = 320  # 20 ms at 16 kHz
# Fixed before training, from 70 VoxPopuli and MLS dev clips on the PC: above 4.6 kHz, phone-band
# and G.711 audio held at most 2.1e-6 of the energy, clean and Opus audio at least 7.8e-4.
NARROW_FROM_HZ = 4600
NARROW_SHARE = 1e-4


def fit(y, n):
    """Exactly n samples (codecs may drop or add a few at the end)."""
    y = np.asarray(y, np.float64)[:n]
    return np.pad(y, (0, n - len(y)))


def opus16(x):
    return fit(opus(x), len(x))


def _mulaw(x8):
    """G.711 mu-law: compress, quantise to 8 bits, expand."""
    x8 = np.clip(x8, -1, 1)
    y = np.sign(x8) * np.log1p(MU * np.abs(x8)) / np.log1p(MU)
    q = np.round((y + 1) * 127.5) / 127.5 - 1
    return np.sign(q) * np.expm1(np.abs(q) * np.log1p(MU)) / MU


def g711(x):
    x8 = resample_poly(x, 1, 2)
    return fit(resample_poly(_mulaw(x8), 2, 1), len(x))


def g711_loss(x, rate=0.03, rng=None):
    rng = rng if rng is not None else np.random.default_rng(len(x))
    y = g711(x).copy()
    prev = np.zeros(FRAME)
    for i in range(0, len(y), FRAME):
        seg = y[i : i + FRAME]
        if i and rng.random() < rate:
            y[i : i + FRAME] = 0.5 * prev[: len(seg)]
        prev = np.pad(y[i : i + FRAME], (0, FRAME - len(seg)))
    return y


def g722(x):
    pcm = (np.clip(x, -1, 1) * 32767).astype(np.int16)
    buf = io.BytesIO()
    with av.open(buf, "w", format="wav") as o:
        st = o.add_stream("adpcm_g722", rate=16000)
        st.layout = "mono"
        for i in range(0, len(pcm), 960):
            fr = av.AudioFrame.from_ndarray(pcm[None, i : i + 960], format="s16", layout="mono")
            fr.sample_rate = 16000
            fr.pts = i
            fr.time_base = Fraction(1, 16000)
            for p in st.encode(fr):
                o.mux(p)
        for p in st.encode(None):
            o.mux(p)
    buf.seek(0)
    with av.open(buf) as c:
        s = np.concatenate([f.to_ndarray().reshape(-1) for f in c.decode(audio=0)])
    s = s.astype(np.float64) / 32768.0 if s.dtype.kind == "i" else s.astype(np.float64)
    s = s[: len(x)]
    return np.pad(s, (0, len(x) - len(s)))


def narrowband(x):
    """True when under NARROW_SHARE of the energy is above 4.6 kHz (computed from the audio only)."""
    X = np.abs(np.fft.rfft(np.asarray(x, np.float64))) ** 2
    f = np.fft.rfftfreq(len(x), 1 / 16000)
    tot = X.sum() + 1e-20
    return bool(X[f >= NARROW_FROM_HZ].sum() / tot < NARROW_SHARE)


# scored conditions (dev and test): every clip through each
EVAL = [("clean", lambda x: x), ("phone band", phone_band), ("opus 16k", opus16), ("g711", g711),
        ("g711 3% loss", lambda x: g711_loss(x, 0.03, np.random.default_rng(len(x))))]
# training draws, with probabilities: narrow-band (phone band, g711, g711 loss) is half
TRAIN = [("clean", 0.25, lambda x, r: x), ("opus 16k", 0.15, lambda x, r: opus16(x)), ("g722", 0.10, lambda x, r: g722(x)),
         ("phone band", 0.15, lambda x, r: phone_band(x)), ("g711", 0.20, lambda x, r: g711(x)),
         ("g711 loss", 0.15, lambda x, r: g711_loss(x, r.uniform(0.01, 0.05), r))]
