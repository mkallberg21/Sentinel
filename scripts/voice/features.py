"""Voice features for the synthetic-voice model. src/voice.rs in sentinel-core must match
this file step for step (parity test: crates/sentinel-core/testdata/voice-vectors.json).

Input: mono samples at 16 kHz in [-1, 1], 1 to 6 seconds.
1. Pre-emphasis 0.97.
2. Frames of 400 samples (25 ms), hop 160, Hamming window, zero-padded to 512, power spectrum.
3. Frames quieter than 1e-4 times the loudest frame are dropped (silence).
4. 30 triangular filters spaced evenly from 0 to 8 kHz, natural log of filter energy + 1e-10.
5. LFCC: orthonormal DCT-II of the log energies, first 20.
6. Deltas: (c[t+1] - c[t-1]) / 2, ends clamped.
7. Utterance vector: mean and standard deviation of LFCC (20), deltas (20) and log filter
   energies (30): 140 numbers.
"""

import numpy as np

SR = 16000
FRAME = 400
HOP = 160
NFFT = 512
NFILT = 30
NCEP = 20
DIM = 2 * (NCEP + NCEP + NFILT)


def filterbank():
    bins = NFFT // 2 + 1
    edges = np.linspace(0, bins - 1, NFILT + 2)
    fb = np.zeros((NFILT, bins))
    for m in range(NFILT):
        lo, c, hi = edges[m], edges[m + 1], edges[m + 2]
        for k in range(bins):
            if lo < k <= c:
                fb[m, k] = (k - lo) / (c - lo)
            elif c < k < hi:
                fb[m, k] = (hi - k) / (hi - c)
    return fb


def dct_matrix():
    n = np.arange(NFILT)
    d = np.zeros((NCEP, NFILT))
    for k in range(NCEP):
        d[k] = np.cos(np.pi * k * (2 * n + 1) / (2 * NFILT)) * (np.sqrt(1 / NFILT) if k == 0 else np.sqrt(2 / NFILT))
    return d


FB = filterbank()
DCT = dct_matrix()
WIN = 0.54 - 0.46 * np.cos(2 * np.pi * np.arange(FRAME) / (FRAME - 1))


def features(x):
    x = np.asarray(x, dtype=np.float64)
    if len(x) < FRAME:
        x = np.concatenate([x, np.zeros(FRAME - len(x))])
    y = np.concatenate([[x[0]], x[1:] - 0.97 * x[:-1]])
    n = 1 + (len(y) - FRAME) // HOP
    idx = np.arange(FRAME)[None, :] + HOP * np.arange(n)[:, None]
    fr = y[idx] * WIN
    spec = np.abs(np.fft.rfft(fr, NFFT)) ** 2
    e = spec.sum(axis=1)
    keep = e >= 1e-4 * e.max() if e.max() > 0 else np.ones(n, bool)
    spec = spec[keep]
    logfb = np.log(spec @ FB.T + 1e-10)
    c = logfb @ DCT.T
    p = np.vstack([c[:1], c, c[-1:]])
    d = (p[2:] - p[:-2]) / 2
    parts = [c, d, logfb]
    return np.concatenate([np.concatenate([m.mean(0), m.std(0)]) for m in parts])
