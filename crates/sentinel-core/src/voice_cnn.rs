//! Voice model v3: a small CNN over log filter-bank frames (scripts/voice/train_cnn.py).
//!
//! Input: [`BANDS`] log energies of linearly spaced triangular filters (0 to 8 kHz) per
//! 10 ms frame, up to [`FRAMES`] frames (4 s). Network: per-band normalisation, four blocks
//! of 3x3 convolution, batch norm, ReLU and 2x2 max pooling, then the mean and standard
//! deviation over time of each channel and band, then one linear layer giving a log-odds
//! score. Each block computes its pooled output cell by cell, so the full-resolution
//! activations of a block are never held in memory (the inspection arena is small).

const FRAME: usize = 400;
const HOP: usize = 160;
const NFFT: usize = 512;
const BINS: usize = NFFT / 2 + 1;
pub const BANDS: usize = 60;
pub const FRAMES: usize = 400;
const CH: [usize; 5] = [1, 16, 24, 32, 48];
const EPS: f32 = 1e-5;

fn band_weight(m: usize, k: usize) -> f64 {
    let step = (BINS - 1) as f64 / (BANDS + 1) as f64;
    let (lo, c, hi) = (m as f64 * step, (m + 1) as f64 * step, (m + 2) as f64 * step);
    let k = k as f64;
    if lo < k && k <= c {
        (k - lo) / (c - lo)
    } else if c < k && k < hi {
        (hi - k) / (hi - c)
    } else {
        0.0
    }
}

/// [`BANDS`] x [`FRAMES`] log filter-bank energies, band-major, as `extract_lfb.lfb`
/// computes them: pad to one frame, pre-emphasis, Hamming window, low-energy frames dropped,
/// then the first [`FRAMES`] frames, repeated when the audio is shorter.
pub fn frames(x: &[f64]) -> Vec<f32> {
    let mut x: Vec<f64> = x.to_vec();
    if x.len() < FRAME {
        x.resize(FRAME, 0.0);
    }
    let mut y = Vec::with_capacity(x.len());
    for i in 0..x.len() {
        y.push(if i == 0 { x[0] } else { x[i] - 0.97 * x[i - 1] });
    }
    let n = 1 + (y.len() - FRAME) / HOP;
    let mut spec = [0.0f64; BINS];
    let mut energy = Vec::with_capacity(n);
    for f in 0..n {
        super::voice::power_spectrum_at(&y, f * HOP, &mut spec);
        energy.push(spec.iter().sum::<f64>());
    }
    let max = energy.iter().cloned().fold(0.0, f64::max);
    let keep: Vec<usize> = (0..n).filter(|&f| !(max > 0.0 && energy[f] < 1e-4 * max)).collect();
    let used = keep.len().min(FRAMES);
    let mut rows = vec![0f32; used * BANDS];
    for (r, &f) in keep.iter().take(used).enumerate() {
        super::voice::power_spectrum_at(&y, f * HOP, &mut spec);
        for m in 0..BANDS {
            let s: f64 = (0..BINS).map(|k| spec[k] * band_weight(m, k)).sum();
            rows[r * BANDS + m] = (s + 1e-10).ln() as f32;
        }
    }
    let mut out = vec![0f32; BANDS * FRAMES];
    for t in 0..FRAMES {
        let r = t % used.max(1);
        for m in 0..BANDS {
            out[m * FRAMES + t] = if used == 0 { (1e-10f64).ln() as f32 } else { rows[r * BANDS + m] };
        }
    }
    out
}

static WEIGHTS: &[u8] = include_bytes!("../model/voice_cnn.bin");

/// The bundled v3 weights (`model/voice_cnn.bin`). Read in place: scoring runs inside the
/// erasure gate, where any allocation that outlived one inspection would be wiped with it,
/// so the model holds no heap memory of its own.
pub fn model() -> Model<'static> {
    Model::from_le_bytes(WEIGHTS).expect("voice_cnn.bin layout")
}

/// Number of f32 values in the weights file, in `train_cnn.py` state_dict order: band mean
/// and std, then per block the conv weights and batch-norm weight, bias, running mean and
/// running variance, then the linear layer's weights and bias.
const fn weight_count() -> usize {
    let mut n = 2 * BANDS;
    let mut i = 0;
    while i < 4 {
        n += CH[i + 1] * CH[i] * 9 + 4 * CH[i + 1];
        i += 1;
    }
    n + 2 * CH[4] * 3 + 1
}

/// v3 weights, read from little-endian f32 bytes without copying.
#[derive(Clone, Copy)]
pub struct Model<'a> {
    b: &'a [u8],
}

impl<'a> Model<'a> {
    /// Weights as `train_cnn.py` writes them: little-endian f32 in state_dict order.
    pub fn from_le_bytes(b: &'a [u8]) -> Option<Model<'a>> {
        (b.len() == 4 * weight_count()).then_some(Model { b })
    }

    fn at(&self, i: usize) -> f32 {
        f32::from_le_bytes([self.b[4 * i], self.b[4 * i + 1], self.b[4 * i + 2], self.b[4 * i + 3]])
    }

    /// Log-odds that the audio is synthetic, from [`frames`] output.
    pub fn score(&self, input: &[f32]) -> f32 {
        let (mut h, mut w) = (BANDS, input.len() / BANDS);
        let mut x: Vec<f32> =
            input.iter().enumerate().map(|(i, v)| (v - self.at(i / w)) / self.at(BANDS + i / w)).collect();
        let mut off = 2 * BANDS;
        let mut cin = 1;
        for blk in 0..4 {
            let cout = CH[blk + 1];
            let kw = off;
            let bn = kw + cout * cin * 9;
            off = bn + 4 * cout;
            let (ph, pw) = (h / 2, w / 2);
            let mut y = vec![0f32; cout * ph * pw];
            let at = |c: usize, r: isize, t: isize| -> f32 {
                if r < 0 || t < 0 || r >= h as isize || t >= w as isize {
                    0.0
                } else {
                    x[(c * h + r as usize) * w + t as usize]
                }
            };
            for o in 0..cout {
                let (g, beta, rm, rv) =
                    (self.at(bn + o), self.at(bn + cout + o), self.at(bn + 2 * cout + o), self.at(bn + 3 * cout + o));
                let scale = g / (rv + EPS).sqrt();
                let shift = beta - rm * scale;
                let k0 = kw + o * cin * 9;
                for pr in 0..ph {
                    for pt in 0..pw {
                        let mut best = f32::NEG_INFINITY;
                        for (dr, dt) in [(0, 0), (0, 1), (1, 0), (1, 1)] {
                            let (r, t) = ((2 * pr + dr) as isize, (2 * pt + dt) as isize);
                            let mut z = 0f32;
                            for c in 0..cin {
                                for i in 0..3 {
                                    for j in 0..3 {
                                        z += self.at(k0 + (c * 3 + i) * 3 + j)
                                            * at(c, r + i as isize - 1, t + j as isize - 1);
                                    }
                                }
                            }
                            best = best.max((z * scale + shift).max(0.0));
                        }
                        y[(o * ph + pr) * pw + pt] = best;
                    }
                }
            }
            x = y;
            (h, w, cin) = (ph, pw, cout);
        }
        // mean and (unbiased) standard deviation over time of each channel-band row
        let rows = cin * h;
        let mut z = 0f32;
        for r in 0..rows {
            let s = &x[r * w..(r + 1) * w];
            let m = s.iter().sum::<f32>() / w as f32;
            let var = s.iter().map(|v| (v - m) * (v - m)).sum::<f32>() / (w as f32 - 1.0).max(1.0);
            z += self.at(off + r) * m + self.at(off + rows + r) * var.sqrt();
        }
        z + self.at(off + 2 * rows)
    }
}

#[cfg(test)]
mod tests {
    /// Frames of held-out clip LA_E_1601918 as PyTorch saw them, and PyTorch's score.
    #[test]
    fn bundled_weights_score_like_pytorch() {
        let x: Vec<f32> = include_bytes!("../testdata/voice-cnn-vector.f32")
            .as_chunks::<4>()
            .0
            .iter()
            .map(|b| f32::from_le_bytes(*b))
            .collect();
        assert_eq!(x.len(), super::BANDS * super::FRAMES);
        let got = super::model().score(&x);
        assert!((got - (-7.635_686_f32)).abs() < 1e-3, "{got}");
    }
}
