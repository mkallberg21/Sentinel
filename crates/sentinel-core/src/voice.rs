//! Synthetic-voice detection for desktop calls (milestone 5).
//!
//! The model in use is v3 ([`crate::voice_cnn`]): a small convolutional network over log
//! filter-bank frames, trained by `scripts/voice/train_cnn.py`. [`score_pcm16`] and
//! [`THRESHOLD`] use it. v1, below, stays for comparison ([`score_pcm16_v1`]).
//!
//! v1: a small model (140 features, one hidden layer of 32) trained by `scripts/voice/train.py`
//! on a fixed sample of ASVspoof 2019 LA (Open Data Commons Attribution License): bona
//! fide speech against speech from text-to-speech and voice-conversion systems. It scores
//! a window of call audio; nothing is recorded or sent anywhere, and the audio is inspected
//! inside the erasure gate like a message ([`crate::Sentinel::check_voice`]).
//!
//! The features must match `scripts/voice/features.py` step for step (parity test against
//! `testdata/voice-vectors.json`). Rates are in `docs/VOICE.md`.

#[allow(clippy::excessive_precision, clippy::unreadable_literal)]
mod params {
    include!("../model/voice_params.rs");
}
/// v1's threshold on its own score.
pub use params::THRESHOLD as THRESHOLD_V1;

/// Log-odds threshold of v3, chosen on the development split only (2% of real development
/// clips flagged across clean, phone-band and Opus audio).
#[cfg_attr(not(test), allow(dead_code))]
const V3_LOG_ODDS_THRESHOLD: f64 = 2.9634859561920166;
/// Score at or above which a window counts as synthetic (v3, as a probability).
pub const THRESHOLD: f64 = 0.9508970158419865;

pub const SAMPLE_RATE: usize = 16_000;
const FRAME: usize = 400;
const HOP: usize = 160;
const NFFT: usize = 512;
const BINS: usize = NFFT / 2 + 1;
const NFILT: usize = 30;
const NCEP: usize = 20;
pub const DIM: usize = 2 * (NCEP + NCEP + NFILT);
/// The longest window scored at once (6 s); longer input is cut.
pub const MAX_SAMPLES: usize = 6 * SAMPLE_RATE;
/// The shortest window worth scoring (1 s).
pub const MIN_SAMPLES: usize = SAMPLE_RATE;

const _: () = assert!(params::DIM == DIM);

fn fft(re: &mut [f64; NFFT], im: &mut [f64; NFFT]) {
    let mut j = 0;
    for i in 1..NFFT {
        let mut bit = NFFT >> 1;
        while j & bit != 0 {
            j ^= bit;
            bit >>= 1;
        }
        j |= bit;
        if i < j {
            re.swap(i, j);
            im.swap(i, j);
        }
    }
    let mut len = 2;
    while len <= NFFT {
        let ang = -2.0 * std::f64::consts::PI / len as f64;
        for start in (0..NFFT).step_by(len) {
            for k in 0..len / 2 {
                let (s, c) = (ang * k as f64).sin_cos();
                let (a, b) = (start + k, start + k + len / 2);
                let tr = re[b] * c - im[b] * s;
                let ti = re[b] * s + im[b] * c;
                re[b] = re[a] - tr;
                im[b] = im[a] - ti;
                re[a] += tr;
                im[a] += ti;
            }
        }
        len <<= 1;
    }
}

fn filter_weight(m: usize, k: usize) -> f64 {
    let step = (BINS - 1) as f64 / (NFILT + 1) as f64;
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

fn dct(k: usize, n: usize) -> f64 {
    let scale = if k == 0 { (1.0 / NFILT as f64).sqrt() } else { (2.0 / NFILT as f64).sqrt() };
    (std::f64::consts::PI * k as f64 * (2 * n + 1) as f64 / (2 * NFILT) as f64).cos() * scale
}

pub(crate) fn power_spectrum_at(y: &[f64], start: usize, out: &mut [f64; BINS]) {
    let mut re = [0.0; NFFT];
    let mut im = [0.0; NFFT];
    for n in 0..FRAME {
        let w = 0.54 - 0.46 * (2.0 * std::f64::consts::PI * n as f64 / (FRAME - 1) as f64).cos();
        re[n] = y[start + n] * w;
    }
    fft(&mut re, &mut im);
    for k in 0..BINS {
        out[k] = re[k] * re[k] + im[k] * im[k];
    }
}

fn mean_std(rows: &[[f64; NFILT]], width: usize, out: &mut Vec<f64>) {
    let n = rows.len() as f64;
    let mut m = [0.0; NFILT];
    for r in rows {
        for i in 0..width {
            m[i] += r[i];
        }
    }
    for v in m.iter_mut().take(width) {
        *v /= n;
    }
    let mut s = [0.0; NFILT];
    for r in rows {
        for i in 0..width {
            s[i] += (r[i] - m[i]).powi(2);
        }
    }
    out.extend_from_slice(&m[..width]);
    out.extend(s[..width].iter().map(|v| (v / n).sqrt()));
}

/// The 140 features of one window of 16 kHz samples in [-1, 1].
pub fn features(x: &[f64]) -> Vec<f64> {
    let mut y: Vec<f64> = Vec::with_capacity(x.len().max(FRAME));
    for i in 0..x.len() {
        y.push(if i == 0 { x[0] } else { x[i] - 0.97 * x[i - 1] });
    }
    y.resize(y.len().max(FRAME), 0.0);
    let frames = 1 + (y.len() - FRAME) / HOP;
    let mut spec = [0.0; BINS];
    let mut energy = Vec::with_capacity(frames);
    for f in 0..frames {
        power_spectrum_at(&y, f * HOP, &mut spec);
        energy.push(spec.iter().sum::<f64>());
    }
    let max = energy.iter().cloned().fold(0.0, f64::max);
    let mut logfb: Vec<[f64; NFILT]> = Vec::with_capacity(frames);
    for (f, e) in energy.iter().enumerate() {
        if max > 0.0 && *e < 1e-4 * max {
            continue;
        }
        power_spectrum_at(&y, f * HOP, &mut spec);
        let mut row = [0.0; NFILT];
        for (m, r) in row.iter_mut().enumerate() {
            let s: f64 = (0..BINS).map(|k| spec[k] * filter_weight(m, k)).sum();
            *r = (s + 1e-10).ln();
        }
        logfb.push(row);
    }
    let cep: Vec<[f64; NFILT]> = logfb
        .iter()
        .map(|r| {
            let mut c = [0.0; NFILT];
            for (k, ck) in c.iter_mut().enumerate().take(NCEP) {
                *ck = (0..NFILT).map(|n| r[n] * dct(k, n)).sum();
            }
            c
        })
        .collect();
    let t = cep.len();
    let delta: Vec<[f64; NFILT]> = (0..t)
        .map(|i| {
            let (a, b) = (cep[i.saturating_sub(1)], cep[(i + 1).min(t - 1)]);
            let mut d = [0.0; NFILT];
            for k in 0..NCEP {
                d[k] = (b[k] - a[k]) / 2.0;
            }
            d
        })
        .collect();
    let mut out = Vec::with_capacity(DIM);
    mean_std(&cep, NCEP, &mut out);
    mean_std(&delta, NCEP, &mut out);
    mean_std(&logfb, NFILT, &mut out);
    out
}

/// Probability-like score that the window is synthetic speech (0 to 1).
pub fn score_features(f: &[f64]) -> f64 {
    let mut z2 = params::B2;
    for h in 0..params::HIDDEN {
        let mut z = params::B1[h];
        for (i, fi) in f.iter().enumerate().take(DIM) {
            z += (fi - params::MEAN[i]) / params::SCALE[i] * params::W1[i * params::HIDDEN + h];
        }
        z2 += z.max(0.0) * params::W2[h];
    }
    1.0 / (1.0 + (-z2).exp())
}

/// v1 score of 16-bit PCM at 16 kHz (little-endian bytes). None if shorter than one second.
pub fn score_pcm16_v1(bytes: &[u8]) -> Option<f64> {
    let n = (bytes.len() / 2).min(MAX_SAMPLES);
    if n < MIN_SAMPLES {
        return None;
    }
    let x: Vec<f64> = (0..n).map(|i| i16::from_le_bytes([bytes[2 * i], bytes[2 * i + 1]]) as f64 / 32767.0).collect();
    Some(score_features(&features(&x)))
}

/// Score 16-bit PCM at 16 kHz (little-endian bytes) with the model in use (v3): 0 to 1,
/// synthetic at or above [`THRESHOLD`]. None if shorter than one second.
pub fn score_pcm16(bytes: &[u8]) -> Option<f64> {
    let n = (bytes.len() / 2).min(MAX_SAMPLES);
    if n < MIN_SAMPLES {
        return None;
    }
    let x: Vec<f64> = (0..n).map(|i| i16::from_le_bytes([bytes[2 * i], bytes[2 * i + 1]]) as f64 / 32768.0).collect();
    let z = crate::voice_cnn::model().score(&crate::voice_cnn::frames(&x)) as f64;
    Some(1.0 / (1.0 + (-z).exp()))
}

#[cfg(test)]
mod v3_threshold {
    #[test]
    fn probability_threshold_matches_the_log_odds_one() {
        let p = 1.0 / (1.0 + (-super::V3_LOG_ODDS_THRESHOLD).exp());
        assert!((p - super::THRESHOLD).abs() < 1e-12);
    }
}

/// Call-level rule: warn once two windows in a row score at or above the threshold, so a
/// single odd window (music, a cough, line noise) does not warn on its own.
#[derive(Clone, Debug, Default)]
pub struct CallMonitor {
    run: u32,
    pub windows: u32,
    pub synthetic_windows: u32,
    pub warned: bool,
}

impl CallMonitor {
    /// Feed one window's score; returns true when the call should now be flagged.
    pub fn push(&mut self, score: f64) -> bool {
        self.windows += 1;
        if score >= THRESHOLD {
            self.synthetic_windows += 1;
            self.run += 1;
        } else {
            self.run = 0;
        }
        if self.run >= 2 {
            self.warned = true;
        }
        self.warned
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fft_matches_a_direct_transform() {
        let mut re = [0.0; NFFT];
        let mut im = [0.0; NFFT];
        for (i, r) in re.iter_mut().enumerate() {
            *r = ((i * 7919) % 97) as f64 / 97.0 - 0.5;
        }
        let x = re;
        fft(&mut re, &mut im);
        for k in [0, 1, 5, 100, 256] {
            let (mut a, mut b) = (0.0, 0.0);
            for (n, v) in x.iter().enumerate() {
                let t = -2.0 * std::f64::consts::PI * (k * n) as f64 / NFFT as f64;
                a += v * t.cos();
                b += v * t.sin();
            }
            assert!((a - re[k]).abs() < 1e-9 && (b - im[k]).abs() < 1e-9);
        }
    }

    #[test]
    fn short_audio_is_not_scored() {
        assert!(score_pcm16(&[0u8; 2 * 8000]).is_none());
        let s = score_pcm16(&[0u8; 2 * 16000]).unwrap();
        assert!((0.0..=1.0).contains(&s));
    }

    #[test]
    fn one_odd_window_does_not_warn() {
        let mut m = CallMonitor::default();
        assert!(!m.push(1.0));
        assert!(!m.push(0.0));
        assert!(!m.push(1.0));
        assert!(m.push(1.0));
        assert!(m.push(0.0), "stays flagged for the call");
    }
}
