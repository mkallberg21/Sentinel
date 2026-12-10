//! Call voice check: listens to what this computer plays (the other side of a VoIP or
//! meeting call) and warns when the voice may be AI-generated.
//!
//! - Windows: loopback of the default output device (WASAPI), so it hears any calling app.
//! - macOS 14.2 and later: the same through a Core Audio process tap (asks for permission).
//! - Linux: the default input device; choose the output's "monitor" source in the sound
//!   settings to hear the call.
//!
//! Audio is mixed to mono, resampled to 16 kHz and cut into 4-second windows. Silent
//! windows (when only you are talking) are skipped. Each window is handed to the engine,
//! which scores it inside the erasure gate; the capture buffer here is zeroed after each
//! hand-over. Nothing is recorded, saved or sent.

use cpal::traits::{DeviceTrait, HostTrait, StreamTrait};
use sentinel_ffi::{SentinelEngine, VoiceCallMonitor};
use serde::Serialize;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::sync::Arc;
use zeroize::Zeroize;

pub const RATE: u32 = 16_000;
pub const WINDOW: usize = 4 * RATE as usize;
/// RMS below this (about -50 dBFS) is treated as silence and not scored.
const SILENCE_RMS: f64 = 0.003;

#[derive(Clone, Debug, Serialize, PartialEq)]
pub struct Status {
    pub windows: u32,
    pub synthetic_windows: u32,
    pub last_score: Option<f64>,
    /// The call is flagged: two windows in a row scored as synthetic.
    pub warned: bool,
    pub source: String,
}

/// Low-pass and resample to 16 kHz (windowed-sinc low-pass at 7.6 kHz, then linear
/// interpolation). Keeps state between calls so streaming input joins up.
pub struct Resampler {
    from: f64,
    taps: Vec<f64>,
    hist: Vec<f64>,
    pos: f64,
    filtered: Vec<f64>,
}

impl Resampler {
    pub fn new(from: u32) -> Self {
        let from = from as f64;
        let n = 63;
        let fc = (7_600.0 / from).min(0.5);
        let taps: Vec<f64> = (0..n)
            .map(|i| {
                let m = i as f64 - (n - 1) as f64 / 2.0;
                let sinc = if m == 0.0 {
                    2.0 * fc
                } else {
                    (2.0 * std::f64::consts::PI * fc * m).sin() / (std::f64::consts::PI * m)
                };
                let w = 0.54 - 0.46 * (2.0 * std::f64::consts::PI * i as f64 / (n - 1) as f64).cos();
                sinc * w
            })
            .collect();
        let sum: f64 = taps.iter().sum();
        let taps = taps.into_iter().map(|t| t / sum).collect();
        Resampler { from, taps, hist: vec![0.0; n], pos: 0.0, filtered: vec![] }
    }

    pub fn push(&mut self, mono: &[f64], out: &mut Vec<f64>) {
        let n = self.taps.len();
        for &x in mono {
            self.hist.rotate_left(1);
            self.hist[n - 1] = x;
            self.filtered.push(self.hist.iter().zip(&self.taps).map(|(a, b)| a * b).sum());
        }
        let step = self.from / RATE as f64;
        while self.pos + 1.0 < self.filtered.len() as f64 {
            let i = self.pos as usize;
            let f = self.pos - i as f64;
            out.push(self.filtered[i] * (1.0 - f) + self.filtered[i + 1] * f);
            self.pos += step;
        }
        let used = (self.pos as usize).min(self.filtered.len());
        self.filtered[..used].zeroize();
        self.filtered.drain(..used);
        self.pos -= used as f64;
    }
}

impl Drop for Resampler {
    fn drop(&mut self) {
        self.hist.zeroize();
        self.filtered.zeroize();
    }
}

/// Scores 16 kHz windows with the engine and applies the call rule.
pub struct Scorer<'a> {
    engine: &'a SentinelEngine,
    buf: Vec<f64>,
    pub monitor: VoiceCallMonitor,
    pub last: Option<f64>,
}

impl<'a> Scorer<'a> {
    pub fn new(engine: &'a SentinelEngine) -> Self {
        Scorer { engine, buf: Vec::with_capacity(WINDOW * 2), monitor: VoiceCallMonitor::default(), last: None }
    }

    /// Add 16 kHz samples; returns true when at least one window was scored.
    pub fn push(&mut self, x: &[f64]) -> bool {
        self.buf.extend_from_slice(x);
        let mut scored = false;
        while self.buf.len() >= WINDOW {
            let rms = (self.buf[..WINDOW].iter().map(|v| v * v).sum::<f64>() / WINDOW as f64).sqrt();
            if rms >= SILENCE_RMS {
                let mut pcm: Vec<u8> = Vec::with_capacity(WINDOW * 2);
                for v in &self.buf[..WINDOW] {
                    pcm.extend_from_slice(&((v.clamp(-1.0, 1.0) * 32767.0).round() as i16).to_le_bytes());
                }
                // the engine takes the buffer, copies it into the arena and zeroes it
                if let Ok(j) = self.engine.check_voice(pcm) {
                    let v: serde_json::Value = serde_json::from_str(&j).unwrap_or_default();
                    if let Some(s) = v["score"].as_f64() {
                        self.last = Some(s);
                        self.monitor.push(s);
                        scored = true;
                    }
                }
            }
            self.buf[..WINDOW].zeroize();
            self.buf.drain(..WINDOW);
        }
        scored
    }

    pub fn status(&self, source: &str) -> Status {
        Status {
            windows: self.monitor.windows,
            synthetic_windows: self.monitor.synthetic_windows,
            last_score: self.last,
            warned: self.monitor.warned,
            source: source.into(),
        }
    }
}

impl Drop for Scorer<'_> {
    fn drop(&mut self) {
        self.buf.zeroize();
    }
}

/// Check a WAV file (any rate, 16-bit or float, any channels) the way a call is checked.
/// Used by `--voice-check` and the tests.
pub fn check_wav(engine: &SentinelEngine, bytes: &[u8]) -> Result<Status, String> {
    let (rate, channels, mono) = read_wav(bytes)?;
    let _ = channels;
    let mut rs = Resampler::new(rate);
    let mut x = vec![];
    rs.push(&mono, &mut x);
    let mut s = Scorer::new(engine);
    s.push(&x);
    x.zeroize();
    Ok(s.status("file"))
}

fn read_wav(b: &[u8]) -> Result<(u32, u16, Vec<f64>), String> {
    if b.len() < 12 || &b[0..4] != b"RIFF" || &b[8..12] != b"WAVE" {
        return Err("not a WAV file".into());
    }
    let (mut i, mut fmt, mut data) = (12, None, None);
    while i + 8 <= b.len() {
        let id = &b[i..i + 4];
        let len = u32::from_le_bytes([b[i + 4], b[i + 5], b[i + 6], b[i + 7]]) as usize;
        let body = &b[i + 8..(i + 8 + len).min(b.len())];
        if id == b"fmt " && body.len() >= 16 {
            fmt = Some((
                u16::from_le_bytes([body[0], body[1]]),
                u16::from_le_bytes([body[2], body[3]]),
                u32::from_le_bytes([body[4], body[5], body[6], body[7]]),
                u16::from_le_bytes([body[14], body[15]]),
            ));
        } else if id == b"data" {
            data = Some(body);
        }
        i += 8 + len + (len & 1);
    }
    let (format, ch, rate, bits) = fmt.ok_or("no fmt chunk")?;
    let data = data.ok_or("no data chunk")?;
    let ch = ch.max(1) as usize;
    let samples: Vec<f64> = match (format, bits) {
        (1, 16) | (0xFFFE, 16) => {
            data.as_chunks::<2>().0.iter().map(|c| i16::from_le_bytes(*c) as f64 / 32768.0).collect()
        }
        (3, 32) | (0xFFFE, 32) => data.as_chunks::<4>().0.iter().map(|c| f32::from_le_bytes(*c) as f64).collect(),
        _ => return Err(format!("unsupported WAV format {format} with {bits} bits")),
    };
    let mono = samples.chunks(ch).map(|f| f.iter().sum::<f64>() / f.len() as f64).collect();
    Ok((rate, ch as u16, mono))
}

/// Listen to the call until `stop` is set, calling `report` after each scored window.
pub fn listen(engine: Arc<SentinelEngine>, stop: Arc<AtomicBool>, report: impl Fn(Status)) -> Result<Status, String> {
    let host = cpal::default_host();
    let (device, source) = if cfg!(any(target_os = "windows", target_os = "macos")) {
        (host.default_output_device().ok_or("no audio output device")?, "call audio (system output)")
    } else {
        (host.default_input_device().ok_or("no audio input device")?, "default input (choose the monitor source)")
    };
    let cfg = if cfg!(any(target_os = "windows", target_os = "macos")) {
        device.default_output_config()
    } else {
        device.default_input_config()
    }
    .map_err(|e| e.to_string())?;
    let rate = cfg.sample_rate();
    let channels = cfg.channels() as usize;
    let (tx, rx) = mpsc::sync_channel::<Vec<f64>>(64);
    let err = |e: cpal::Error| eprintln!("audio: {e}");
    let mix = move |n: usize, get: &dyn Fn(usize) -> f64| -> Vec<f64> {
        (0..n / channels).map(|f| (0..channels).map(|c| get(f * channels + c)).sum::<f64>() / channels as f64).collect()
    };
    let stream_cfg: cpal::StreamConfig = cfg.into();
    let stream = match cfg.sample_format() {
        cpal::SampleFormat::F32 => {
            let tx = tx.clone();
            device.build_input_stream(
                stream_cfg,
                move |d: &[f32], _: &_| {
                    let _ = tx.try_send(mix(d.len(), &|i| d[i] as f64));
                },
                err,
                None,
            )
        }
        cpal::SampleFormat::I16 => {
            let tx = tx.clone();
            device.build_input_stream(
                stream_cfg,
                move |d: &[i16], _: &_| {
                    let _ = tx.try_send(mix(d.len(), &|i| d[i] as f64 / 32768.0));
                },
                err,
                None,
            )
        }
        cpal::SampleFormat::I32 => {
            let tx = tx.clone();
            device.build_input_stream(
                stream_cfg,
                move |d: &[i32], _: &_| {
                    let _ = tx.try_send(mix(d.len(), &|i| d[i] as f64 / 2_147_483_648.0));
                },
                err,
                None,
            )
        }
        f => return Err(format!("unsupported sample format {f:?}")),
    }
    .map_err(|e| e.to_string())?;
    drop(tx);
    stream.play().map_err(|e| e.to_string())?;
    let mut rs = Resampler::new(rate);
    let mut scorer = Scorer::new(&engine);
    let mut out = vec![];
    while !stop.load(Ordering::Relaxed) {
        match rx.recv_timeout(std::time::Duration::from_millis(250)) {
            Ok(mut chunk) => {
                rs.push(&chunk, &mut out);
                chunk.zeroize();
                if scorer.push(&out) {
                    report(scorer.status(source));
                }
                out.zeroize();
                out.clear();
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        }
    }
    drop(stream);
    Ok(scorer.status(source))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resampler_keeps_a_tone_and_its_length() {
        let from = 48_000;
        let x: Vec<f64> =
            (0..from).map(|i| (2.0 * std::f64::consts::PI * 440.0 * i as f64 / from as f64).sin() * 0.5).collect();
        let mut rs = Resampler::new(from as u32);
        let mut out = vec![];
        for c in x.chunks(480) {
            rs.push(c, &mut out);
        }
        assert!((out.len() as i64 - 16_000).abs() < 40, "{}", out.len());
        let rms = (out[1000..15000].iter().map(|v| v * v).sum::<f64>() / 14000.0).sqrt();
        assert!((rms - 0.5 / 2f64.sqrt()).abs() < 0.02, "{rms}");
    }

    #[test]
    fn silence_is_not_scored() {
        let e = SentinelEngine::sample("balanced".into(), 1_800_000_000).unwrap();
        let mut s = Scorer::new(&e);
        assert!(!s.push(&vec![0.0; WINDOW * 2]));
        assert_eq!(s.monitor.windows, 0);
    }

    #[test]
    fn wav_reader_handles_stereo_48k() {
        let mut w = b"RIFF\0\0\0\0WAVEfmt \x10\0\0\0\x01\0\x02\0\x80\xbb\0\0\0\xee\x02\0\x04\0\x10\0data".to_vec();
        let n = 48_000 * 5;
        w.extend_from_slice(&((n * 4) as u32).to_le_bytes());
        for i in 0..n {
            let v = ((i as f64 * 0.05).sin() * 8000.0) as i16;
            w.extend_from_slice(&v.to_le_bytes());
            w.extend_from_slice(&v.to_le_bytes());
        }
        let (rate, ch, mono) = read_wav(&w).unwrap();
        assert_eq!((rate, ch, mono.len()), (48_000, 2, n));
        let e = SentinelEngine::sample("balanced".into(), 1_800_000_000).unwrap();
        let st = check_wav(&e, &w).unwrap();
        assert_eq!(st.windows, 1, "5 s at 16 kHz is one 4 s window");
    }
}
