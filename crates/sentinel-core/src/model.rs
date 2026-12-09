//! On-device scam model: logistic regression over hashed words and word pairs.
//!
//! Trained offline by `scripts/model/train.py` on a synthetic corpus; the weights ship
//! inside the app (`model/scam-lr.bin`) and nothing is sent anywhere. It runs inside the
//! erasure gate like the rest of the inspection, and adds one number to the analysis: a
//! score, compared with `WARN_THRESHOLD`. The tokenizer must match
//! `scripts/model/features.py` exactly (checked against `testdata/model-vectors.json`).

#[allow(clippy::excessive_precision)]
mod params {
    include!("../model/params.rs");
}
pub use params::{CV_CATCH_RATE, CV_FALSE_ALARM_RATE, TRAINING_ROWS, WARN_THRESHOLD, WEIGHTS_SHA256};

pub const BUCKETS: usize = 1 << 15;
static WEIGHTS: &[u8; BUCKETS * 4] = include_bytes!("../model/scam-lr.bin");
const PUNCT: &[char] = &['(', ')', '[', ']', '<', '>', '"', '\'', ',', ';', '!', '?', ':', '*'];

fn weight(i: usize) -> f32 {
    let b = &WEIGHTS[i * 4..i * 4 + 4];
    f32::from_le_bytes([b[0], b[1], b[2], b[3]])
}

fn is_link(t: &str) -> bool {
    if t.starts_with("http://") || t.starts_with("https://") || t.starts_with("www.") {
        return true;
    }
    if t.contains('@') {
        return false;
    }
    let host = t.split('/').next().unwrap_or("");
    let Some((before, last)) = host.rsplit_once('.') else { return false };
    (2..=10).contains(&last.chars().count())
        && last.chars().all(|c| c.is_ascii_alphabetic())
        && before.chars().any(|c| c.is_ascii_alphabetic())
}

/// The token stream: lower-cased words with links, emails, money and numbers replaced by
/// placeholders.
pub fn tokens(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    for raw in text.split_whitespace() {
        let t = raw.trim_matches(PUNCT).trim_end_matches('.').trim_matches(PUNCT).to_ascii_lowercase();
        if t.is_empty() {
            continue;
        }
        if is_link(&t) {
            out.push("__link__".to_string());
            continue;
        }
        if t.contains('@') && t.rsplit('@').next().is_some_and(|d| d.contains('.')) {
            out.push("__email__".to_string());
            continue;
        }
        if t.contains(['$', '\u{a3}', '\u{20ac}']) && t.chars().any(|c| c.is_ascii_digit()) {
            out.push("__money__".to_string());
            continue;
        }
        let a: String = t.chars().filter(|c| c.is_ascii_alphanumeric()).collect();
        if a.is_empty() {
            continue;
        }
        if a.chars().all(|c| c.is_ascii_digit()) {
            let n = a.len();
            out.push(
                if n >= 7 {
                    "__phone__"
                } else if n >= 4 {
                    "__num__"
                } else {
                    "__small__"
                }
                .to_string(),
            );
        } else {
            out.push(a);
        }
    }
    out
}

fn fnv1a(parts: &[&str]) -> u32 {
    let mut h: u32 = 0x811C9DC5;
    for p in parts {
        for b in p.bytes() {
            h ^= b as u32;
            h = h.wrapping_mul(0x01000193);
        }
    }
    h
}

/// Sorted, de-duplicated feature indices.
pub fn features(text: &str) -> Vec<u32> {
    let ts = tokens(text);
    let mut f = Vec::with_capacity(ts.len() * 2);
    for (i, t) in ts.iter().enumerate() {
        f.push(fnv1a(&["u:", t]) % BUCKETS as u32);
        if i > 0 {
            f.push(fnv1a(&["b:", &ts[i - 1], " ", t]) % BUCKETS as u32);
        }
    }
    f.sort_unstable();
    f.dedup();
    f
}

/// Log-odds that the text is a scam.
pub fn score(text: &str) -> f32 {
    params::BIAS + features(text).into_iter().map(|i| weight(i as usize)).sum::<f32>()
}

pub fn likely_scam(score: f32) -> bool {
    score >= WARN_THRESHOLD
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_the_training_code() {
        let v: serde_json::Value = serde_json::from_str(include_str!("../testdata/model-vectors.json")).unwrap();
        use sha2_check::digest;
        assert_eq!(v["weights_sha256"], WEIGHTS_SHA256);
        assert_eq!(digest(WEIGHTS), WEIGHTS_SHA256, "weights file and params.rs disagree");
        for c in v["vectors"].as_array().unwrap() {
            let text = c["text"].as_str().unwrap();
            let toks: Vec<String> = serde_json::from_value(c["tokens"].clone()).unwrap();
            assert_eq!(tokens(text), toks, "tokens of {text:?}");
            let f: Vec<u32> = serde_json::from_value(c["features"].clone()).unwrap();
            assert_eq!(features(text), f, "features of {text:?}");
            let want = c["score"].as_f64().unwrap() as f32;
            assert!((score(text) - want).abs() < 1e-3, "score of {text:?}: {} vs {want}", score(text));
        }
    }

    mod sha2_check {
        pub fn digest(b: &[u8]) -> String {
            use sha2::{Digest, Sha256};
            hex::encode(Sha256::digest(b))
        }
    }
}
