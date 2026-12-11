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
    for_each_token(text, |t| out.push(t.to_string()));
    out
}

/// Calls `f` with each token in turn. Two reused buffers, not one string per word, so a
/// phone's small locked arena can inspect longer texts (finding F-9).
pub fn for_each_token(text: &str, f: impl FnMut(&str)) {
    for_each_token_of(&[text], f)
}

/// Tokens of several texts in turn, as if joined by a newline, without joining them.
pub fn for_each_token_of(texts: &[&str], mut f: impl FnMut(&str)) {
    let mut t = String::new();
    let mut a = String::new();
    for raw in texts.iter().flat_map(|x| x.split_whitespace()) {
        t.clear();
        t.push_str(raw.trim_matches(PUNCT).trim_end_matches('.').trim_matches(PUNCT));
        t.make_ascii_lowercase();
        if t.is_empty() {
            continue;
        }
        if is_link(&t) {
            f("__link__");
            continue;
        }
        if t.contains('@') && t.rsplit('@').next().is_some_and(|d| d.contains('.')) {
            f("__email__");
            continue;
        }
        if t.contains(['$', '\u{a3}', '\u{20ac}']) && t.chars().any(|c| c.is_ascii_digit()) {
            f("__money__");
            continue;
        }
        a.clear();
        a.extend(t.chars().filter(|c| c.is_ascii_alphanumeric()));
        if a.is_empty() {
            continue;
        }
        if a.bytes().all(|c| c.is_ascii_digit()) {
            let n = a.len();
            f(if n >= 7 {
                "__phone__"
            } else if n >= 4 {
                "__num__"
            } else {
                "__small__"
            });
        } else {
            f(&a);
        }
    }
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
    features_of(&[text])
}

/// Features of several texts in turn, as if joined by a newline.
pub fn features_of(texts: &[&str]) -> Vec<u32> {
    // exact size from a counting pass (a growing buffer costs locked memory, F-9)
    let mut n = 0;
    for_each_token_of(texts, |_| n += 1);
    let mut f = Vec::with_capacity(2 * n);
    let mut prev = String::new();
    let mut first = true;
    for_each_token_of(texts, |t| {
        f.push(fnv1a(&["u:", t]) % BUCKETS as u32);
        if !first {
            f.push(fnv1a(&["b:", &prev, " ", t]) % BUCKETS as u32);
        }
        first = false;
        prev.clear();
        prev.push_str(t);
    });
    f.sort_unstable();
    f.dedup();
    f
}

/// Log-odds that the text is a scam.
pub fn score(text: &str) -> f32 {
    score_of(&[text])
}

/// Score of several texts in turn (a message's parts), as if joined by a newline.
pub fn score_of(texts: &[&str]) -> f32 {
    params::BIAS + features_of(texts).into_iter().map(|i| weight(i as usize)).sum::<f32>()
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
