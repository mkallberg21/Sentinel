//! Voice challenge for unknown callers (milestone 5, with Fortress mode).
//!
//! Phones do not let an app answer or speak into a call, so the challenge is put to the
//! caller by the user, with Sentinel's help:
//!
//! - **Repeat-back phrase**: Sentinel shows a fresh random phrase ("amber, tractor, 47,
//!   violin") for the user to ask the caller to repeat. A recording or a scripted clip
//!   cannot contain it, and a live voice clone has to produce it on the spot. On a PC call
//!   the call voice check scores the reply ([`judge`]).
//! - **Family code word**: agreed in person and stored only as a slow, salted hash
//!   ([`CodeWord`]). When a caller says they are family in trouble, the user asks for it
//!   and types what they heard; Sentinel says whether it matches without ever storing the
//!   word itself.

use crate::voice::THRESHOLD;
use rand::RngCore;
use sentinel_trust::hmac256;
use serde::{Deserialize, Serialize};

const WORDS: [&str; 128] = [
    "amber", "anchor", "apple", "arrow", "badger", "banjo", "barrel", "beacon", "bishop", "blanket", "bottle",
    "bridge", "bucket", "button", "cabin", "camel", "candle", "canyon", "carpet", "castle", "cedar", "cherry",
    "chimney", "circus", "clover", "cobalt", "comet", "copper", "cotton", "crayon", "cricket", "dolphin", "donkey",
    "dragon", "eagle", "echo", "falcon", "feather", "fiddle", "forest", "fossil", "garden", "garlic", "ginger",
    "glacier", "goblet", "gravel", "hammer", "harbor", "harvest", "hazel", "helmet", "honey", "island", "ivory",
    "jacket", "jasmine", "jigsaw", "kettle", "kitten", "ladder", "lantern", "lemon", "lizard", "magnet", "mango",
    "marble", "meadow", "mitten", "monkey", "mustard", "napkin", "needle", "nutmeg", "oyster", "paddle", "parrot",
    "pebble", "pepper", "pickle", "pillow", "planet", "pocket", "potato", "pumpkin", "puzzle", "rabbit", "radish",
    "ribbon", "river", "rocket", "saddle", "salmon", "sandal", "scarf", "shovel", "silver", "spider", "spinach",
    "squirrel", "stable", "summit", "sunset", "teapot", "thimble", "thunder", "tiger", "timber", "tomato", "tractor",
    "trumpet", "tulip", "turtle", "umbrella", "valley", "velvet", "violin", "wagon", "walnut", "whistle", "willow",
    "window", "winter", "wizard", "yogurt", "zebra", "zipper", "orchid",
];

/// A fresh repeat-back phrase: three words and a number (about 1.6 million choices).
pub fn new_phrase() -> String {
    let mut b = [0u8; 5];
    rand::thread_rng().fill_bytes(&mut b);
    let n = 10 + (u16::from_le_bytes([b[2], b[3]]) % 90);
    let w = |x: u8| WORDS[(x & 127) as usize];
    format!("{}, {}, {}, {}", w(b[0]), w(b[1]), n, w(b[4]))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ChallengeResult {
    /// At least one window of the reply scored as synthetic speech.
    SoundedSynthetic,
    /// The reply was scored and showed no sign of synthetic speech. This does not prove who
    /// the caller is.
    NoSignOfSynthetic,
    /// Not enough of the reply was heard to score it.
    NotHeard,
}

/// Judge the caller's reply from the voice scores of the windows it covered.
pub fn judge(scores: &[f64]) -> ChallengeResult {
    if scores.is_empty() {
        ChallengeResult::NotHeard
    } else if scores.iter().any(|s| *s >= THRESHOLD) {
        ChallengeResult::SoundedSynthetic
    } else {
        ChallengeResult::NoSignOfSynthetic
    }
}

/// Iterations of the code word hash: slows guessing from a copied settings file.
pub const ROUNDS: u32 = 100_000;

/// A family code word, stored as a salted, iterated hash. A short word can still be guessed
/// by someone who copies the stored value and tries words offline, so platforms keep it in
/// the OS key store (Android Keystore-sealed storage, iOS Keychain).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CodeWord {
    pub salt: String,
    pub hash: String,
}

/// Lower case, letters and digits only, single spaces: "Blue  Heron!" and "blue heron" match.
pub fn normalize(word: &str) -> String {
    word.to_lowercase().split(|c: char| !c.is_alphanumeric()).filter(|w| !w.is_empty()).collect::<Vec<_>>().join(" ")
}

fn stretch(salt: &[u8], word: &str) -> [u8; 32] {
    let mut h = hmac256(salt, &[b"sentinel-code-word/v1", normalize(word).as_bytes()]);
    for _ in 1..ROUNDS {
        h = hmac256(salt, &[&h]);
    }
    h
}

impl CodeWord {
    /// None if the word is empty or shorter than 4 characters after normalizing.
    pub fn new(word: &str) -> Option<CodeWord> {
        if normalize(word).chars().count() < 4 {
            return None;
        }
        let mut salt = [0u8; 16];
        rand::thread_rng().fill_bytes(&mut salt);
        Some(CodeWord { salt: hex::encode(salt), hash: hex::encode(stretch(&salt, word)) })
    }

    pub fn matches(&self, heard: &str) -> bool {
        let (Ok(salt), Ok(want)) = (hex::decode(&self.salt), hex::decode(&self.hash)) else { return false };
        let got = stretch(&salt, heard);
        want.len() == 32 && want.iter().zip(got.iter()).fold(0u8, |d, (a, b)| d | (a ^ b)) == 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn phrases_differ_and_read_aloud() {
        let a: std::collections::HashSet<String> = (0..50).map(|_| new_phrase()).collect();
        assert!(a.len() >= 49);
        for p in a {
            assert_eq!(p.split(", ").count(), 4, "{p}");
        }
    }

    #[test]
    fn code_word_matches_loosely_and_is_not_stored() {
        let c = CodeWord::new("Blue Heron").unwrap();
        assert!(!serde_json::to_string(&c).unwrap().to_lowercase().contains("heron"));
        assert!(c.matches("blue heron"));
        assert!(c.matches("  BLUE, heron! "));
        assert!(!c.matches("blue herring"));
        assert!(!c.matches(""));
        assert_ne!(CodeWord::new("Blue Heron").unwrap().salt, c.salt, "fresh salt each time");
        assert!(CodeWord::new("ab").is_none());
    }

    #[test]
    fn judging_a_reply() {
        assert_eq!(judge(&[]), ChallengeResult::NotHeard);
        assert_eq!(judge(&[0.0, THRESHOLD]), ChallengeResult::SoundedSynthetic);
        assert_eq!(judge(&[0.0]), ChallengeResult::NoSignOfSynthetic);
    }
}
