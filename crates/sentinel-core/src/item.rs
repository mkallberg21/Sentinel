//! Incoming items and the text helpers every step uses.

use sentinel_trust::pass::SenderPass;
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Channel {
    Sms,
    Call,
    Email,
    Link,
    Qr,
    Voip,
    /// A message in a chat or social-media app (WhatsApp, Messenger, Instagram, Telegram,
    /// Signal and the like), read from its notification or shared to Sentinel. These apps
    /// carry no sender proof Sentinel can check, so a claim to be an institution is never
    /// proven here; the claim, stage, link and model checks apply as for texts.
    Chat,
}

impl Channel {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Sms => "sms",
            Self::Call => "call",
            Self::Email => "email",
            Self::Link => "link",
            Self::Qr => "qr",
            Self::Voip => "voip",
            Self::Chat => "chat",
        }
    }
}

/// STIR/SHAKEN attestation level reported by the carrier for a call.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Stir {
    A,
    B,
    C,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Evidence {
    /// The `d=` domain of a DKIM signature that verified (email).
    #[serde(default)]
    pub dkim_domain: Option<String>,
    /// DMARC result for the From domain: true = pass.
    #[serde(default)]
    pub dmarc_pass: bool,
    /// The receiving provider evaluated DMARC for the From domain and it failed: the
    /// domain's owner says this message is not theirs. (Absent or unknown is not a fail.)
    #[serde(default)]
    pub dmarc_fail: bool,
    #[serde(default)]
    pub stir: Option<Stir>,
    /// The carrier checked the call's STIR/SHAKEN signature and it failed: the network says
    /// the caller ID was not signed by anyone entitled to use it. (Absent is not a fail.)
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub stir_failed: bool,
    #[serde(default)]
    pub sender_pass: Option<SenderPass>,
}

/// One incoming communication, as the platform layer hands it over (JSON). It is parsed
/// only inside the locked arena.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Communication {
    pub channel: Channel,
    /// Phone number, short code or email address of the sender.
    #[serde(default)]
    pub from: String,
    /// The address this device received it on (for Sender Pass recipient binding).
    #[serde(default)]
    pub to: String,
    #[serde(default)]
    pub display_name: String,
    #[serde(default)]
    pub subject: String,
    #[serde(default)]
    pub body: String,
    #[serde(default)]
    pub evidence: Evidence,
}

impl Communication {
    /// Display name, subject and body: the parts [`Communication::text`] joins with
    /// newlines. Inspection works on the parts, so it holds no joined copy (F-9).
    pub fn parts(&self) -> [&str; 3] {
        [&self.display_name, &self.subject, &self.body]
    }
    /// Words of the joined text, without joining it.
    pub fn words(&self) -> Words {
        words_of(&self.parts())
    }
    pub fn text(&self) -> String {
        // exact capacity: format! grows by doubling, which costs locked memory (F-9)
        let mut t = String::with_capacity(self.display_name.len() + self.subject.len() + self.body.len() + 2);
        t.push_str(&self.display_name);
        t.push('\n');
        t.push_str(&self.subject);
        t.push('\n');
        t.push_str(&self.body);
        t
    }
    /// Host part of an email sender, if `from` is an email address.
    pub fn from_domain(&self) -> Option<String> {
        self.from.rsplit_once('@').map(|(_, d)| sentinel_trust::registry::normalize_domain(d.trim_end_matches('>')))
    }
    pub fn from_is_number(&self) -> bool {
        let d = self.from.chars().filter(|c| c.is_ascii_digit()).count();
        d >= 5 && !self.from.contains('@')
    }
}

/// Lower-case words (letters and digits) of a text, in order.
pub fn words(text: &str) -> Words {
    words_of(&[text])
}

/// Words of several texts in turn, as if joined by a separator, without joining them.
pub fn words_of(texts: &[&str]) -> Words {
    // Exact sizes from a counting pass: a growing buffer would hold every smaller copy in
    // locked memory, and text of one-letter words grew to 37 locked bytes per byte (F-9).
    let parts = || texts.iter().flat_map(|t| t.split(|c: char| !c.is_alphanumeric()).filter(|w| !w.is_empty()));
    let n = parts().count();
    let len: usize =
        parts().map(|p| p.chars().map(|c| c.to_lowercase().map(char::len_utf8).sum::<usize>()).sum::<usize>()).sum();
    let mut w = Words { buf: String::with_capacity(len), spans: Vec::with_capacity(n) };
    for text in texts {
        for part in text.split(|c: char| !c.is_alphanumeric()).filter(|w| !w.is_empty()) {
            let start = w.buf.len() as u32;
            w.buf.extend(part.chars().flat_map(char::to_lowercase));
            w.spans.push((start, w.buf.len() as u32));
        }
    }
    w
}

/// Lower-cased words of a text, held in one string plus word boundaries rather than one
/// string per word, so a phone's small locked arena can inspect longer texts (F-9).
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Words {
    buf: String,
    spans: Vec<(u32, u32)>,
}

impl Words {
    pub fn len(&self) -> usize {
        self.spans.len()
    }
    pub fn is_empty(&self) -> bool {
        self.spans.is_empty()
    }
    pub fn get(&self, i: usize) -> Option<&str> {
        self.spans.get(i).map(|&(a, b)| &self.buf[a as usize..b as usize])
    }
    pub fn iter(&self) -> impl Iterator<Item = &str> + '_ {
        self.spans.iter().map(|&(a, b)| &self.buf[a as usize..b as usize])
    }
    /// Blank every occurrence of `phrase`, so its words match nothing ("Lakeside Pay"
    /// must not count as the word "pay").
    pub fn mask(&mut self, phrase: &str) {
        let pw = || phrase.split(|c: char| !c.is_alphanumeric()).filter(|w| !w.is_empty());
        let n = pw().count();
        if n == 0 || n > self.len() {
            return;
        }
        let same = |p: &str, w: &str| p.chars().flat_map(char::to_lowercase).eq(w.chars());
        for s in 0..=self.len() - n {
            if pw().enumerate().all(|(k, p)| same(p, self.get(s + k).unwrap_or_default())) {
                self.spans[s..s + n].fill((0, 0));
            }
        }
    }
    /// The words run together ("Harbor Financial" gives "harborfinancial").
    pub fn concat(&self) -> String {
        self.iter().collect()
    }
}

/// True when the phrase's words appear consecutively in `ws`. Allocates nothing.
pub fn has_phrase(ws: &Words, phrase: &str) -> bool {
    has_phrase_in(ws, 0..ws.len(), phrase)
}

/// [`has_phrase`] limited to the words at `range` (one text of a [`words_of`] list).
pub fn has_phrase_in(ws: &Words, range: std::ops::Range<usize>, phrase: &str) -> bool {
    let pw = || phrase.split(|c: char| !c.is_alphanumeric()).filter(|w| !w.is_empty());
    let n = pw().count();
    if n == 0 || n > range.len() {
        return false;
    }
    let same = |p: &str, w: &str| p.chars().flat_map(char::to_lowercase).eq(w.chars());
    (range.start..=range.end - n).any(|s| pw().enumerate().all(|(k, p)| same(p, ws.get(s + k).unwrap_or_default())))
}

/// Words of several texts in one list, with the word range of each text. One buffer for
/// all of them rather than one per text (a message with many links needed 36 locked
/// bytes per byte, F-9).
pub fn words_each(texts: &[String]) -> (Words, Vec<std::ops::Range<usize>>) {
    let refs: Vec<&str> = texts.iter().map(String::as_str).collect();
    let ws = words_of(&refs);
    let mut ranges = Vec::with_capacity(texts.len());
    let mut at = 0;
    for t in texts {
        let n = t.split(|c: char| !c.is_alphanumeric()).filter(|w| !w.is_empty()).count();
        ranges.push(at..at + n);
        at += n;
    }
    (ws, ranges)
}

/// Hosts of the links in a text: `http(s)://host/...`, `www.host` and bare `name.tld/...`.
pub fn link_hosts(text: &str) -> Vec<String> {
    // Count first and size the list exactly: the arena cannot merge the smaller blocks a
    // growing list leaves behind, and a text of 400 links held 32 KB of them (F-9).
    let mut n = 0;
    for_each_link_host(text, |_| n += 1);
    let mut out: Vec<String> = Vec::with_capacity(n);
    for_each_link_host(text, |h| {
        if !out.contains(&h) {
            out.push(h);
        }
    });
    out
}

fn for_each_link_host(text: &str, mut f: impl FnMut(String)) {
    for raw in text.split_whitespace() {
        let t = raw.trim_matches(|c: char| "()[]<>\"',;!".contains(c)).trim_end_matches('.');
        let lower = t.to_ascii_lowercase();
        let rest = lower.strip_prefix("https://").or_else(|| lower.strip_prefix("http://"));
        let candidate = match rest {
            Some(r) => r,
            None if lower.contains('.') && !lower.contains('@') => lower.as_str(),
            None => continue,
        };
        let host = candidate.split(['/', '?', '#', ':']).next().unwrap_or("");
        let labels: Vec<&str> = host.split('.').collect();
        let tld_ok = labels.len() >= 2
            && labels.last().is_some_and(|t| t.len() >= 2 && t.chars().all(|c| c.is_ascii_alphabetic()))
            && labels.iter().all(|l| !l.is_empty() && l.chars().all(|c| c.is_ascii_alphanumeric() || c == '-'));
        if tld_ok && (rest.is_some() || labels.len() >= 2) {
            f(sentinel_trust::registry::normalize_domain(host));
        }
    }
}

/// Phone numbers written in a text: runs of 7 to 15 digits allowing spaces, dots,
/// dashes, parentheses and a leading `+`.
pub fn phone_numbers(text: &str) -> Vec<String> {
    let mut n = 0;
    for_each_phone_number(text, |_| n += 1);
    let mut out: Vec<String> = Vec::with_capacity(n);
    for_each_phone_number(text, |h| {
        if !out.contains(&h) {
            out.push(h);
        }
    });
    out
}

fn for_each_phone_number(text: &str, mut f: impl FnMut(String)) {
    // Every character tested is ASCII, so bytes give the same result as chars without a
    // copy of the text at four bytes per character (finding F-9).
    let chars = text.as_bytes();
    let mut i = 0;
    while i < chars.len() {
        if chars[i].is_ascii_digit() || (chars[i] == b'+' || chars[i] == b'(') {
            let mut j = i;
            let mut digits = String::new();
            while j < chars.len() && (chars[j].is_ascii_digit() || b" .-()+".contains(&chars[j])) {
                if chars[j].is_ascii_digit() {
                    digits.push(chars[j] as char);
                }
                // stop at a space that is not followed by a digit or bracket
                if chars[j] == b' ' && !(j + 1 < chars.len() && (chars[j + 1].is_ascii_digit() || chars[j + 1] == b'('))
                {
                    break;
                }
                j += 1;
            }
            if (7..=15).contains(&digits.len()) {
                f(sentinel_trust::registry::normalize_number(&digits));
            }
            i = j.max(i + 1);
        } else {
            i += 1;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn extracts_links_and_numbers() {
        let t = "Harbor Financial: unusual activity, reply YES or call 555-0100. Visit https://Harbor-Secure.example/login?x=1 or www.other.example.";
        assert_eq!(link_hosts(t), vec!["harbor-secure.example".to_string(), "other.example".to_string()]);
        assert_eq!(phone_numbers(t), vec!["5550100".to_string()]);
        assert_eq!(phone_numbers("Call (800) 555-0142 now"), vec!["18005550142".to_string()]);
        assert!(link_hosts("pat@example.com and 3.50 dollars").is_empty());
    }
    #[test]
    fn phrases_match_on_word_boundaries() {
        let w = words("Please repay the gift-card now");
        assert!(has_phrase(&w, "gift card"));
        assert!(!has_phrase(&w, "pay"));
    }
}
