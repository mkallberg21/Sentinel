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
    pub fn text(&self) -> String {
        format!("{}\n{}\n{}", self.display_name, self.subject, self.body)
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
pub fn words(text: &str) -> Vec<String> {
    text.split(|c: char| !c.is_alphanumeric()).filter(|w| !w.is_empty()).map(|w| w.to_lowercase()).collect()
}

/// True when the phrase's words appear consecutively in `ws`.
pub fn has_phrase(ws: &[String], phrase: &str) -> bool {
    let p = words(phrase);
    !p.is_empty() && ws.windows(p.len()).any(|w| w == p.as_slice())
}

/// Hosts of the links in a text: `http(s)://host/...`, `www.host` and bare `name.tld/...`.
pub fn link_hosts(text: &str) -> Vec<String> {
    let mut out = Vec::new();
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
            let h = sentinel_trust::registry::normalize_domain(host);
            if !out.contains(&h) {
                out.push(h);
            }
        }
    }
    out
}

/// Phone numbers written in a text: runs of 7 to 15 digits allowing spaces, dots,
/// dashes, parentheses and a leading `+`.
pub fn phone_numbers(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let chars: Vec<char> = text.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        if chars[i].is_ascii_digit() || (chars[i] == '+' || chars[i] == '(') {
            let mut j = i;
            let mut digits = String::new();
            while j < chars.len() && (chars[j].is_ascii_digit() || " .-()+".contains(chars[j])) {
                if chars[j].is_ascii_digit() {
                    digits.push(chars[j]);
                }
                // stop at a space that is not followed by a digit or bracket
                if chars[j] == ' ' && !(j + 1 < chars.len() && (chars[j + 1].is_ascii_digit() || chars[j + 1] == '(')) {
                    break;
                }
                j += 1;
            }
            if (7..=15).contains(&digits.len()) {
                let n = sentinel_trust::registry::normalize_number(&digits);
                if !out.contains(&n) {
                    out.push(n);
                }
            }
            i = j.max(i + 1);
        } else {
            i += 1;
        }
    }
    out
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
