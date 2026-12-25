//! Has this email address or phone number appeared in a data breach? Checked without
//! revealing it (change order 3).
//!
//! Same k-anonymity design as the password check (`breach`): the identifier is normalised
//! and hashed (SHA-256) on the device, only the first 6 of 64 hex characters are sent, and
//! the service answers with every breached hash suffix in that range, padded so the size
//! reveals nothing. The match happens on the device. Through Sentinel the request goes via
//! the service and the oblivious relay, so the data source does not see the device either.
//!
//! GAP: the data source. The service route serves a test fixture until a breach data
//! licence that allows partial-hash email and phone lookups is signed; the hash format
//! here must then be matched to that provider's.

use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

/// What is being checked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Email,
    Phone,
}

impl Kind {
    pub fn parse(s: &str) -> Option<Kind> {
        match s {
            "email" => Some(Kind::Email),
            "phone" => Some(Kind::Phone),
            _ => None,
        }
    }
}

/// The canonical form that is hashed: a lower-case email address, or a phone number as
/// digits with its country code (a 10-digit number is taken as US, `1` in front).
pub fn normalize(kind: Kind, value: &str) -> Option<Zeroizing<String>> {
    match kind {
        Kind::Email => {
            let v = value.trim().to_ascii_lowercase();
            let (local, domain) = v.split_once('@')?;
            let ok = !local.is_empty()
                && !domain.contains('@')
                && domain.contains('.')
                && !domain.starts_with('.')
                && !domain.ends_with('.')
                && !v.contains(char::is_whitespace);
            ok.then(|| Zeroizing::new(v))
        }
        Kind::Phone => {
            let digits: String = value.chars().filter(char::is_ascii_digit).collect();
            let d = if digits.len() == 10 { format!("1{digits}") } else { digits };
            (11..=15).contains(&d.len()).then(|| Zeroizing::new(d))
        }
    }
}

/// What is sent, and what is kept on the device.
pub struct ExposureQuery {
    /// Six upper-case hex characters: the only thing that leaves the device.
    pub prefix: String,
    suffix: Zeroizing<String>,
}

pub const PREFIX_LEN: usize = 6;

impl ExposureQuery {
    pub fn new(kind: Kind, value: &str) -> Option<ExposureQuery> {
        let n = normalize(kind, value)?;
        let mut digest = Sha256::digest(n.as_bytes());
        let mut hex = Zeroizing::new(hex::encode_upper(digest));
        digest.as_mut_slice().zeroize();
        let q = ExposureQuery {
            prefix: hex[..PREFIX_LEN].to_string(),
            suffix: Zeroizing::new(hex[PREFIX_LEN..].to_string()),
        };
        hex.zeroize();
        Some(q)
    }

    /// In how many known breaches the identifier appears, from the range response
    /// (`SUFFIX:COUNT` lines; padding entries have count 0).
    pub fn breaches(&self, range_response: &str) -> u64 {
        range_response
            .lines()
            .filter_map(|l| l.trim().split_once(':'))
            .find(|(s, _)| s.eq_ignore_ascii_case(&self.suffix))
            .and_then(|(_, c)| c.trim().parse().ok())
            .unwrap_or(0)
    }
}

/// A range prefix as the service accepts it: exactly six hex characters, upper case.
pub fn valid_prefix(p: &str) -> bool {
    p.len() == PREFIX_LEN && p.bytes().all(|b| b.is_ascii_digit() || (b'A'..=b'F').contains(&b))
}

/// The full hash of an identifier, for building a range file (service side and tests).
pub fn full_hash(kind: Kind, value: &str) -> Option<String> {
    let n = normalize(kind, value)?;
    Some(hex::encode_upper(Sha256::digest(n.as_bytes())))
}

/// Plain-language verdict with next steps.
pub fn verdict(kind: Kind, breaches: u64) -> String {
    let what = match kind {
        Kind::Email => "This email address",
        Kind::Phone => "This phone number",
    };
    match (kind, breaches) {
        (_, 0) => format!("{what} was not found in the breaches we can check. That is not a guarantee; keep two-step sign-in on."),
        (Kind::Email, n) => format!(
            "{what} appears in {n} known data breach{}. Change the password on that email account and anywhere you reused it, turn on two-step sign-in, and expect scam emails that use your real details.",
            if n == 1 { "" } else { "es" }
        ),
        (Kind::Phone, n) => format!(
            "{what} appears in {n} known data breach{}. Expect scam calls and texts that know your name. Ask your carrier for a SIM or port-out PIN, and never read out a code someone texts you.",
            if n == 1 { "" } else { "es" }
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalisation() {
        assert_eq!(normalize(Kind::Email, "  Alex@Example.COM ").unwrap().as_str(), "alex@example.com");
        assert!(normalize(Kind::Email, "alex@example").is_none());
        assert!(normalize(Kind::Email, "a@b@c.com").is_none());
        assert!(normalize(Kind::Email, "no at sign").is_none());
        assert_eq!(normalize(Kind::Phone, "(202) 555-0123").unwrap().as_str(), "12025550123");
        assert_eq!(normalize(Kind::Phone, "+1 202 555 0123").unwrap().as_str(), "12025550123");
        assert_eq!(normalize(Kind::Phone, "+44 7700 900123").unwrap().as_str(), "447700900123");
        assert!(normalize(Kind::Phone, "555-0123").is_none());
    }

    #[test]
    fn only_six_characters_leave_and_the_match_is_local() {
        let q = ExposureQuery::new(Kind::Email, "Alex@Example.com").unwrap();
        assert!(valid_prefix(&q.prefix));
        let full = full_hash(Kind::Email, "alex@example.com").unwrap();
        assert_eq!(&full[..6], q.prefix);
        let range = format!("{}:3\r\n{}:0\n", &full[6..], "0".repeat(58));
        assert_eq!(q.breaches(&range), 3);
        // formatting differences give the same hash
        assert_eq!(
            ExposureQuery::new(Kind::Phone, "(202) 555-0123").unwrap().prefix,
            ExposureQuery::new(Kind::Phone, "+12025550123").unwrap().prefix
        );
        // control: another address in the same response is not found
        assert_eq!(ExposureQuery::new(Kind::Email, "sam@example.com").unwrap().breaches(&range), 0);
    }

    #[test]
    fn verdicts() {
        assert!(verdict(Kind::Email, 0).contains("not a guarantee"));
        assert!(verdict(Kind::Email, 1).contains("1 known data breach."));
        assert!(verdict(Kind::Phone, 4).contains("4 known data breaches"));
    }
}
