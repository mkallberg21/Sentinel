//! Has this password appeared in a data breach? Checked without revealing it.
//!
//! k-anonymity against the Pwned Passwords range API: the password is hashed (SHA-1, as the
//! public breach corpus is indexed) on the device, only the first 5 hex characters of the
//! hash are sent, and the service answers with every breached hash suffix in that range
//! (hundreds, padded with fake entries of count 0 so the response size reveals nothing).
//! The match happens on the device. Through Sentinel the range request goes via the
//! service and the oblivious relay, so the breach service does not see the device either.

use sha1::{Digest, Sha1};
use zeroize::{Zeroize, Zeroizing};

/// What is sent, and what is kept on the device.
pub struct PasswordQuery {
    /// Five upper-case hex characters: the only thing that leaves the device.
    pub prefix: String,
    suffix: Zeroizing<String>,
}

impl PasswordQuery {
    pub fn new(password: &str) -> PasswordQuery {
        let mut digest = Sha1::digest(password.as_bytes());
        let mut hex = Zeroizing::new(hex::encode_upper(digest));
        digest.as_mut_slice().zeroize();
        let suffix = Zeroizing::new(hex[5..].to_string());
        let prefix = hex[..5].to_string();
        hex.zeroize();
        PasswordQuery { prefix, suffix }
    }

    /// How many times the password appears in the breach corpus, from the range response
    /// (`SUFFIX:COUNT` lines). Padding entries (count 0) never match a real password's count.
    pub fn times_seen(&self, range_response: &str) -> u64 {
        range_response
            .lines()
            .filter_map(|l| l.trim().split_once(':'))
            .find(|(s, _)| s.eq_ignore_ascii_case(&self.suffix))
            .and_then(|(_, c)| c.trim().parse().ok())
            .unwrap_or(0)
    }
}

/// A range prefix as the service accepts it: exactly five hex characters, upper case.
pub fn valid_prefix(p: &str) -> bool {
    p.len() == 5 && p.bytes().all(|b| b.is_ascii_digit() || (b'A'..=b'F').contains(&b))
}

/// Plain-language verdict for the person checking.
pub fn verdict(times: u64) -> String {
    match times {
        0 => "Not found in known breaches. Keep it unique to this account.".into(),
        1..=9 => format!("Found in data breaches {times} times. Change it everywhere you use it."),
        _ => format!(
            "Found in data breaches {} times. Criminals try it first: change it everywhere you use it.",
            group(times)
        ),
    }
}

fn group(n: u64) -> String {
    let s = n.to_string();
    let mut out = String::new();
    for (i, c) in s.chars().enumerate() {
        if i > 0 && (s.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(c);
    }
    out
}
