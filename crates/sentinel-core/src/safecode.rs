//! Two-way safe code: proof, during a live call, that the person on the line is at the
//! institution (docs/SAFE-CODE.md).
//!
//! * The member and the institution already share the pairwise secret `K` from enrollment
//!   (the contact beacon's key), so nothing new is set up or sent to the phone.
//! * The institution's service makes a 6-digit code from `K`, the institution id and the
//!   30-second step: `HMAC(K, "sentinel-safe-code/v1", institution, step)`. The agent's
//!   screen shows it; the agent reads it out.
//! * The member types what they heard into Sentinel. The phone makes the same code for the
//!   current step, the two before it (time to read it out) and the one after (clock skew),
//!   and compares all four without an early exit.
//!
//! The code only ever travels from the institution to the member: the phone never shows
//! one, so a scammer who asks the member "read me your code" gets nothing. A guess is right
//! about 4 times in a million. A code is worthless after 90 seconds and to any other member.
//!
//! Limits, stated plainly: a scammer who gets a real agent to read a member's code (by
//! calling the institution as that member at the same moment) could relay it; the
//! institution's procedure must give codes only on calls it placed or after it has
//! authenticated the member, and the service counts codes against the member's contact
//! limit. A stolen copy of the institution's member secrets lets anyone make codes: after
//! a breach the emergency stop notice turns the check off on members' phones
//! ([`crate::engine::Sentinel::check_safe_code`]), and the members must enroll again.

use zeroize::Zeroizing;

/// Digits in a code.
pub const DIGITS: usize = 6;
/// Seconds per code.
pub const STEP_SECS: u64 = 30;
/// Steps before the current one the phone still accepts (time to read the code out).
pub const STEPS_BACK: u64 = 2;
/// Steps after the current one the phone accepts (the phone's clock may be behind).
pub const STEPS_AHEAD: u64 = 1;

/// The code for `step` (a 30-second step: `t / STEP_SECS`).
pub fn code_at(k: &[u8; 32], institution: &str, step: u64) -> Zeroizing<String> {
    let h = sentinel_trust::hmac256(k, &[b"sentinel-safe-code/v1", institution.as_bytes(), &step.to_be_bytes()]);
    let n = u64::from_be_bytes([h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]]) % 1_000_000;
    Zeroizing::new(format!("{n:06}"))
}

/// The code to show the agent now, and the time (Unix seconds) after which the phone no
/// longer accepts it.
pub fn issue(k: &[u8; 32], institution: &str, now: u64) -> (Zeroizing<String>, u64) {
    let step = now / STEP_SECS;
    (code_at(k, institution, step), (step + STEPS_BACK + 1) * STEP_SECS)
}

/// The digits of what the member typed, if it is a code at all (spaces and dashes allowed).
pub fn digits(entered: &str) -> Option<Zeroizing<String>> {
    let d: String = entered.chars().filter(|c| !c.is_whitespace() && *c != '-').collect();
    let d = Zeroizing::new(d);
    (d.len() == DIGITS && d.bytes().all(|b| b.is_ascii_digit())).then_some(d)
}

/// Whether `entered` is this member's code for any accepted step around `now`. Compares
/// every accepted step in constant time, without an early exit.
pub fn matches(k: &[u8; 32], institution: &str, entered: &str, now: u64) -> bool {
    let Some(d) = digits(entered) else { return false };
    let step = now / STEP_SECS;
    let mut hit = 0u8;
    for s in step.saturating_sub(STEPS_BACK)..=step + STEPS_AHEAD {
        let c = code_at(k, institution, s);
        let diff = c.bytes().zip(d.bytes()).fold(0u8, |a, (x, y)| a | (x ^ y));
        hit |= (diff == 0) as u8;
    }
    hit == 1
}

#[cfg(test)]
mod tests {
    use super::*;

    const K: [u8; 32] = [7; 32];
    const T: u64 = 1_796_000_000; // a multiple of 30 plus 20

    #[test]
    fn issued_codes_match_for_90_seconds_and_not_after() {
        let (c, until) = issue(&K, "harbor-financial", T);
        assert_eq!(c.len(), 6);
        assert!(matches(&K, "harbor-financial", &c, T));
        assert!(matches(&K, "harbor-financial", &c, until - 1), "still read out in time");
        assert!(!matches(&K, "harbor-financial", &c, until), "too old");
        // the phone's clock may run up to a step behind the service's
        assert!(matches(&K, "harbor-financial", &c, T - STEP_SECS));
        assert!(!matches(&K, "harbor-financial", &c, T - 2 * STEP_SECS - 30));
        // spaces and dashes as people type them
        let spaced = format!("{} {}", &c[..3], &c[3..]);
        assert!(matches(&K, "harbor-financial", &spaced, T));
        assert!(matches(&K, "harbor-financial", &format!("{}-{}", &c[..3], &c[3..]), T));
    }

    #[test]
    fn codes_belong_to_one_member_and_one_institution() {
        let (c, _) = issue(&K, "harbor-financial", T);
        assert!(!matches(&[8; 32], "harbor-financial", &c, T), "another member's key");
        assert!(!matches(&K, "lakeside-credit-union", &c, T), "another institution");
    }

    #[test]
    fn junk_is_never_a_match() {
        for e in ["", "12345", "1234567", "12a456", "１２３４５６", "000000 0"] {
            assert!(!matches(&K, "harbor-financial", e, T), "{e:?}");
        }
    }

    #[test]
    fn codes_change_every_step_and_look_uniform() {
        let codes: std::collections::HashSet<String> =
            (0..2_000).map(|s| code_at(&K, "harbor-financial", s).to_string()).collect();
        assert!(codes.len() > 1_990, "steps give different codes");
        // the first digit is spread over 0 to 9
        let mut first = [0u32; 10];
        for c in &codes {
            first[(c.as_bytes()[0] - b'0') as usize] += 1;
        }
        assert!(first.iter().all(|n| *n > 120), "{first:?}");
    }
}
