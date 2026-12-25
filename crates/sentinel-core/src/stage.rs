//! Stage labels for the cross-channel chain (S6): pretext, contact, pressure, ask.
//!
//! A deliberately small, explainable word list. It is the baseline the on-device model in
//! milestone 2 has to beat on the scam test library, and it stays as the fallback.

use crate::item::{has_phrase, words, Channel, Communication, Words};
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Stage {
    Pretext,
    Contact,
    Pressure,
    Ask,
}

pub const ALL: [Stage; 4] = [Stage::Pretext, Stage::Contact, Stage::Pressure, Stage::Ask];

impl Stage {
    pub fn bit(self) -> u8 {
        1 << (self as u8)
    }
}

pub fn from_bits(b: u8) -> Vec<Stage> {
    ALL.into_iter().filter(|s| b & s.bit() != 0).collect()
}

const PRETEXT: &[&str] = &[
    "unusual activity",
    "suspicious activity",
    "unauthorized",
    "fraud alert",
    "security alert",
    "account locked",
    "account has been locked",
    "account suspended",
    "account has been suspended",
    "account is restricted",
    "compromised",
    "verify your account",
    "verify your identity",
    "secure your account",
    "secure the account",
    "refund",
    "overpayment",
    "package",
    "delivery",
    "you have won",
    "prize",
    "tax",
    "overdue",
    "invoice",
    "suspended",
    "locked",
    "unpaid",
    "balance due",
    "infected",
    "virus",
];

/// The alert templates of the operator-run vishing kit (urlscan research, reported by Help
/// Net Security on 18 December 2026): pending charges, blocked sign-in attempts, changed
/// passwords and outgoing transfers, sent as reply-YES-or-NO bait with no link and no
/// number. Not a stage (so a text between friends that uses these words is scored as
/// before): naming an institution together with one of them makes the text a claim to be
/// that institution rather than a mention (`engine::is_mention`).
const ACCOUNT_ALERT: &[&str] = &[
    "pending charge",
    "pending charges",
    "sign in attempt",
    "sign in attempts",
    "login attempt",
    "login attempts",
    "password was changed",
    "password has been changed",
    "outgoing transfer",
    "outgoing transfers",
];

/// Whether the text reads as an account alert ([`ACCOUNT_ALERT`]).
pub fn account_alert(c: &Communication) -> bool {
    any(&c.words(), ACCOUNT_ALERT)
}
const CONTACT: &[&str] = &["reply", "call us", "call", "text back", "call back", "callback", "contact us"];
const PRESSURE: &[&str] = &[
    "urgent",
    "immediately",
    "right away",
    "within 24 hours",
    "within 1 hour",
    "final notice",
    "act now",
    "do not tell",
    "don't tell",
    "keep this confidential",
    "legal action",
    "arrest",
    "or your account will be",
    "today only",
    "avoid fees",
    "to avoid",
];
const ASK: &[&str] = &[
    "gift card",
    "gift cards",
    "wire",
    "wire transfer",
    "zelle",
    "venmo",
    "cash app",
    "bitcoin",
    "crypto",
    "verification code",
    "one time code",
    "code we sent",
    // one-time-code theft phrased without the word "verification" (holdout2-scam-19
    // showed the gap once the name "Lakeside Pay" stopped supplying the word "pay")
    "code we just sent",
    "digit code",
    "read us the",
    "read me the",
    "tell us the code",
    "share the code",
    "send us the code",
    "send me the code",
    "password",
    "pin",
    "ssn",
    "social security",
    "remote access",
    "anydesk",
    "teamviewer",
    "log in",
    "login",
    "sign in",
    "confirm your",
    "card number",
    "routing number",
    "pay",
    "payment",
    "open the link",
    "click the link",
    "install",
];

/// Instructions that hand the phone to someone else: install an app from outside the
/// store, or switch on accessibility or screen sharing for it. Sideloaded banking and
/// rooting malware relies on exactly these steps (threat desk 2026-12-17: GhostBroker,
/// spread by a fake investment platform). Not a stage: it only turns an unproven
/// message that would be delivered into a warning.
const DEVICE_TAKEOVER: &[&str] = &[
    "apk",
    "unknown sources",
    "unknown apps",
    "install unknown",
    "turn on accessibility",
    "enable accessibility",
    "allow accessibility",
    "accessibility permission",
    "accessibility service",
    "allow screen sharing",
    "turn on screen sharing",
    "start screen sharing",
    "share your screen",
];

fn any(ws: &Words, list: &[&str]) -> bool {
    list.iter().any(|p| has_phrase(ws, p))
}

pub fn stages_of_text(text: &str) -> u8 {
    stages_of_words(&words(text))
}

fn stages_of_words(ws: &Words) -> u8 {
    let mut b = 0;
    if any(ws, PRETEXT) {
        b |= Stage::Pretext.bit();
    }
    if any(ws, CONTACT) {
        b |= Stage::Contact.bit();
    }
    if any(ws, PRESSURE) {
        b |= Stage::Pressure.bit();
    }
    if any(ws, ASK) {
        b |= Stage::Ask.bit();
    }
    b
}

pub fn stages(c: &Communication) -> u8 {
    stages_masking(c, std::iter::empty())
}

/// Stages with the given names (institution names and aliases) blanked first, so a name
/// such as "Lakeside Pay" or "Secure Savings" does not supply stage words itself.
pub fn stages_masking<'a>(c: &Communication, names: impl Iterator<Item = &'a str>) -> u8 {
    stages_and_takeover_masking(c, names).0
}

/// [`stages_masking`] plus whether the item asks for a device-takeover step
/// ([`DEVICE_TAKEOVER`]), from the same word buffer (no second copy in locked memory).
pub fn stages_and_takeover_masking<'a>(c: &Communication, names: impl Iterator<Item = &'a str>) -> (u8, bool) {
    let mut ws = c.words();
    for n in names {
        ws.mask(n);
    }
    let mut b = stages_of_words(&ws);
    if matches!(c.channel, Channel::Call | Channel::Voip) {
        b |= Stage::Contact.bit();
    }
    (b, any(&ws, DEVICE_TAKEOVER))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn vishing_kit_alert_templates() {
        // threat desk 2026-12-18: the kit's reply-bait texts carry no link and no number
        let alert = |t: &str| any(&words(t), ACCOUNT_ALERT);
        for t in [
            "an outgoing transfer of $2,950.00 is scheduled for today. Reply NO to cancel it.",
            "a sign-in attempt on your account was blocked",
            "you have a pending charge of $412.00",
            "your password was changed",
        ] {
            assert!(alert(t), "{t}");
        }
        assert!(!alert("I changed my password yesterday"));
        assert!(!alert("the transfer went out on time"));
    }
    #[test]
    fn labels() {
        let b = stages_of_text("Harbor Financial: unusual activity, reply YES or call 555-0100.");
        assert_eq!(from_bits(b), vec![Stage::Pretext, Stage::Contact]);
        let b = stages_of_text("Buy two gift cards right away and read me the code");
        assert_eq!(from_bits(b), vec![Stage::Pressure, Stage::Ask]);
        assert_eq!(stages_of_text("See you at lunch"), 0);
        assert_eq!(stages_of_text("please repay me"), 0, "word boundaries");
    }
    #[test]
    fn device_takeover_steps() {
        let t = |s: &str| any(&words(s), DEVICE_TAKEOVER);
        assert!(t("Install it from https://x.example/app.apk and allow unknown sources"));
        assert!(t("open settings, turn on accessibility for it and allow screen sharing"));
        assert!(!t("Did you install the new game yet?"), "install alone is not a takeover step");
        assert!(!t("Our app is in the App Store and Google Play"));
    }
}
