//! Reporting a sender through the same FFI call the apps use: an email address or a text
//! sender (short code or sender ID) becomes a signed report whose fingerprint matches what
//! the engine checks, the address is not in the report, and anything that is not a sender
//! for that channel is refused rather than reported.

use sentinel_core::shop::{email_sender_fingerprint, sms_sender_fingerprint, IntelReport};

// sentinel-ffi installs the DomainAllocator itself.

const KEY: [u8; 32] = [7u8; 32];

fn list() -> String {
    serde_json::json!({ "key": hex::encode(KEY), "threshold": 3, "fingerprints": [], "pow_bits": 8 }).to_string()
}

fn report(channel: &str, sender: &str) -> Result<IntelReport, String> {
    let secret = sentinel_ffi::new_reporter_secret();
    sentinel_ffi::sender_report(channel.into(), sender.into(), list(), secret)
        .map(|s| serde_json::from_str(&s).unwrap())
        .map_err(|e| e.to_string())
}

#[test]
fn email_and_text_senders_are_reported_by_fingerprint_only() {
    let r = report("email", "Refund Desk <Refunds.Desk@Mailbox.example>").unwrap();
    assert!(r.verify(), "report signature");
    assert_eq!(Some(r.fingerprint.clone()), email_sender_fingerprint(&KEY, "refunds.desk@mailbox.example"));
    let raw = serde_json::to_string(&r).unwrap().to_ascii_lowercase();
    assert!(!raw.contains("mailbox") && !raw.contains("refund"), "the address must not be in the report");

    for s in ["USPS-Alert", "72345", "+1 202 555 0177"] {
        let r = report("sms", s).unwrap();
        assert!(r.verify());
        assert_eq!(Some(r.fingerprint), sms_sender_fingerprint(&KEY, s), "{s}");
    }
}

#[test]
fn what_is_not_a_sender_is_refused() {
    for (channel, s) in [
        ("email", "mailbox.example"),
        ("email", "not an address"),
        ("sms", "12"),
        ("sms", "1234567890123456X"),
        ("chat", "Mom"),
        ("call", "+1 202 555 0177"),
    ] {
        assert!(report(channel, s).is_err(), "{channel} {s} should be refused");
    }
}
