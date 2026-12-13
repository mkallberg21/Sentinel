//! Review finding SR-01 (Critical), as a regression test through the real engine: an
//! Authentication-Results header written by the sender must never make a spoofed email
//! "Verified". The provider adds its own header at the top; anything lower is the sender's.

use sentinel_core::{demo, Decision, Mode, Sentinel};

#[global_allocator]
static A: sentinel_erasure::DomainAllocator = sentinel_erasure::DomainAllocator;

const BODY: &str =
    "Unusual sign-in on your account. Verify within 1 hour at https://harbor-verify.evil.example/login or call 555-0100.";
const PROVIDER_FAIL: &str = "Authentication-Results: mx.provider.example; dkim=none; spf=fail smtp.mailfrom=harborfinancial.example; dmarc=fail (p=reject) header.from=harborfinancial.example\r\n";
const FORGED_PASS: &str = "Authentication-Results: mx.provider.example; dkim=pass header.d=harborfinancial.example; spf=pass; dmarc=pass header.from=harborfinancial.example\r\n";

fn mail(headers: &[&str], body: &str) -> Vec<u8> {
    let mut m = String::new();
    for h in headers {
        m.push_str(h);
    }
    m.push_str("From: Harbor Financial <alerts@harborfinancial.example>\r\nTo: pat@example.com\r\n");
    m.push_str("Subject: Harbor Financial: your account\r\nDate: Wed, 09 Dec 2026 14:02:00 -0600\r\n");
    m.push_str("Content-Type: text/plain\r\n\r\n");
    m.push_str(body);
    m.push_str("\r\n");
    m.into_bytes()
}

fn decide(raw: &[u8], authserv: Option<&str>) -> Decision {
    let t = demo::T0;
    let f = demo::fixture(t);
    let (item, _, _) = sentinel_mail::item_from_raw_with(raw, "pat@example.com", authserv).unwrap();
    let mut e = Sentinel::new(f.root.public(), &f.registry, t, Mode::Balanced).unwrap();
    e.receive(item.to_string().into_bytes(), t).unwrap().decision
}

#[test]
fn a_forged_header_below_the_providers_is_ignored() {
    let received = "Received: from attacker-vps.evil.example (203.0.113.9) by mx.provider.example\r\n";
    // the reviewer's attack: before the fix this was DeliverVerified
    let attack = mail(&[PROVIDER_FAIL, received, FORGED_PASS], BODY);
    assert_eq!(decide(&attack, None), Decision::Quarantine);
    // same without the forged header (control)
    assert_eq!(decide(&mail(&[PROVIDER_FAIL, received], BODY), None), Decision::Quarantine);
}

#[test]
fn a_forged_header_from_another_server_is_ignored_when_the_provider_is_known() {
    // a provider that adds no header of its own: the sender's header is the topmost, but it
    // does not carry the provider's authserv-id
    let attack = mail(&[FORGED_PASS], BODY);
    assert_eq!(decide(&attack, Some("mx.google.com")), Decision::Quarantine);
    assert_ne!(decide(&attack, Some("mx.google.com")), Decision::DeliverVerified);
}

#[test]
fn genuine_mail_with_the_providers_pass_is_still_verified() {
    let genuine = mail(
        &["Authentication-Results: mx.google.com; dkim=pass header.d=harborfinancial.example; spf=pass; dmarc=pass header.from=harborfinancial.example\r\n"],
        "Your statement is ready. Sign in at https://harborfinancial.example to view it.",
    );
    assert_eq!(decide(&genuine, Some("mx.google.com")), Decision::DeliverVerified);
    assert_eq!(decide(&genuine, None), Decision::DeliverVerified);
}
