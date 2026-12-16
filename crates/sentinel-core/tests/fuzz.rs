//! Mutation fuzzing of every parser that takes outside input (docs/ATTACK-SURFACE.md):
//! messages, calls, links, stores, actions, voice audio, registry releases, beacons, Sender
//! Passes, emergency stop notices, threat advisories, enrollment and guardian links, safe
//! codes and member alert kinds.
//!
//! Each target starts from valid seeds and applies random mutations (bit flips, inserted,
//! deleted, duplicated and truncated bytes, and hostile tokens such as huge numbers, deep
//! nesting and stray escapes). Invariants:
//!
//! * nothing panics, and every refusal is an ordinary error value;
//! * the erasure gate keeps working: a control item is still judged correctly afterwards,
//!   and every inspection's receipt is signed and read back with zero residue;
//! * a signed object that differs from what its signer signed is never accepted.
//!
//! Runs a fixed number of rounds per target with a fixed seed, so failures reproduce. Set
//! `SENTINEL_FUZZ_ITERS` (rounds per target) and `SENTINEL_FUZZ_SEED` for longer runs.

use sentinel_core::advisory::{Advisory, SignedAdvisories};
use sentinel_core::beacon::{parse_enrollment_uri, BeaconPublisher, SignedBeacon};
use sentinel_core::engine::{Action, ActionKind, Decision};
use sentinel_core::guardian::{GuardianInbox, GuardianLink};
use sentinel_core::{demo, Channel, Mode, Sentinel};
use sentinel_trust::pass::{RecipientBinding, SenderPass};
use sentinel_trust::registry::SignedRegistry;
use sentinel_trust::sig::KeyPair;
use sentinel_trust::stop::SignedStop;
use std::collections::HashSet;

#[global_allocator]
static A: sentinel_erasure::DomainAllocator = sentinel_erasure::DomainAllocator;

const HARBOR: &str = "harbor-financial";
const MEMBER: [u8; 32] = [9; 32];

/// xorshift64*: small, seedable, no dependency.
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn below(&mut self, n: usize) -> usize {
        if n == 0 {
            0
        } else {
            (self.next() % n as u64) as usize
        }
    }
}

const TOKENS: &[&str] = &[
    "\"",
    "\\",
    "\\u0000",
    "\\ud800",
    "{",
    "}",
    "[",
    "]",
    ",",
    ":",
    "null",
    "true",
    "-1",
    "1e999",
    "18446744073709551616",
    "-9223372036854775809",
    "0.0000001",
    "\u{202e}",
    "\u{feff}",
    "%00",
    "//",
    "@",
    "https://",
    "harbor",
    "+1 800 555 0142",
    "\u{0430}",
    "\r\n",
];

fn mutate(r: &mut Rng, seed: &[u8]) -> Vec<u8> {
    let mut v = seed.to_vec();
    for _ in 0..1 + r.below(4) {
        let at = r.below(v.len() + 1);
        match r.below(8) {
            0 if !v.is_empty() => {
                let i = r.below(v.len());
                v[i] ^= 1 << r.below(8);
            }
            1 => v.insert(at, r.next() as u8),
            2 if !v.is_empty() => {
                let end = (at + 1 + r.below(16)).min(v.len());
                v.drain(at.min(end)..end);
            }
            3 if !v.is_empty() => {
                let a = r.below(v.len());
                let b = (a + 1 + r.below(32)).min(v.len());
                let chunk = v[a..b].to_vec();
                for (k, x) in chunk.into_iter().enumerate() {
                    v.insert((at + k).min(v.len()), x);
                }
            }
            4 => v.truncate(at),
            5 => {
                let t = TOKENS[r.below(TOKENS.len())].as_bytes();
                for (k, x) in t.iter().enumerate() {
                    v.insert((at + k).min(v.len()), *x);
                }
            }
            6 => {
                // deep nesting
                let depth = 1 + r.below(300);
                let mut deep = "[".repeat(depth).into_bytes();
                deep.extend(std::iter::repeat_n(b']', r.below(depth + 1)));
                for (k, x) in deep.into_iter().enumerate() {
                    v.insert((at + k).min(v.len()), x);
                }
            }
            _ => {
                if !v.is_empty() {
                    let i = r.below(v.len());
                    const SWAP: &[u8] = b"0123456789abcdefABCDEF\"{}[],: ";
                    v[i] = SWAP[r.below(SWAP.len())];
                }
            }
        }
    }
    v
}

fn iters() -> usize {
    std::env::var("SENTINEL_FUZZ_ITERS").ok().and_then(|s| s.parse().ok()).unwrap_or(1500)
}

fn rng(target: u64) -> Rng {
    let seed = std::env::var("SENTINEL_FUZZ_SEED").ok().and_then(|s| s.parse().ok()).unwrap_or(0x05E1_71E1);
    Rng(seed ^ target.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1)
}

fn phone() -> (demo::Fixture, Sentinel) {
    let f = demo::fixture(demo::T0);
    let mut s = Sentinel::new(f.root.public(), &f.registry, demo::T0, Mode::Balanced).unwrap();
    s.enroll(HARBOR, MEMBER).unwrap();
    (f, s)
}

/// The gate still works and every receipt so far is clean.
fn gate_healthy(s: &mut Sentinel, t: u64, what: &str) {
    let control =
        serde_json::json!({"channel": "sms", "from": "+1 555 0178", "body": "Practice moved to 6, bring water"});
    let o = s
        .receive(serde_json::to_vec(&control).unwrap(), t)
        .unwrap_or_else(|e| panic!("{what}: control refused: {e:?}"));
    assert_eq!(o.decision, Decision::Deliver, "{what}: control misjudged");
    for r in s.receipts() {
        assert!(
            r.verify() && r.report.verified && r.report.residue_bytes == 0,
            "{what}: receipt not clean: {:?}",
            r.report
        );
    }
}

fn seeds_items(f: &demo::Fixture) -> Vec<Vec<u8>> {
    let mut email = serde_json::json!({
        "channel": "email", "from": "alerts@harborfinancial.example", "to": "pat@example.com",
        "subject": "Harbor Financial statement", "display_name": "Harbor",
        "body": "Your statement is ready https://harborfinancial.example/s?a=1&b=2",
        "evidence": {"dkim_domain": "harborfinancial.example", "dmarc_pass": true, "dmarc_fail": false, "stir": null}
    });
    let pass = SenderPass::issue(&f.harbor_key, HARBOR, &RecipientBinding::Enrolled(&MEMBER), "email", demo::T0);
    email["evidence"]["sender_pass"] = serde_json::to_value(&pass).unwrap();
    [
        email,
        serde_json::json!({"channel": "sms", "from": "+1 555 0199", "body": "Harbor Financial: card locked, verify at https://harbor-unlock.example/pay or call 555-0100"}),
        serde_json::json!({"channel": "call", "from": "+1 800 555 0142", "evidence": {"stir": "A", "stir_failed": true}}),
        serde_json::json!({"channel": "chat", "from": "Harbor Support", "body": "Send the code we texted you"}),
        serde_json::json!({"channel": "link", "from": "", "body": "https://xn--hrbor-9ra.example/login"}),
    ]
    .iter()
    .map(|v| serde_json::to_vec(v).unwrap())
    .collect()
}

#[test]
fn messages_calls_and_links_never_break_the_gate() {
    let (f, mut s) = phone();
    let seeds = seeds_items(&f);
    let mut r = rng(1);
    let mut refused = 0;
    for i in 0..iters() {
        let pick = r.below(seeds.len());
        let input = mutate(&mut r, &seeds[pick]);
        if s.receive(input, demo::T0 + 60 + i as u64).is_err() {
            refused += 1;
        }
        if i % 250 == 249 {
            gate_healthy(&mut s, demo::T0 + 60 + i as u64, "receive");
        }
    }
    gate_healthy(&mut s, demo::T0 + 60 + iters() as u64, "receive");
    eprintln!("receive: {} mutated items, {refused} refused as unreadable or too large", iters());
}

#[test]
fn store_pages_actions_and_voice_never_break_the_gate() {
    let (_f, mut s) = phone();
    let page = serde_json::to_vec(&serde_json::json!({
        "url": "https://yeti-clearance.shop/item?id=3", "title": "YETI 80% off", "text": "Closing sale, today only",
        "checkout_hosts": ["pay.yeti-clearance.shop"], "domain_age_days": 12
    }))
    .unwrap();
    let mut r = rng(2);
    for i in 0..iters() {
        let t = demo::T0 + 60 + i as u64;
        let _ = s.check_shop(mutate(&mut r, &page), t);
        let target = String::from_utf8_lossy(&mutate(&mut r, b"https://harbor-unlock.example/pay")).into_owned();
        let kind =
            [ActionKind::OpenLink, ActionKind::CallNumber, ActionKind::Payment, ActionKind::ShareCode][r.below(4)];
        let _ = s.check_action(&Action { kind, target }, t);
        if i % 10 == 0 {
            let n = 2 * r.below(4000);
            let pcm: Vec<u8> = (0..n).map(|_| r.next() as u8).collect();
            let _ = s.check_voice(pcm);
        }
        if i % 250 == 249 {
            gate_healthy(&mut s, t, "shop, action and voice");
        }
    }
    gate_healthy(&mut s, demo::T0 + 60 + iters() as u64, "shop, action and voice");
}

/// Parse the mutated bytes as `T`; if they parse to something other than the original and
/// `accept` says yes, a forged object got through.
fn signed_target<T, F>(name: &str, target: u64, original: &T, mut accept: F)
where
    T: serde::Serialize + serde::de::DeserializeOwned + PartialEq + std::fmt::Debug,
    F: FnMut(&T) -> bool,
{
    let seed = serde_json::to_vec(original).unwrap();
    let mut r = rng(target);
    let (mut parsed, mut forged) = (0, vec![]);
    for _ in 0..iters() {
        let Ok(v) = serde_json::from_slice::<T>(&mutate(&mut r, &seed)) else { continue };
        parsed += 1;
        if &v != original && accept(&v) {
            forged.push(format!("{v:?}"));
        }
    }
    assert!(forged.is_empty(), "{name}: {} altered objects accepted, first: {}", forged.len(), forged[0]);
    eprintln!("{name}: {} mutated, {parsed} still parsed, 0 altered accepted", iters());
}

#[test]
fn altered_signed_objects_are_never_accepted() {
    let (f, s) = phone();
    let reg = s.registry().clone();
    let t = demo::T0 + 120;

    signed_target("registry", 3, &f.registry, |v: &SignedRegistry| v.verify(&f.root.public(), t, None).is_ok());

    let mut harbor =
        BeaconPublisher::new(HARBOR, KeyPair::from_secret_hex(&f.harbor_key.secret_hex_dev_only()).unwrap());
    harbor.record(&MEMBER, Channel::Call, "+1 800 555 0142", t);
    harbor.record(&[1; 32], Channel::Sms, "+1 800 555 0142", t);
    let beacon = harbor.publish(t);
    signed_target("beacon", 4, &beacon, |v: &SignedBeacon| v.verify(&reg).is_ok());

    let pass = SenderPass::issue(&f.harbor_key, HARBOR, &RecipientBinding::Enrolled(&MEMBER), "email", t);
    signed_target("sender pass", 5, &pass, |v: &SenderPass| {
        v.verify(&reg, &[RecipientBinding::Enrolled(&MEMBER)], "email", t, &mut HashSet::new()).is_ok()
    });

    let emergency = KeyPair::generate();
    let mut body = f.registry.body.clone();
    body.serial += 1;
    body.institutions.iter_mut().find(|i| i.id == HARBOR).unwrap().emergency_keys = vec![emergency.public.clone()];
    let with_emergency = SignedRegistry::sign(&f.root, body).verify(&f.root.public(), t, None).unwrap();
    let stop = SignedStop::sign(&emergency, HARBOR, std::slice::from_ref(&f.harbor_key.public.id), t);
    signed_target("stop notice", 6, &stop, |v: &SignedStop| v.verify(&with_emergency).is_ok());

    let adv = SignedAdvisories::sign(
        &f.advisory_key,
        5,
        t,
        vec![Advisory {
            scope: format!("institution:{HARBOR}"),
            reason: "Harbor Financial reported a data breach".into(),
            source: "https://example.org/notice".into(),
            from: t,
            until: t + 30 * 86_400,
        }],
    );
    signed_target("advisories", 7, &adv, |v: &SignedAdvisories| v.verify(&reg, t, None).is_ok());
}

#[test]
fn links_codes_and_alert_kinds_parse_safely() {
    let (_f, s) = phone();
    let enroll = sentinel_core::beacon::enrollment_uri(HARBOR, &MEMBER);
    let pairing = GuardianInbox::generate().pairing_uri();
    let mut r = rng(8);
    for i in 0..iters() {
        let u = String::from_utf8_lossy(&mutate(&mut r, enroll.as_bytes())).into_owned();
        if let Some((inst, secret)) = parse_enrollment_uri(&u) {
            assert!(!inst.is_empty() && secret.len() == 32);
        }
        let p = String::from_utf8_lossy(&mutate(&mut r, pairing.as_bytes())).into_owned();
        let _ = GuardianLink::from_uri(&p);
        let code = String::from_utf8_lossy(&mutate(&mut r, b"123 456")).into_owned();
        let _ = s.check_safe_code(HARBOR, &code, demo::T0 + i as u64);
        let kind = String::from_utf8_lossy(&mutate(&mut r, b"think-scammed")).into_owned();
        let _ = sentinel_core::ask::AskKind::parse(&kind);
    }
}
