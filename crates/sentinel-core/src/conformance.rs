//! Conformance vectors for the verified-contact formats (docs/spec/conformance.md).
//!
//! A suite is one JSON file: a registry root, a signed registry used as the context for the
//! other cases, and cases. Each case gives a signed object (registry, Sender Pass, contact
//! beacon or emergency stop notice), the device's context (time, highest serial accepted,
//! channel, recipient bindings, nonces already seen) and the expected answer: `ok` or the
//! refusal code (docs/FORMATS.md section 1). Any implementation that reads the file, checks
//! every case and gets the same answers conforms on those rules.
//!
//! The stored suite (`crates/sentinel-core/testdata/conformance.json`) is made once by [`generate`] with fresh
//! keys; signatures are not regenerated on later runs, so the file is a fixed test vector.

use crate::beacon::SignedBeacon;
use crate::demo;
use sentinel_trust::hybrid::{HybridKeyPair, HybridPublic};
use sentinel_trust::pass::{self, RecipientBinding, SenderPass};
use sentinel_trust::registry::{Registry, SignedRegistry};
use sentinel_trust::sig::KeyPair;
use sentinel_trust::stop::SignedStop;
use sentinel_trust::{canon, Reason};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashSet;

pub const FORMAT: u32 = 1;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Suite {
    pub format: u32,
    /// The registry root public key the device pins.
    pub root: HybridPublic,
    /// The registry the pass, beacon and stop cases are checked against (valid at `registry_time`).
    pub registry: SignedRegistry,
    pub registry_time: u64,
    pub cases: Vec<Case>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Kind {
    Registry,
    Pass,
    Beacon,
    Stop,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Case {
    pub id: String,
    /// What the case checks, in words.
    pub what: String,
    pub kind: Kind,
    pub input: Value,
    /// Device time, seconds.
    pub now: u64,
    /// Registry cases: the highest serial the device accepted before.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_serial: Option<u64>,
    /// Pass cases: the channel the message arrived on.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub channel: Option<String>,
    /// Pass cases: the device's enrollment secret with the institution (64 hex).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enrolled: Option<String>,
    /// Pass cases: the address the message was sent to.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address: Option<String>,
    /// Pass cases: nonces this device already accepted.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub seen: Vec<String>,
    /// `ok` or a refusal code.
    pub expect: String,
}

fn code(r: Result<(), Reason>) -> String {
    match r {
        Ok(()) => "ok".into(),
        Err(e) => e.to_string(),
    }
}

/// This implementation's answer for one case.
pub fn answer(s: &Suite, c: &Case) -> String {
    let context = || s.registry.verify(&s.root, s.registry_time, None);
    let parse_err = || "malformed".to_string();
    match c.kind {
        Kind::Registry => match serde_json::from_value::<SignedRegistry>(c.input.clone()) {
            Ok(r) => code(r.verify(&s.root, c.now, c.last_serial).map(|_| ())),
            Err(_) => parse_err(),
        },
        Kind::Pass => {
            let Ok(reg) = context() else { return "context-registry-refused".into() };
            let Ok(p) = serde_json::from_value::<SenderPass>(c.input.clone()) else { return parse_err() };
            let secret = c.enrolled.as_deref().and_then(|h| hex::decode(h).ok());
            let mut bindings = vec![];
            if let Some(k) = &secret {
                bindings.push(RecipientBinding::Enrolled(k));
            }
            if let Some(a) = &c.address {
                bindings.push(RecipientBinding::Address(a));
            }
            let mut seen: HashSet<String> = c.seen.iter().cloned().collect();
            code(p.verify(&reg, &bindings, c.channel.as_deref().unwrap_or(""), c.now, &mut seen))
        }
        Kind::Beacon => {
            let Ok(reg) = context() else { return "context-registry-refused".into() };
            match serde_json::from_value::<SignedBeacon>(c.input.clone()) {
                Ok(b) => code(b.verify(&reg).map(|_| ())),
                Err(_) => parse_err(),
            }
        }
        Kind::Stop => {
            let Ok(reg) = context() else { return "context-registry-refused".into() };
            match serde_json::from_value::<SignedStop>(c.input.clone()) {
                Ok(st) => code(st.verify(&reg).map(|_| ())),
                Err(_) => parse_err(),
            }
        }
    }
}

/// Every case whose answer differs from the expected one: (id, expected, got).
pub fn mismatches(s: &Suite) -> Vec<(String, String, String)> {
    s.cases
        .iter()
        .filter_map(|c| {
            let got = answer(s, c);
            (got != c.expect).then(|| (c.id.clone(), c.expect.clone(), got))
        })
        .collect()
}

fn signed(key: &KeyPair, label: &str, body: &Value) -> String {
    key.sign(format!("sentinel-{label}/v1|{}", canon(body)))
}

/// Make a new suite with fresh keys. Run once; the result is stored as a fixed vector.
pub fn generate() -> Suite {
    let t = demo::T0;
    let root = HybridKeyPair::generate();
    let harbor = KeyPair::generate();
    let old = KeyPair::generate(); // listed for Harbor and revoked
    let emergency = KeyPair::generate();
    let rogue = KeyPair::generate();
    let mut body = demo::fixture(t).registry.body.clone();
    body.serial = 7;
    body.institutions = demo::institutions(&harbor);
    {
        let h = body.institutions.iter_mut().find(|i| i.id == "harbor-financial").unwrap();
        h.keys.push(old.public.clone());
        h.emergency_keys = vec![emergency.public.clone()];
    }
    body.revoked = vec![old.public.id.clone()];
    let base = SignedRegistry::sign(&root, body.clone());
    let mut cases = vec![];
    let mut case = |id: &str, what: &str, kind: Kind, input: Value, now: u64, expect: &str| {
        cases.push(Case {
            id: id.into(),
            what: what.into(),
            kind,
            input,
            now,
            last_serial: None,
            channel: None,
            enrolled: None,
            address: None,
            seen: vec![],
            expect: expect.into(),
        });
        cases.len() - 1
    };
    fn v<T: Serialize>(x: &T) -> Value {
        serde_json::to_value(x).expect("serializable")
    }

    // ---- registry
    case("registry-ok", "a valid release", Kind::Registry, v(&base), t, "ok");
    let mut edited = base.clone();
    edited.body.institutions[0].numbers.push("+1 555 0100".into());
    case("registry-edited", "a number added after signing", Kind::Registry, v(&edited), t, "bad-signature");
    let other = SignedRegistry::sign(&HybridKeyPair::generate(), body.clone());
    case(
        "registry-other-root",
        "signed by a root the device does not pin",
        Kind::Registry,
        v(&other),
        t,
        "bad-signature",
    );
    let rollback =
        case("registry-rollback", "a serial lower than one already accepted", Kind::Registry, v(&base), t, "stale");
    case("registry-expired", "at its expiry time", Kind::Registry, v(&base), body.expires_at, "expired");
    case("registry-early", "before its issue time", Kind::Registry, v(&base), body.issued_at - 1, "not-yet-valid");
    let mut b2 = body.clone();
    b2.format = 2;
    case(
        "registry-format",
        "an unknown format number",
        Kind::Registry,
        v(&SignedRegistry::sign(&root, b2)),
        t,
        "malformed",
    );
    let mut dup = body.clone();
    let first = dup.institutions[0].clone();
    dup.institutions.push(first);
    case(
        "registry-duplicate",
        "two institutions with one id",
        Kind::Registry,
        v(&SignedRegistry::sign(&root, dup)),
        t,
        "malformed",
    );

    // ---- Sender Pass (checked against the base registry)
    let me = [0x5au8; 32];
    let ok_pass = SenderPass::issue(&harbor, "harbor-financial", &RecipientBinding::Enrolled(&me), "email", t);
    let pass_case = |cases: &mut Vec<Case>, id: &str, what: &str, p: &SenderPass, now: u64, ch: &str, expect: &str| {
        cases.push(Case {
            id: id.into(),
            what: what.into(),
            kind: Kind::Pass,
            input: serde_json::to_value(p).unwrap(),
            now,
            last_serial: None,
            channel: Some(ch.into()),
            enrolled: Some(hex::encode(me)),
            address: Some("pat@example.com".into()),
            seen: vec![],
            expect: expect.into(),
        });
    };
    let resign = |mut p: SenderPass, k: &KeyPair| {
        p.sig = signed(k, "pass", &serde_json::to_value(&p.body).unwrap());
        p
    };
    pass_case(&mut cases, "pass-ok", "a pass for this member, channel and time", &ok_pass, t + 5, "email", "ok");
    pass_case(
        &mut cases,
        "pass-replayed",
        "a nonce this device already accepted",
        &ok_pass,
        t + 5,
        "email",
        "replayed",
    );
    pass_case(&mut cases, "pass-expired", "three epochs later", &ok_pass, t + 3 * pass::EPOCH_SECS, "email", "expired");
    pass_case(
        &mut cases,
        "pass-early",
        "an epoch ahead of the device",
        &ok_pass,
        t - 2 * pass::EPOCH_SECS,
        "email",
        "not-yet-valid",
    );
    pass_case(&mut cases, "pass-channel", "an email pass on a text", &ok_pass, t + 5, "sms", "wrong-recipient");
    let other_member =
        SenderPass::issue(&harbor, "harbor-financial", &RecipientBinding::Enrolled(&[1u8; 32]), "email", t);
    pass_case(
        &mut cases,
        "pass-other-member",
        "made for another member",
        &other_member,
        t + 5,
        "email",
        "wrong-recipient",
    );
    let by_address =
        SenderPass::issue(&harbor, "harbor-financial", &RecipientBinding::Address(" Pat@Example.COM "), "email", t);
    pass_case(
        &mut cases,
        "pass-address",
        "bound to this member's address (case and spaces ignored)",
        &by_address,
        t + 5,
        "email",
        "ok",
    );
    let rogue_pass = SenderPass::issue(&rogue, "harbor-financial", &RecipientBinding::Enrolled(&me), "email", t);
    pass_case(
        &mut cases,
        "pass-unknown-key",
        "signed by a key the registry does not list",
        &rogue_pass,
        t + 5,
        "email",
        "unknown-signer",
    );
    let old_pass = SenderPass::issue(&old, "harbor-financial", &RecipientBinding::Enrolled(&me), "email", t);
    pass_case(&mut cases, "pass-revoked", "signed by a revoked key", &old_pass, t + 5, "email", "revoked-key");
    let mut edited_pass = ok_pass.clone();
    edited_pass.body.epoch += 1;
    pass_case(
        &mut cases,
        "pass-edited",
        "its epoch changed after signing",
        &edited_pass,
        t + 5,
        "email",
        "bad-signature",
    );
    let mut bad_nonce = ok_pass.clone();
    bad_nonce.body.nonce = bad_nonce.body.nonce.to_uppercase();
    let bad_nonce = resign(bad_nonce, &harbor);
    pass_case(
        &mut cases,
        "pass-nonce",
        "an upper-case nonce (one value, two encodings)",
        &bad_nonce,
        t + 5,
        "email",
        "malformed",
    );
    let mut elsewhere = ok_pass.clone();
    elsewhere.body.institution = "nobody".into();
    let elsewhere = resign(elsewhere, &harbor);
    pass_case(
        &mut cases,
        "pass-institution",
        "names an institution not in the registry",
        &elsewhere,
        t + 5,
        "email",
        "unknown-institution",
    );
    let replay_ix = cases.iter().position(|c| c.id == "pass-replayed").unwrap();
    cases[replay_ix].seen = vec![ok_pass.body.nonce.clone()];

    // ---- contact beacon
    let mut pubr = crate::beacon::BeaconPublisher::new(
        "harbor-financial",
        KeyPair::from_secret_hex(&harbor.secret_hex_dev_only()).unwrap(),
    );
    pubr.record(&me, crate::Channel::Call, "+1 800 555 0142", t);
    pubr.record(&[2u8; 32], crate::Channel::Call, "+1 800 555 0142", t);
    let beacon = serde_json::to_value(pubr.publish(t)).unwrap();
    let beacon_case = |cases: &mut Vec<Case>, id: &str, what: &str, input: Value, expect: &str| {
        cases.push(Case {
            id: id.into(),
            what: what.into(),
            kind: Kind::Beacon,
            input,
            now: t,
            last_serial: None,
            channel: None,
            enrolled: None,
            address: None,
            seen: vec![],
            expect: expect.into(),
        });
    };
    let resign_beacon = |mut b: Value, k: &KeyPair| {
        b["body"]["key_id"] = json!(k.public.id);
        b["sig"] = json!(signed(k, "beacon", &b["body"]));
        b
    };
    beacon_case(&mut cases, "beacon-ok", "a valid beacon", beacon.clone(), "ok");
    let mut b = beacon.clone();
    let fp = b["body"]["fingerprints"].as_str().unwrap().to_string();
    let flipped = match fp.strip_prefix('0') {
        Some(rest) => format!("1{rest}"),
        None => format!("0{}", &fp[1..]),
    };
    b["body"]["fingerprints"] = json!(flipped);
    beacon_case(&mut cases, "beacon-edited", "a fingerprint changed after signing", b, "bad-signature");
    let mut b = beacon.clone();
    b["body"]["from_minute"] = json!(b["body"]["to_minute"].as_u64().unwrap() - 6);
    beacon_case(
        &mut cases,
        "beacon-window",
        "a window longer than five minutes",
        resign_beacon(b, &harbor),
        "malformed",
    );
    beacon_case(
        &mut cases,
        "beacon-unknown-key",
        "signed by a key the registry does not list",
        resign_beacon(beacon.clone(), &rogue),
        "unknown-signer",
    );
    beacon_case(
        &mut cases,
        "beacon-revoked",
        "signed by a revoked key",
        resign_beacon(beacon.clone(), &old),
        "revoked-key",
    );
    let mut b = beacon.clone();
    let fp = b["body"]["fingerprints"].as_str().unwrap().to_string();
    b["body"]["fingerprints"] = json!(format!("{}{}", &fp[8..16], &fp[0..8]));
    beacon_case(&mut cases, "beacon-order", "fingerprints out of order", resign_beacon(b, &harbor), "malformed");

    // ---- emergency stop
    let stop = SignedStop::sign(&emergency, "harbor-financial", std::slice::from_ref(&harbor.public.id), t);
    let stop_case = |cases: &mut Vec<Case>, id: &str, what: &str, input: Value, expect: &str| {
        cases.push(Case {
            id: id.into(),
            what: what.into(),
            kind: Kind::Stop,
            input,
            now: t,
            last_serial: None,
            channel: None,
            enrolled: None,
            address: None,
            seen: vec![],
            expect: expect.into(),
        });
    };
    stop_case(
        &mut cases,
        "stop-ok",
        "signed by the institution's emergency key",
        serde_json::to_value(&stop).unwrap(),
        "ok",
    );
    let by_beacon_key = SignedStop::sign(&harbor, "harbor-financial", std::slice::from_ref(&harbor.public.id), t);
    stop_case(
        &mut cases,
        "stop-signing-key",
        "signed by a key that also signs beacons",
        serde_json::to_value(&by_beacon_key).unwrap(),
        "unknown-signer",
    );
    let other_inst_key =
        demo::institutions(&rogue).into_iter().find(|i| i.id != "harbor-financial").unwrap().keys[0].id.clone();
    let reach = SignedStop::sign(&emergency, "harbor-financial", &[other_inst_key], t);
    stop_case(
        &mut cases,
        "stop-other-institution",
        "revokes a key that is not this institution's",
        serde_json::to_value(&reach).unwrap(),
        "malformed",
    );
    let mut edited_stop = serde_json::to_value(&stop).unwrap();
    edited_stop["stop"]["issued_at"] = json!(t + 1);
    stop_case(&mut cases, "stop-edited", "changed after signing", edited_stop, "bad-signature");
    let mut empty = serde_json::to_value(&stop).unwrap();
    empty["stop"]["revoke"] = json!([]);
    empty["sig"] = json!(signed(&emergency, "stop", &empty["stop"]));
    stop_case(&mut cases, "stop-empty", "revokes nothing", empty, "malformed");

    cases[rollback].last_serial = Some(body.serial + 1);
    Suite { format: FORMAT, root: root.public(), registry: base, registry_time: t, cases }
}

/// The base registry of a suite, verified (for tools that want it).
pub fn context(s: &Suite) -> Result<Registry, Reason> {
    s.registry.verify(&s.root, s.registry_time, None)
}
