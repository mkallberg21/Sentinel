//! Known-answer vectors for docs/FORMATS.md.
//!
//! Each signed object is built here from the written specification (message prefixes,
//! canonical JSON, HMAC labels) rather than through the library's own signing helpers, and the
//! library must accept it. The outputs are compared with `testdata/format-vectors.json`, so a
//! second implementation (Kotlin, Swift, an institution's own tooling) can check itself
//! against the same file. ECDSA P-256 signatures are deterministic (RFC 6979) and compared
//! byte for byte; ML-DSA signatures are randomized, so the stored one is checked by verifying it.
//!
//! Regenerate after an intended format change: `SENTINEL_WRITE_VECTORS=1 cargo test -p
//! sentinel-core --test format_vectors`, then bump the format number of the changed object.

#[global_allocator]
static A: sentinel_erasure::DomainAllocator = sentinel_erasure::DomainAllocator;

use sentinel_core::beacon::{self, BeaconBody, BeaconResult, SignedBeacon};
use sentinel_core::engine::SignedReceipt;
use sentinel_core::Channel;
use sentinel_erasure::arena::LockStatus;
use sentinel_erasure::gate::Step;
use sentinel_erasure::ErasureReport;
use sentinel_trust::hybrid::{self, HybridKeyPair, HybridSig};
use sentinel_trust::pass::{self, PassBody, RecipientBinding, SenderPass};
use sentinel_trust::pq::{self, PqSig};
use sentinel_trust::registry::{Institution, InstitutionKind, RegistryBody, SafeRoute, SignedRegistry};
use sentinel_trust::sig::{self, KeyPair};
use sentinel_trust::{canon, h256};
use serde_json::{json, Value};
use std::collections::HashSet;

const ROOT_EC: &str = "0101010101010101010101010101010101010101010101010101010101010101";
const ROOT_PQ_SEED: &str = "0202020202020202020202020202020202020202020202020202020202020202";
const INSTITUTION_KEY: &str = "0303030303030303030303030303030303030303030303030303030303030303";
const DEVICE_KEY: &str = "0505050505050505050505050505050505050505050505050505050505050505";
const PAIRWISE_SECRET: [u8; 32] = [4u8; 32];
const NOW: u64 = 1_765_000_000;
const ORIGIN: &str = "+1 (800) 555-0142";
const PASS_NONCE: &str = "00112233445566778899aabbccddeeff";

fn path() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("testdata/format-vectors.json")
}

fn registry_body(inst: &KeyPair) -> RegistryBody {
    RegistryBody {
        format: 1,
        serial: 7,
        issued_at: NOW - 86_400,
        expires_at: NOW + 30 * 86_400,
        institutions: vec![Institution {
            id: "harbor-financial".into(),
            name: "Harbor Financial".into(),
            aliases: vec!["Harbor".into(), "HFCU".into()],
            kind: InstitutionKind::CreditUnion,
            numbers: vec!["+18005550142".into()],
            short_codes: vec!["42742".into()],
            domains: vec!["harborfinancial.example".into()],
            safe_route: SafeRoute { phone: "+18005550142".into(), url: "https://harborfinancial.example".into() },
            keys: vec![inst.public.clone()],
            beacon_url: Some("https://beacon.harborfinancial.example/v1/beacon".into()),
            emergency_keys: vec![],
            agents: vec![],
        }],
        revoked: vec![],
        advisory_keys: vec![],
        min_app_versions: vec![],
        billing_keys: vec![],
        emergency_keys: vec![],
        remote_access: vec![],
    }
}

#[test]
fn format_vectors() {
    let root = HybridKeyPair::from_dev_string(&format!("{ROOT_EC}:{ROOT_PQ_SEED}")).unwrap();
    let inst = KeyPair::from_secret_hex(INSTITUTION_KEY).unwrap();
    let device = KeyPair::from_secret_hex(DEVICE_KEY).unwrap();
    let stored: Option<Value> = std::fs::read_to_string(path()).ok().map(|s| serde_json::from_str(&s).unwrap());

    // 1. canonical JSON: keys sorted at every level, no whitespace
    let canon_in = json!({"b": 1, "a": {"d": [true, null], "c": "x"}, "aa": 2.5});
    let canon_out = canon(&canon_in);
    assert_eq!(canon_out, r#"{"a":{"c":"x","d":[true,null]},"aa":2.5,"b":1}"#);

    // 2. key identifiers: SHA-256 of the compressed SEC1 point
    let sec1 = hex::decode(&inst.public.sec1).unwrap();
    assert_eq!(sec1.len(), 33);
    assert_eq!(inst.public.id, h256(&sec1));

    // 3. registry: hybrid signature, both halves over the canonical body
    let body = registry_body(&inst);
    let body_canon = canon(&body);
    let ec_msg = format!("sentinel-registry/v1|{body_canon}");
    let pq_msg = format!("sentinel-pq-registry/v1|{}|{body_canon}", root.ec.public.id);
    let ec_sig = root.ec.sign(&ec_msg);
    // the PQ half is randomized: reuse the stored one when present, so the file is stable
    let pq_sig: PqSig = stored
        .as_ref()
        .map(|s| serde_json::from_value(s["registry"]["sig"]["pq"].clone()).unwrap())
        .unwrap_or_else(|| root.pq.sign(&pq_msg));
    assert!(pq::verify(&pq_sig, &pq_msg), "the ML-DSA half verifies over the specified message");
    let signed = SignedRegistry { body: body.clone(), sig: HybridSig { ec: ec_sig.clone(), pq: pq_sig } };
    let reg = signed.verify(&root.public(), NOW, Some(7)).expect("a registry built from the spec verifies");
    assert!(hybrid::verify(&root.public(), "registry", &body_canon, &signed.sig));

    // 4. Sender Pass: P-256 over "sentinel-pass/v1|" + canonical body
    let commit_enrolled = pass::recipient_commitment("harbor-financial", &RecipientBinding::Enrolled(&PAIRWISE_SECRET));
    let commit_address =
        pass::recipient_commitment("harbor-financial", &RecipientBinding::Address(" Pat@Example.COM "));
    let pass_body = PassBody {
        format: 1,
        institution: "harbor-financial".into(),
        key_id: inst.public.id.clone(),
        epoch: pass::epoch_of(NOW),
        recipient: commit_enrolled.clone(),
        channel: "email".into(),
        nonce: PASS_NONCE.into(),
        agent: None,
    };
    let pass_msg = format!("sentinel-pass/v1|{}", canon(&pass_body));
    let pass_sig = inst.sign(&pass_msg);
    let p = SenderPass { body: pass_body.clone(), sig: pass_sig.clone() };
    let me = [RecipientBinding::Enrolled(&PAIRWISE_SECRET)];
    assert_eq!(
        p.verify(&reg, &me, "email", NOW + 60, &mut HashSet::new()),
        Ok(()),
        "a pass built from the spec verifies"
    );

    // 5. contact beacon: token, then P-256 over "sentinel-beacon/v1|" + canonical body
    let minute = beacon::minute(NOW);
    let token = beacon::token(&PAIRWISE_SECRET, minute, Channel::Call, ORIGIN);
    let other = beacon::token(&[9u8; 32], minute, Channel::Call, ORIGIN);
    let mut fps = [token, other];
    fps.sort_unstable();
    let beacon_body = BeaconBody {
        format: 1,
        institution: "harbor-financial".into(),
        key_id: inst.public.id.clone(),
        from_minute: minute - beacon::LOOKBACK_MINUTES,
        to_minute: minute,
        fingerprints: fps.iter().map(|f| format!("{f:08x}")).collect(),
    };
    let beacon_msg = format!("sentinel-beacon/v1|{}", canon(&beacon_body));
    let beacon_sig = inst.sign(&beacon_msg);
    let b = SignedBeacon { body: beacon_body.clone(), sig: beacon_sig.clone() }.verify(&reg).expect("beacon verifies");
    assert_eq!(b.check(&PAIRWISE_SECRET, Channel::Call, "+18005550142", NOW + 30), BeaconResult::Confirmed);
    assert_eq!(b.check(&[8u8; 32], Channel::Call, "+18005550142", NOW + 30), BeaconResult::NotConfirmed);

    // 6. enrollment link
    let uri = beacon::enrollment_uri("harbor-financial", &PAIRWISE_SECRET);
    assert_eq!(beacon::parse_enrollment_uri(&uri), Some(("harbor-financial".into(), PAIRWISE_SECRET)));

    // 7. erasure receipt: P-256 by the device key over "sentinel-erasure-receipt/v1|" + canonical report
    let report = ErasureReport {
        format: 1,
        seq: 1,
        measurement: "0".repeat(64),
        fault_injection_build: false,
        arch: "x86_64".into(),
        lock: LockStatus {
            locked_in_ram: true,
            excluded_from_dumps: true,
            process_not_dumpable: true,
            detail: "vector".into(),
        },
        arena_bytes: 4_194_304,
        high_water: 6_144,
        allocations: 12,
        overflow: 0,
        steps: vec![Step { step: 612, name: "zero".into(), detail: "6144 B".into() }],
        residue_bytes: 0,
        register_residue: 0,
        verified: true,
        micros: 250,
        pre_erasure_nonzero: None,
    };
    let receipt_msg = format!("sentinel-erasure-receipt/v1|{}", canon(&report));
    let receipt_sig = device.sign(&receipt_msg);
    let receipt = SignedReceipt { report: report.clone(), device_key: device.public.clone(), sig: receipt_sig.clone() };
    assert!(receipt.verify(), "a receipt built from the spec verifies");
    assert!(!serde_json::to_string(&report).unwrap().contains("pre_erasure_nonzero"), "absent field is not written");

    // every signature checks under its own key only, and objects do not cross over
    assert!(!sig::verify(&inst.public, &beacon_msg, &pass_sig));
    assert!(!sig::verify(&inst.public, format!("sentinel-beacon/v1|{}", canon(&pass_body)), &pass_sig));

    let out = json!({
        "about": "Known-answer vectors for docs/FORMATS.md. Generated by crates/sentinel-core/tests/format_vectors.rs. Development keys only: never use these secrets anywhere else.",
        "keys": {
            "root_ec_secret": ROOT_EC, "root_pq_seed": ROOT_PQ_SEED, "root": root.public(),
            "institution_secret": INSTITUTION_KEY, "institution": inst.public,
            "device_secret": DEVICE_KEY, "device": device.public,
        },
        "canonical_json": {"input": canon_in, "output": canon_out},
        "registry": {"body": body, "canonical_body": body_canon, "ec_message": ec_msg, "pq_message": pq_msg,
                     "pq_context": "sentinel-pq-sig/v1", "sig": signed.sig, "now": NOW, "last_serial": 7},
        "recipient": {
            "pairwise_secret": hex::encode(PAIRWISE_SECRET),
            "enrolled_commitment": commit_enrolled,
            "address_input": " Pat@Example.COM ",
            "address_commitment": commit_address,
        },
        "pass": {"body": pass_body, "message": pass_msg, "sig": pass_sig, "verify_at": NOW + 60},
        "beacon": {"minute": minute, "channel": "call", "origin": ORIGIN, "normalized_origin": "18005550142",
                   "token": format!("{token:08x}"), "body": beacon_body, "message": beacon_msg, "sig": beacon_sig},
        "enrollment_uri": uri,
        "erasure_receipt": {"report": report, "message": receipt_msg, "sig": receipt_sig},
    });
    if std::env::var("SENTINEL_WRITE_VECTORS").as_deref() == Ok("1") {
        std::fs::write(path(), serde_json::to_string_pretty(&out).unwrap() + "\n").unwrap();
        return;
    }
    let stored = stored.expect("testdata/format-vectors.json is missing; generate it with SENTINEL_WRITE_VECTORS=1");
    // compare field by field so a failure names what changed
    for (k, v) in out.as_object().unwrap() {
        assert_eq!(&stored[k], v, "format vector `{k}` changed: an intended change needs a new format number");
    }
    assert_eq!(stored.as_object().unwrap().len(), out.as_object().unwrap().len());
}
