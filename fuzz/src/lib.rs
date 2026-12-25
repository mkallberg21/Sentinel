//! Shared fixture for the coverage-guided fuzz targets (docs/ASSURANCE.md).
//!
//! The keys and signed objects every target uses live in `fuzz/fixture.json`, made once by
//! `cargo run --bin fuzz-seeds -- new-fixture fixture.json`, so a stored crash input
//! reproduces in any later run. The keys there are fuzzing-only: no app, service or registry
//! release pins or trusts them.
//!
//! This library has no global allocator. Each target binary installs
//! `sentinel_erasure::DomainAllocator` itself, except `ffi_boundary`, which gets it from
//! `sentinel-ffi` exactly as the apps do.

use sentinel_core::advisory::{Advisory, SignedAdvisories};
use sentinel_core::beacon::{BeaconPublisher, SignedBeacon};
use sentinel_core::guardian::{Envelope, GuardianInbox, GuardianLink};
use sentinel_core::{demo, Channel, Decision, Mode, Sentinel};
use sentinel_trust::hybrid::HybridKeyPair;
use sentinel_trust::pass::{RecipientBinding, SenderPass};
use sentinel_trust::registry::{Registry, RegistryBody, SignedRegistry};
use sentinel_trust::sig::KeyPair;
use sentinel_trust::stop::SignedStop;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::sync::OnceLock;

pub mod targets;

pub const HARBOR: &str = "harbor-financial";
pub const MEMBER: [u8; 32] = [9; 32];
/// The fixed clock every target uses.
pub const NOW: u64 = demo::T0 + 120;
/// Context string bound into the fuzzing range proof.
pub const ZK_CONTEXT: &[u8] = b"sentinel-fuzz/range-proof";
pub const FIXTURE_JSON: &str = include_str!("../fixture.json");

/// Keys and signed objects, all fuzzing-only.
#[derive(Serialize, Deserialize)]
pub struct Fixture {
    pub note: String,
    pub root: String,
    pub harbor: String,
    pub advisory: String,
    pub emergency: String,
    pub ohttp_seed: String,
    pub guardian_inbox: Value,
    pub guardian_link: Value,
    pub registry: SignedRegistry,
    pub beacon: SignedBeacon,
    pub pass: SenderPass,
    pub stop: SignedStop,
    pub advisories: SignedAdvisories,
    pub enroll_link: String,
    pub envelopes: Vec<Envelope>,
    pub proof: sentinel_zk::Proof,
}

fn key(h: &str) -> KeyPair {
    KeyPair::from_secret_hex(h).expect("fixture key")
}

/// The circuit the range-proof target checks: two 16-bit values whose sum is 5 to 19.
pub fn zk_circuit() -> sentinel_zk::Circuit {
    use sentinel_zk::{Circuit, Lin};
    let mut c = Circuit::default();
    let a = c.var("a");
    let b = c.var("b");
    c.range("a<2^16", Lin::var(a), 16);
    c.range("b<2^16", Lin::var(b), 16);
    c.range("a+b>=5", Lin::new(vec![(a, 1), (b, 1)], -5), 32);
    c.range("a+b<=19", Lin::new(vec![(a, -1), (b, -1)], 19), 32);
    c
}

impl Fixture {
    /// New keys and freshly signed objects. Run once; commit the result.
    pub fn generate() -> Self {
        let root = HybridKeyPair::generate();
        let (harbor, advisory, emergency) = (KeyPair::generate(), KeyPair::generate(), KeyPair::generate());
        let mut institutions = demo::institutions(&harbor);
        for i in institutions.iter_mut().filter(|i| i.id == HARBOR) {
            i.emergency_keys = vec![emergency.public.clone()];
        }
        let body = RegistryBody {
            format: sentinel_trust::registry::FORMAT,
            serial: 1,
            issued_at: NOW - 86_400,
            expires_at: NOW + 30 * 86_400,
            institutions,
            revoked: vec![],
            advisory_keys: vec![advisory.public.clone()],
            min_app_versions: vec![],
            billing_keys: vec![],
            emergency_keys: vec![],
            remote_access: vec![],
        };
        let registry = SignedRegistry::sign(&root, body);
        let mut publisher = BeaconPublisher::new(HARBOR, key(&harbor.secret_hex_dev_only()));
        publisher.record(&MEMBER, Channel::Call, "+1 800 555 0142", NOW);
        publisher.record(&[1; 32], Channel::Sms, "+1 800 555 0142", NOW);
        let beacon = publisher.publish(NOW);
        let pass = SenderPass::issue(&harbor, HARBOR, &RecipientBinding::Enrolled(&MEMBER), "email", NOW);
        let stop = SignedStop::sign(&emergency, HARBOR, std::slice::from_ref(&harbor.public.id), NOW);
        let advisories = SignedAdvisories::sign(
            &advisory,
            5,
            NOW,
            vec![Advisory {
                scope: format!("institution:{HARBOR}"),
                reason: "Harbor Financial reported a data breach".into(),
                source: "https://example.org/notice".into(),
                from: NOW,
                until: NOW + 30 * 86_400,
            }],
        );
        let enroll_link = sentinel_core::beacon::signed_enrollment_uri(HARBOR, &MEMBER, &harbor, NOW);

        let inbox = GuardianInbox::generate();
        let mut link = GuardianLink::from_uri(&inbox.pairing_uri()).expect("own pairing link");
        let inbox_state = serde_json::to_value(&inbox).unwrap();
        let mut envelopes = vec![link.paired(NOW)];
        // a held scam, then the day's summary, which carries a range proof
        let mut s = Sentinel::new(root.public(), &registry, NOW, Mode::Balanced).expect("engine");
        s.enroll(HARBOR, MEMBER).expect("enroll");
        let scam = json!({"channel": "sms", "from": "+1 555 0199",
            "body": "Harbor Financial: your card is locked, pay the fee now at https://harbor-unlock.example/pay"});
        let o = s.receive(serde_json::to_vec(&scam).unwrap(), NOW).expect("scam item");
        envelopes.extend(link.on_item(&o, NOW));
        envelopes.push(link.summary_now(NOW + 86_400));
        let link_state = serde_json::to_value(&link).unwrap();

        let proof = sentinel_zk::prove(&zk_circuit(), &sentinel_zk::Witness { values: vec![7, 3] }, ZK_CONTEXT)
            .expect("witness fits");
        Fixture {
            note: "Fuzzing-only keys and objects (docs/ASSURANCE.md). Trusted by no app, service or registry release."
                .into(),
            root: root.to_dev_string(),
            harbor: harbor.secret_hex_dev_only(),
            advisory: advisory.secret_hex_dev_only(),
            emergency: emergency.secret_hex_dev_only(),
            ohttp_seed: hex::encode(rand::random::<[u8; 32]>()),
            guardian_inbox: inbox_state,
            guardian_link: link_state,
            registry,
            beacon,
            pass,
            stop,
            advisories,
            enroll_link,
            envelopes,
            proof,
        }
    }
}

/// Everything a target needs, built once per process from `fixture.json`.
pub struct World {
    pub fx: Fixture,
    pub root: HybridKeyPair,
    pub harbor: KeyPair,
    pub ohttp_seed: [u8; 32],
    pub registry: Registry,
}

impl World {
    pub fn get() -> &'static World {
        static W: OnceLock<World> = OnceLock::new();
        W.get_or_init(|| {
            let fx: Fixture = serde_json::from_str(FIXTURE_JSON).expect("fixture.json");
            let root = HybridKeyPair::from_dev_string(&fx.root).expect("root");
            let harbor = key(&fx.harbor);
            let registry = fx.registry.verify(&root.public(), NOW, None).expect("fixture registry");
            let ohttp_seed = hex::decode(&fx.ohttp_seed).expect("hex").try_into().expect("32 bytes");
            World { fx, root, harbor, ohttp_seed, registry }
        })
    }

    /// A fresh phone engine, enrolled with Harbor, in balanced mode.
    pub fn engine(&self) -> Sentinel {
        let mut s = Sentinel::new(self.root.public(), &self.fx.registry, NOW, Mode::Balanced).expect("engine");
        s.enroll(HARBOR, MEMBER).expect("enroll");
        s
    }

    pub fn inbox(&self) -> GuardianInbox {
        serde_json::from_value(self.fx.guardian_inbox.clone()).expect("inbox state")
    }
}

/// After any input the engine must still protect. The receipt the input produced must be
/// signed and read back clean (a residue would poison the gate for later items), and every
/// `CONTROL_EVERY` inputs, and after any refusal, an ordinary family text must still be
/// delivered. A hostile item that disables protection is a finding, so this panics.
pub fn still_protects(s: &mut Sentinel, refused: bool) {
    if let Some(r) = s.receipts().last() {
        assert!(r.verify(), "receipt signature does not verify");
        assert!(r.report.verified && r.report.residue_bytes == 0, "erasure not verified: {:?}", r.report);
    }
    let n = COUNT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    if refused || n % CONTROL_EVERY == 0 {
        let control = json!({"channel": "sms", "from": "+1 555 0178", "body": "Practice moved to 6, bring water"});
        let o = s.receive(serde_json::to_vec(&control).unwrap(), NOW + 1).expect("control item refused");
        assert_eq!(o.decision, Decision::Deliver, "control item misjudged");
    }
}

static COUNT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
const CONTROL_EVERY: u64 = 64;
/// A fresh engine every this many inputs, so state (chains, receipts) stays small.
const ENGINE_LIFE: u64 = 512;

/// Run `f` on the process's engine. Creating an engine verifies the registry (ML-DSA and
/// P-256) and sets up locked memory, which dominated the run time when done per input, so
/// one engine serves `ENGINE_LIFE` inputs. A stored crash replays on a fresh engine; if it
/// depended on earlier inputs, triage reports it as not reproduced.
pub fn with_engine(f: impl FnOnce(&mut Sentinel)) {
    use std::sync::Mutex;
    static E: Mutex<Option<(Sentinel, u64)>> = Mutex::new(None);
    let mut g = E.lock().unwrap_or_else(|e| e.into_inner());
    if g.as_ref().map(|(_, n)| *n >= ENGINE_LIFE).unwrap_or(true) {
        *g = None;
        *g = Some((World::get().engine(), 0));
    }
    let (s, n) = g.as_mut().expect("engine");
    *n += 1;
    f(s);
}

/// The signed content of a `{body|stop, sig}` object, without its signature.
pub fn signed_part<T: Serialize>(v: &T) -> String {
    let mut j = serde_json::to_value(v).expect("serializable");
    if let Some(o) = j.as_object_mut() {
        o.remove("sig");
    }
    sentinel_trust::canon(&j)
}

/// Accepting a signed object whose signed content differs from what the signer signed is
/// a forgery, so this panics.
pub fn assert_unforged<T: Serialize>(what: &str, accepted: &T, original: &T) {
    assert_eq!(signed_part(accepted), signed_part(original), "{what}: altered content accepted");
}

/// Input split helper: the first byte picks a case, the rest is the payload.
pub fn split(data: &[u8]) -> Option<(u8, &[u8])> {
    data.split_first().map(|(a, b)| (*a, b))
}

/// Split at the first zero byte into two strings.
pub fn two(data: &[u8]) -> (String, String) {
    match data.iter().position(|&b| b == 0) {
        Some(i) => (text(&data[..i]), text(&data[i + 1..])),
        None => (text(data), String::new()),
    }
}

pub fn text(data: &[u8]) -> String {
    String::from_utf8_lossy(data).into_owned()
}
