//! The engine with a company directory (workforce edition W2, docs/workforce/PHASE1-PLAN.md):
//! loaded against its pin and the public registry, used on every item, rollback refused, and
//! emergency stops kept across a restart.

use sentinel_core::engine::Decision;
use sentinel_core::workforce::{StaffReason, StaffTier};
use sentinel_core::{demo, Channel, Communication, Mode, Sentinel};
use sentinel_trust::directory::{DirectoryBody, DirectoryPin, Policy, SignedDirectory, SignedDirectoryStop, FORMAT};
use sentinel_trust::hybrid::HybridKeyPair;
use sentinel_trust::sig::KeyPair;
use sentinel_trust::Reason;
use serde_json::json;

#[global_allocator]
static A: sentinel_erasure::DomainAllocator = sentinel_erasure::DomainAllocator;

const T: u64 = demo::T0;

fn item(channel: Channel, from: &str, body: &str, ev: serde_json::Value) -> Communication {
    serde_json::from_value(json!({"channel": channel, "from": from, "body": body, "evidence": ev})).unwrap()
}

fn body(serial: u64, emergency: &KeyPair, help_key: &KeyPair) -> DirectoryBody {
    let route = json!({"phone": "+1 555 0100", "url": "https://intranet.acme.example/help"});
    DirectoryBody {
        format: FORMAT,
        tenant: "acme".into(),
        company: "Acme".into(),
        serial,
        issued_at: T - 3_600,
        expires_at: T + 30 * 86_400,
        entries: serde_json::from_value(json!([
            {"id": "it-help-desk", "name": "IT Help Desk", "aliases": ["IT Service Desk"], "role": "help-desk", "numbers": ["+1 555 0100"],
             "addresses": ["helpdesk@acme.example"], "may_ask": ["remote-access"], "safe_route": route,
             "keys": [help_key.public]},
            {"id": "jane-doe", "name": "Jane Doe", "aliases": ["CFO"], "role": "executive",
             "addresses": ["jane.doe@acme.example"], "may_ask": ["payment"], "safe_route": route},
            {"id": "northwind", "name": "Northwind Supplies", "aliases": ["Northwind"], "role": "vendor", "domains": ["northwind.example"], "safe_route": route}
        ]))
        .unwrap(),
        revoked: vec![],
        emergency_keys: vec![emergency.public.clone()],
        policy: Policy::default(),
    }
}

struct World {
    f: demo::Fixture,
    dk: HybridKeyPair,
    emergency: KeyPair,
    help_key: KeyPair,
}

impl World {
    fn new() -> Self {
        Self {
            f: demo::fixture(T),
            dk: HybridKeyPair::generate(),
            emergency: KeyPair::generate(),
            help_key: KeyPair::generate(),
        }
    }
    fn pin(&self) -> DirectoryPin {
        DirectoryPin { tenant: "acme".into(), key: self.dk.public(), institution: None }
    }
    fn signed(&self, serial: u64) -> SignedDirectory {
        SignedDirectory::sign(&self.dk, body(serial, &self.emergency, &self.help_key))
    }
    fn phone(&self, mode: Mode) -> Sentinel {
        Sentinel::new(self.f.root.public(), &self.f.registry, T, mode).unwrap()
    }
}

fn send(s: &mut Sentinel, c: &Communication) -> sentinel_core::engine::Outcome {
    s.receive(serde_json::to_vec(c).unwrap(), T + 60).unwrap()
}

#[test]
fn directory_contacts_are_checked_on_every_item() {
    let w = World::new();
    let mut s = w.phone(Mode::Balanced);
    // before a directory is loaded nothing changes
    let fake = item(Channel::Sms, "+1 555 0199", "This is the IT Service Desk. Install this tool: AnyDesk", json!({}));
    assert!(send(&mut s, &fake).staff.is_none());
    s.load_directory(&w.signed(1), &w.pin(), T).unwrap();
    assert_eq!(s.directories(), vec![("acme".to_string(), "Acme".to_string(), 1)]);

    // a fake help desk asking to install a remote tool: contradicted, at least a warning,
    // and the real route comes from the directory
    let o = send(&mut s, &fake);
    let sc = o.staff.as_ref().unwrap();
    assert_eq!((sc.tier, sc.reasons.clone()), (StaffTier::Contradicted, vec![StaffReason::NotFromThem]));
    assert_eq!(sc.headline(), "Warning: this is not Acme IT Help Desk");
    assert_eq!(sc.safe_route.phone, "+1 555 0100");
    assert_ne!(o.decision, Decision::Deliver);

    // the real help desk calling with the carrier's full attestation: verified, delivered
    let real = item(Channel::Call, "+1 555 0100", "", json!({"stir": "A"}));
    let o = send(&mut s, &real);
    assert_eq!(o.staff.as_ref().map(|x| x.headline()), Some("Verified: Acme IT Help Desk".to_string()));
    assert_eq!(o.decision, Decision::Deliver);

    // the CFO from her real mailbox, proven: verified
    let cfo = item(
        Channel::Email,
        "jane.doe@acme.example",
        "Please make a payment to the venue",
        json!({"dkim_domain": "acme.example", "dmarc_pass": true}),
    );
    assert_eq!(send(&mut s, &cfo).staff.unwrap().tier, StaffTier::Verified);

    // the vendor's real domain asking to change bank details: never verified, warned
    let bank = item(
        Channel::Email,
        "ar@northwind.example",
        "We changed banks. Please update our bank details for the next invoice.",
        json!({"dkim_domain": "northwind.example", "dmarc_pass": true}),
    );
    let o = send(&mut s, &bank);
    let sc = o.staff.unwrap();
    assert_eq!(sc.tier, StaffTier::NotConfirmed);
    assert!(sc.reasons.contains(&StaffReason::BankDetailChange));
    assert_ne!(o.decision, Decision::Deliver);

    // a friend mentioning Jane: not a warning
    let mention = item(Channel::Sms, "+1 555 0123", "Saw Jane Doe at the conference, she says hi", json!({}));
    let o = send(&mut s, &mention);
    assert_ne!(o.staff.map(|x| x.tier), Some(StaffTier::Contradicted));
    assert_eq!(o.decision, Decision::Deliver);
}

#[test]
fn fortress_holds_a_contradicted_staff_claim() {
    let w = World::new();
    let mut s = w.phone(Mode::Fortress);
    s.load_directory(&w.signed(1), &w.pin(), T).unwrap();
    let gift = item(
        Channel::Email,
        "jane.doe.cfo@freemail.example",
        "Jane Doe here, I need gift cards for a client today",
        json!({}),
    );
    let o = send(&mut s, &gift);
    assert_eq!(o.staff.unwrap().tier, StaffTier::Contradicted);
    assert_eq!(o.decision, Decision::Quarantine);
}

#[test]
fn wrong_pin_rollback_and_stops_across_a_restart() {
    let w = World::new();
    let mut s = w.phone(Mode::Balanced);
    // another company's key, another tenant
    let other = DirectoryPin { key: HybridKeyPair::generate().public(), ..w.pin() };
    assert_eq!(s.load_directory(&w.signed(1), &other, T), Err(Reason::BadSignature));
    let tenant = DirectoryPin { tenant: "globex".into(), ..w.pin() };
    assert!(s.load_directory(&w.signed(1), &tenant, T).is_err());
    assert!(s.directories().is_empty());

    s.load_directory(&w.signed(2), &w.pin(), T).unwrap();
    // an older serial is refused, now and after a restart
    assert!(s.load_directory(&w.signed(1), &w.pin(), T).is_err());
    let stop = SignedDirectoryStop::sign(&w.emergency, "acme", std::slice::from_ref(&w.help_key.public.id), T);
    assert_eq!(s.apply_directory_stop(&stop), Ok(1));
    let saved = s.durable();
    assert_eq!(saved.directory_serials.get("acme"), Some(&2));
    assert_eq!(saved.directory_stopped, vec![w.help_key.public.id.clone()]);
    // a restart: the saved state comes back as JSON, as the apps keep it
    let saved: sentinel_core::engine::Durable = serde_json::from_str(&serde_json::to_string(&saved).unwrap()).unwrap();
    let mut s2 = Sentinel::resume(w.f.root.public(), &w.f.registry, &saved, T, Mode::Balanced).unwrap();
    assert!(s2.load_directory(&w.signed(1), &w.pin(), T).is_err(), "rollback after restart");
    s2.load_directory(&w.signed(2), &w.pin(), T).unwrap();
    // the stopped key stays revoked in the reloaded directory: a second identical stop adds nothing
    assert_eq!(s2.apply_directory_stop(&stop), Ok(0));
    // a stop for a tenant with no directory, or signed by a stranger
    let stranger = SignedDirectoryStop::sign(&KeyPair::generate(), "acme", &["ab".repeat(32)], T);
    assert_eq!(s2.apply_directory_stop(&stranger), Err(Reason::UnknownSigner));
    let nobody = SignedDirectoryStop::sign(&w.emergency, "globex", &["ab".repeat(32)], T);
    assert_eq!(s2.apply_directory_stop(&nobody), Err(Reason::UnknownInstitution));
}

#[test]
fn older_saved_state_without_directories_still_loads() {
    let w = World::new();
    let s = w.phone(Mode::Balanced);
    let mut v = serde_json::to_value(s.durable()).unwrap();
    v.as_object_mut().unwrap().remove("directory_serials");
    v.as_object_mut().unwrap().remove("directory_stopped");
    let saved: sentinel_core::engine::Durable = serde_json::from_value(v).unwrap();
    assert!(saved.directory_serials.is_empty());
    assert!(Sentinel::resume(w.f.root.public(), &w.f.registry, &saved, T, Mode::Balanced).is_ok());
}

#[test]
fn a_contradicted_item_raises_the_staff_risk_and_a_restart_keeps_it() {
    use sentinel_core::staff_risk::Event;
    use sentinel_trust::devicekey::{RiskCategory, RiskLevel};
    let w = World::new();
    let mut s = w.phone(Mode::Balanced);
    // without a company directory, a consumer phone keeps no staff risk at all
    let fake = item(Channel::Sms, "+1 555 0199", "This is the IT Service Desk. Install this tool: AnyDesk", json!({}));
    send(&mut s, &fake);
    assert_eq!(s.staff_risk().current(T + 60).0, RiskLevel::None);
    s.load_directory(&w.signed(1), &w.pin(), T).unwrap();
    send(&mut s, &fake);
    assert_eq!(s.staff_risk().current(T + 61), (RiskLevel::Elevated, RiskCategory::UnverifiedContact));
    // the scam call that follows, with remote access during it: high
    s.staff_risk_event(Event::CallStarted { unverified_directory_role: true, verified: false }, T + 120);
    s.note_remote_access_during_call(T + 130);
    assert_eq!(s.staff_risk().current(T + 131), (RiskLevel::High, RiskCategory::RemoteAccessDuringCall));
    // an app restart does not clear it
    let saved: sentinel_core::engine::Durable =
        serde_json::from_str(&serde_json::to_string(&s.durable()).unwrap()).unwrap();
    let s2 = Sentinel::resume(w.f.root.public(), &w.f.registry, &saved, T, Mode::Balanced).unwrap();
    assert_eq!(s2.staff_risk().current(T + 140).0, RiskLevel::High);
    // and nothing from the message is in the saved state's risk part
    let risk = serde_json::to_string(&saved.staff_risk).unwrap();
    assert!(!risk.contains("0199") && !risk.contains("AnyDesk") && !risk.contains("Service Desk"), "{risk}");
}
