//! Federated registry on the device (docs/spec/verified-contact.md section 9): the engine
//! starts on a bundle, accepts a newer one only if it extends the log it saw, refuses forged,
//! unlogged and rolled-back releases, keeps the checkpoint across a restart, and refuses
//! single-root updates once federated.

use sentinel_core::{demo, Mode, Sentinel};
use sentinel_trust::hybrid::HybridKeyPair;
use sentinel_trust::registry::SignedRegistry;
use sentinel_trust::sig::KeyPair;
use sentinel_trust::transparency::{Bundle, FederationPolicy, Log, QuorumRelease, Witness};
use sentinel_trust::Reason;

#[global_allocator]
static A: sentinel_erasure::DomainAllocator = sentinel_erasure::DomainAllocator;

struct Operators {
    f: demo::Fixture,
    signers: Vec<HybridKeyPair>,
    log_key: KeyPair,
    witnesses: Vec<Witness>,
    policy: FederationPolicy,
    releases: Vec<QuorumRelease>,
}

const ORIGIN: &str = "registry.sentinel.example/log";

fn operators() -> Operators {
    let f = demo::fixture(demo::T0);
    let signers: Vec<HybridKeyPair> = (0..3).map(|_| HybridKeyPair::generate()).collect();
    let log_key = KeyPair::generate();
    let witnesses: Vec<Witness> = (0..3)
        .map(|_| Witness { key: KeyPair::generate(), log: log_key.public.clone(), origin: ORIGIN.into(), last: None })
        .collect();
    let policy = FederationPolicy {
        signers: signers.iter().map(|s| s.public()).collect(),
        threshold: 2,
        log: log_key.public.clone(),
        origin: ORIGIN.into(),
        witnesses: witnesses.iter().map(|w| w.key.public.clone()).collect(),
        witness_threshold: 2,
    };
    Operators { f, signers, log_key, witnesses, policy, releases: vec![] }
}

impl Operators {
    /// Two signers sign serial `serial`; the log appends it; two witnesses cosign.
    fn publish(&mut self, serial: u64, at: u64) -> Bundle {
        let mut body = self.f.registry.body.clone();
        body.serial = serial;
        let mut r = QuorumRelease::new(body);
        r.add_signature(&self.signers[0]);
        r.add_signature(&self.signers[2]);
        self.releases.push(r.clone());
        let l = Log::from_releases(
            KeyPair::from_secret_hex(&self.log_key.secret_hex_dev_only()).unwrap(),
            ORIGIN,
            &self.releases,
        );
        let mut cp = l.checkpoint(at);
        for w in self.witnesses.iter_mut().take(2) {
            let proof = w.last.as_ref().map(|c| l.consistency(c.size)).unwrap_or_default();
            cp.cosigs.push(w.cosign(&cp, &proof).unwrap());
        }
        l.bundle(&r, l.size() - 1, cp)
    }
}

#[test]
fn a_device_follows_one_witnessed_history_across_updates_and_restarts() {
    let mut ops = operators();
    let t = demo::T0;
    let b1 = ops.publish(2, t);
    let mut s =
        Sentinel::resume_federated(ops.f.root.public(), ops.policy.clone(), &b1, None, t, Mode::Balanced).unwrap();
    assert_eq!((s.registry().serial(), s.log_size()), (2, Some(1)));

    // a second release, then a third: each extends the log the device saw
    let b2 = ops.publish(3, t + 60);
    let b3 = ops.publish(4, t + 120);
    s.update_registry_federated(&b3, t + 130).unwrap();
    assert_eq!((s.registry().serial(), s.log_size()), (4, Some(3)));
    // going back to an older bundle is refused
    assert_eq!(s.update_registry_federated(&b2, t + 140).unwrap_err(), Reason::Stale);

    // restart from saved state: the older bundle is refused, the current one accepted
    let saved = s.durable();
    assert_eq!(saved.checkpoint.as_ref().map(|c| c.size), Some(3));
    drop(s);
    assert!(Sentinel::resume_federated(
        ops.f.root.public(),
        ops.policy.clone(),
        &b2,
        Some(&saved),
        t + 150,
        Mode::Balanced
    )
    .is_err());
    let mut s =
        Sentinel::resume_federated(ops.f.root.public(), ops.policy.clone(), &b3, Some(&saved), t + 150, Mode::Balanced)
            .unwrap();
    assert_eq!(s.log_size(), Some(3));

    // once federated, the single root alone cannot change the registry
    let mut body = ops.f.registry.body.clone();
    body.serial = 9;
    assert_eq!(s.update_registry(&SignedRegistry::sign(&ops.f.root, body), t + 160).unwrap_err(), Reason::Quorum);
}

#[test]
fn forged_unlogged_and_forked_bundles_are_refused_offline() {
    let mut ops = operators();
    let t = demo::T0;
    let b1 = ops.publish(2, t);
    let mut s =
        Sentinel::resume_federated(ops.f.root.public(), ops.policy.clone(), &b1, None, t, Mode::Balanced).unwrap();
    let b2 = ops.publish(3, t + 60);

    // forged: a number added to an institution after signing
    let mut forged = b2.clone();
    forged.federated.release.body.institutions[0].numbers.push("+1 555 0100".into());
    assert_eq!(s.update_registry_federated(&forged, t + 70).unwrap_err(), Reason::BadSignature);

    // one signer only
    let mut lone = b2.clone();
    lone.federated.release.sigs.truncate(1);
    assert_eq!(s.update_registry_federated(&lone, t + 70).unwrap_err(), Reason::Quorum);

    // the consistency proofs stripped: the device cannot tell it extends what it saw
    let mut no_proof = b2.clone();
    no_proof.consistency.clear();
    assert_eq!(s.update_registry_federated(&no_proof, t + 70).unwrap_err(), Reason::NotLogged);

    // a fork: the log key holder builds another history of the same length; no witness that
    // cosigned the real one will cosign it, so it carries only its own signature
    let mut body = ops.f.registry.body.clone();
    body.serial = 3;
    body.revoked = vec![ops.f.harbor_key.public.id.clone()];
    let mut evil = QuorumRelease::new(body);
    evil.add_signature(&ops.signers[0]);
    evil.add_signature(&ops.signers[1]);
    let fork = Log::from_releases(
        KeyPair::from_secret_hex(&ops.log_key.secret_hex_dev_only()).unwrap(),
        ORIGIN,
        &[ops.releases[0].clone(), evil.clone()],
    );
    let mut cp = fork.checkpoint(t + 65);
    for w in ops.witnesses.iter_mut() {
        // a witness that saw the real history refuses; one that saw nothing yet cannot know
        let saw_history = w.last.is_some();
        assert!(w.cosign(&cp, &fork.consistency(1)).is_err() || !saw_history);
    }
    cp.cosigs = b2.federated.checkpoint.cosigs.clone(); // copied cosignatures do not verify
    let forked = fork.bundle(&evil, 1, cp);
    assert_eq!(s.update_registry_federated(&forked, t + 70).unwrap_err(), Reason::NotLogged);

    // the genuine next bundle is accepted (control)
    s.update_registry_federated(&b2, t + 70).unwrap();
    assert_eq!(s.registry().serial(), 3);
}

/// docs/RESILIENCE.md: a federated bundle that has only expired (no newer one could be
/// fetched) still starts the engine offline, and nothing counts as proof until a newer one
/// arrives. A bundle that fails for any other reason stays fatal.
#[test]
fn an_expired_bundle_still_starts_offline_and_proves_nothing() {
    let mut ops = operators();
    let t = demo::T0;
    let b1 = ops.publish(2, t);
    let after = b1.federated.release.body.expires_at + 86_400;
    let s = Sentinel::resume_federated(ops.f.root.public(), ops.policy.clone(), &b1, None, after, Mode::Balanced)
        .expect("an expired bundle still starts the engine");
    assert!(s.registry_expired(after));
    // control: a current bundle is not reported expired
    let fresh =
        Sentinel::resume_federated(ops.f.root.public(), ops.policy.clone(), &b1, None, t, Mode::Balanced).unwrap();
    assert!(!fresh.registry_expired(t));
    // a forged quorum is still refused when expired
    let mut forged = b1.clone();
    forged.federated.release.sigs.truncate(1);
    assert!(Sentinel::resume_federated(ops.f.root.public(), ops.policy.clone(), &forged, None, after, Mode::Balanced)
        .is_err());
}
