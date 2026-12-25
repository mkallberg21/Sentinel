//! The worked example from the solution design, end to end.

#[global_allocator]
static A: sentinel_erasure::DomainAllocator = sentinel_erasure::DomainAllocator;

#[test]
fn worked_example_and_controls() {
    let checks = sentinel_core::demo::run();
    let failed: Vec<_> = checks.iter().filter(|c| !c.pass).collect();
    for c in &failed {
        eprintln!("FAIL {} {}: expected {} got {}", c.id, c.what, c.expected, c.actual);
    }
    assert!(failed.is_empty(), "{} of {} checks failed", failed.len(), checks.len());
    assert!(checks.len() >= 25);
}

#[test]
fn scam_library_rates() {
    // The main library was used to tune the rules, so these are regression floors, not
    // accuracy claims. The held-out set is reported, not asserted.
    let r = sentinel_core::eval::run(sentinel_core::eval::LIBRARY);
    eprintln!("library: {}", serde_json::to_string(&r).unwrap());
    assert!(r.catch_rate >= 0.95, "catch rate fell to {} (missed {:?})", r.catch_rate, r.missed_ids);
    assert!(r.false_alarm_rate <= 0.05, "false alarms rose to {} ({:?})", r.false_alarm_rate, r.false_alarm_ids);
    let h = sentinel_core::eval::run(sentinel_core::eval::HOLDOUT);
    eprintln!("holdout: {}", serde_json::to_string(&h).unwrap());
    let h2 = sentinel_core::eval::run(sentinel_core::eval::HOLDOUT2);
    eprintln!("holdout2: {}", serde_json::to_string(&h2).unwrap());
}

#[test]
fn inspection_memory_high_water() {
    // how much locked memory one inspection really uses (sizes the phone arena)
    let now = sentinel_core::demo::T0;
    let f = sentinel_core::demo::fixture(now);
    let mut s = sentinel_core::Sentinel::new(f.root.public(), &f.registry, now, sentinel_core::Mode::Balanced).unwrap();
    let mut max = 0u64;
    for line in sentinel_core::eval::LIBRARY.lines().chain(sentinel_core::eval::HOLDOUT.lines()) {
        let v: serde_json::Value = serde_json::from_str(line).unwrap();
        let o = s.receive(serde_json::to_vec(&v["item"]).unwrap(), now).unwrap();
        max = max.max(o.receipt.report.high_water);
    }
    eprintln!("max inspection high water: {max} bytes");
    assert!(max < 4 << 20);
}

#[test]
fn restart_keeps_rollback_and_replay_protection() {
    // F-6: the highest registry serial and the accepted pass nonces survive a restart.
    use sentinel_core::demo;
    use sentinel_core::{Durable, Mode, Sentinel};
    use sentinel_trust::pass::{RecipientBinding, SenderPass};
    use sentinel_trust::registry::{RegistryBody, SignedRegistry};
    use sentinel_trust::Reason;

    let now = demo::T0;
    let f = demo::fixture(now);
    let v2 = SignedRegistry::sign(
        &f.root,
        RegistryBody {
            format: sentinel_trust::registry::FORMAT,
            serial: 2,
            issued_at: now - 60,
            expires_at: now + 30 * 86_400,
            institutions: demo::institutions(&f.harbor_key),
            revoked: vec![],
            advisory_keys: vec![],
            min_app_versions: vec![],
            billing_keys: vec![],
            emergency_keys: vec![],
            remote_access: vec![],
        },
    );
    let mut s = Sentinel::new(f.root.public(), &f.registry, now, Mode::Balanced).unwrap();
    s.update_registry(&v2, now).unwrap();
    let secret = [7u8; 32];
    s.enroll("harbor-financial", secret).unwrap();
    let pass = SenderPass::issue(&f.harbor_key, "harbor-financial", &RecipientBinding::Enrolled(&secret), "email", now);
    let item = serde_json::json!({
        "channel": "email", "from": "notices@harbor-mail.example", "to": "pat@example.com",
        "body": "Harbor Financial: your new card has shipped.", "evidence": {"sender_pass": pass}
    });
    let o = s.receive(serde_json::to_vec(&item).unwrap(), now + 10).unwrap();
    assert_eq!(o.pass_refusal, None, "first use of the pass is accepted");

    // what the app writes to disk, as JSON
    let saved: Durable = serde_json::from_str(&serde_json::to_string(&s.durable()).unwrap()).unwrap();
    assert_eq!(saved.registry_serial, 2);
    assert_eq!(saved.pass_seen.len(), 1);
    drop(s);

    // restart with the older bundled registry: refused
    let err = Sentinel::resume(f.root.public(), &f.registry, &saved, now + 20, Mode::Balanced).err().unwrap();
    assert!(format!("{err:?}").contains("Stale"), "{err:?}");
    // restart with the current registry: the same pass is still refused as a replay
    let mut s = Sentinel::resume(f.root.public(), &v2, &saved, now + 20, Mode::Balanced).unwrap();
    s.enroll("harbor-financial", secret).unwrap();
    let o = s.receive(serde_json::to_vec(&item).unwrap(), now + 30).unwrap();
    assert_eq!(o.pass_refusal, Some(Reason::Replayed));
    // a saved state in an unknown format is refused rather than ignored
    let bad = Durable { format: 99, ..saved.clone() };
    assert!(Sentinel::resume(f.root.public(), &v2, &bad, now, Mode::Balanced).is_err());
    // without saved state (the old behaviour) the replay would have been accepted
    let mut fresh = Sentinel::new(f.root.public(), &v2, now + 20, Mode::Balanced).unwrap();
    fresh.enroll("harbor-financial", secret).unwrap();
    assert_eq!(fresh.receive(serde_json::to_vec(&item).unwrap(), now + 30).unwrap().pass_refusal, None);
}
