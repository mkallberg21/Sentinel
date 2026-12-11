//! The gate, end to end. Integration tests are their own process, so this file installs
//! the domain allocator and runs every case on one shared gate, in order.

use sentinel_erasure::{DomainAllocator, Gate, GateError};

#[global_allocator]
static A: DomainAllocator = DomainAllocator;

#[test]
fn gate_end_to_end() {
    let gate = Gate::create(1 << 20).expect("arena");
    let secret = b"SECRET-ACCOUNT-7731 call 555-0100".to_vec();

    // 1. a normal item: the result leaves, the arena reads back zero
    let mut seen_in_arena = false;
    let s = gate
        .inspect(secret.clone(), |bytes| {
            seen_in_arena = true;
            let text = String::from_utf8_lossy(bytes).to_string();
            let words: Vec<String> = text.split(' ').map(str::to_string).collect();
            words.len() as u64
        })
        .expect("settled");
    assert!(seen_in_arena);
    assert_eq!(s.value, 3);
    assert!(s.report.verified, "{:?}", s.report);
    assert!(s.report.allocations >= 3, "inspection memory came from the arena");
    assert_eq!(s.report.residue_bytes, 0);
    assert_eq!(s.report.steps.iter().map(|x| x.step).collect::<Vec<_>>(), vec![612, 614, 615, 616, 620]);

    // 2. a result that holds heap data survives the erasure (deep copy out)
    let s = gate.inspect(secret.clone(), |b| String::from_utf8_lossy(&b[..6]).to_string()).unwrap();
    assert_eq!(s.value, "SECRET");

    // 4. an item too large for the arena overflows to the ordinary heap: refused, held
    let e = gate.inspect(secret.clone(), |_| vec![1u8; 4 << 20].len() as u64).unwrap_err();
    match e {
        GateError::NotVerified(r) => assert!(r.overflow > 0 && !r.verified),
        other => panic!("expected NotVerified, got {other:?}"),
    }
    // the arena read back clean, so the gate stays usable (finding F-9); residue in the
    // arena, by contrast, poisons it (7 below)
    assert!(gate.inspect(secret.clone(), |_| 0u64).expect("usable after an overflow").report.verified);

    // 5. a panic inside the inspection: arena erased, item held, gate still usable
    let e = gate.inspect(secret.clone(), |_| -> u64 { panic!("parser bug") }).unwrap_err();
    assert!(matches!(e, GateError::InspectionPanicked(ref r) if r.verified));
    assert!(gate.inspect(secret.clone(), |_| 1u64).is_ok());

    // 6. empty input
    assert_eq!(gate.inspect(Vec::new(), |_| 0u64).unwrap_err(), GateError::EmptyInput);

    // 7. injected faults are caught by the read-back, never by a flag
    #[cfg(feature = "fault-injection")]
    for fault in [sentinel_erasure::Fault::SkipZero, sentinel_erasure::Fault::PartialZero] {
        gate.inject(fault);
        let e = gate.inspect(secret.clone(), sentinel_erasure::gate::probe).unwrap_err();
        match e {
            GateError::NotVerified(r) => assert!(r.residue_bytes > 0 && r.fault_injection_build, "{fault:?}"),
            other => panic!("{fault:?}: expected NotVerified, got {other:?}"),
        }
        gate.clear_poison();
    }

    // 8. dropping the gate releases the arena, so a new one can be created
    drop(gate);
    let again = Gate::create(1 << 20).expect("second arena after release");
    assert!(again.inspect(secret, |_| 1u64).is_ok());
}
