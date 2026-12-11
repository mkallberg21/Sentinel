//! Voice model v3 runs inside the erasure gate on the desktop's locked arena: a full
//! six-second window is scored, erased with read-back, and the gate stays usable.

#[global_allocator]
static A: sentinel_erasure::DomainAllocator = sentinel_erasure::DomainAllocator;

use sentinel_core::{demo, voice, Mode, Sentinel};

fn pcm(seconds: usize, seed: u32) -> Vec<u8> {
    let mut s = seed;
    (0..seconds * voice::SAMPLE_RATE)
        .flat_map(|i| {
            s = s.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            let noise = ((s >> 16) as f64 / 65536.0 - 0.5) * 0.05;
            let tone = (i as f64 * 2.0 * std::f64::consts::PI * 180.0 / 16_000.0).sin() * 0.3;
            (((tone + noise) * 32767.0) as i16).to_le_bytes()
        })
        .collect()
}

#[test]
fn a_voice_window_is_scored_inside_the_gate_and_erased() {
    let f = demo::fixture(demo::T0);
    let mut s = Sentinel::new(f.root.public(), &f.registry, demo::T0, Mode::Balanced).unwrap();
    for seed in 1..=3 {
        let o = s.check_voice(pcm(6, seed)).expect("scored");
        let score = o.score.expect("six seconds is long enough");
        assert!((0.0..=1.0).contains(&score));
        assert_eq!(o.threshold, voice::THRESHOLD);
        assert!(o.receipt.report.verified, "erased with read-back");
        // the same answer outside the gate: nothing the model needs was wiped
        assert_eq!(voice::score_pcm16(&pcm(6, seed)), Some(score));
    }
    let o = s.check_voice(pcm(1, 9)[..1000].to_vec()).expect("short audio is not an error");
    assert!(o.score.is_none() && !o.synthetic);
}
