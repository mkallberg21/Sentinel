// Included by the ffi_boundary target and its regression test; uses `sentinel_ffi` and the
// allocator it installs, as the apps do.
use sentinel_ffi as ffi;
use sentinel_fuzz::{split, text, two, NOW};
use std::sync::OnceLock;

fn engine() -> &'static ffi::SentinelEngine {
    static E: OnceLock<ffi::SentinelEngine> = OnceLock::new();
    E.get_or_init(|| ffi::SentinelEngine::sample("balanced".into(), NOW).expect("sample engine"))
}

/// One input across the app-facing surface.
pub fn ffi_boundary(data: &[u8]) {
    let Some((sel, rest)) = split(data) else { return };
    let e = engine();
    let s = text(rest);
    match sel % 18 {
        0 => drop(e.receive(s, NOW)),
        1 => drop(e.check_action(s, NOW)),
        2 => drop(e.check_shop(s)),
        3 => drop(e.set_advisories(s, NOW)),
        4 => drop(e.add_beacon(s)),
        5 => drop(e.update_registry(s, NOW)),
        6 => drop(e.enroll_from_link(s, NOW)),
        7 => drop(e.check_safe_code("harbor-financial".into(), s, NOW)),
        8 => drop(e.shield_scan(s)),
        9 => drop(e.set_shop_intel(s)),
        10 => drop(ffi::outcome_summary(s)),
        11 => {
            let (a, b) = two(rest);
            drop(ffi::breach_check(a, b));
        }
        12 => {
            let (a, b) = two(rest);
            drop(ffi::code_word_matches(a, b));
        }
        13 => {
            let (a, b) = two(rest);
            drop(ffi::shop_report(a, b, "00".repeat(32)));
        }
        14 => drop(ffi::SentinelEngine::sample_resumed(s, "balanced".into(), NOW)),
        15 => drop(ffi::GuardianSide::from_state(s)),
        16 => drop(ffi::GuardianSender::pair(s)),
        _ => drop(ffi::WeeklyReport::from_state(s)),
    }
}
