//! Stored crash inputs for the app-facing surface, replayed through `sentinel-ffi` with the
//! allocator it installs (docs/ASSURANCE.md).

include!("../fuzz_targets/ffi_boundary_body.rs");

#[test]
fn stored_ffi_crash_inputs_no_longer_crash() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("regressions/ffi_boundary");
    let mut n = 0;
    if let Ok(entries) = std::fs::read_dir(dir) {
        for e in entries.flatten() {
            ffi_boundary(&std::fs::read(e.path()).unwrap());
            n += 1;
        }
    }
    // and one input per entry point, so the surface itself stays wired
    for sel in 0u8..18 {
        ffi_boundary(&[sel, b'{', b'}']);
    }
    println!("{n} stored crash inputs replayed");
}
