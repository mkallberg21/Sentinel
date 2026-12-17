#![no_main]
//! The UniFFI surface the Android, iPhone and desktop apps call, with hostile strings and
//! bytes. The allocator comes from `sentinel-ffi`, as in the apps.
use libfuzzer_sys::fuzz_target;

include!("ffi_boundary_body.rs");

fuzz_target!(|data: &[u8]| ffi_boundary(data));
