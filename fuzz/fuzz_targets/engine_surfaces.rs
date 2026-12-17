#![no_main]
//! Actions, store pages, caller checks, safe codes, alert kinds and call audio.
use libfuzzer_sys::fuzz_target;

#[global_allocator]
static A: sentinel_erasure::DomainAllocator = sentinel_erasure::DomainAllocator;

fuzz_target!(|data: &[u8]| sentinel_fuzz::targets::engine_surfaces(data));
