#![no_main]
//! Raw item JSON into the phone engine, as an app or the share sheet delivers it.
use libfuzzer_sys::fuzz_target;

#[global_allocator]
static A: sentinel_erasure::DomainAllocator = sentinel_erasure::DomainAllocator;

fuzz_target!(|data: &[u8]| sentinel_fuzz::targets::engine_item(data));
