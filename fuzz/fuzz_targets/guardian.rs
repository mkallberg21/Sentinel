#![no_main]
//! Sealed guardian alerts as the relay delivers them, including summaries with range proofs.
use libfuzzer_sys::fuzz_target;

#[global_allocator]
static A: sentinel_erasure::DomainAllocator = sentinel_erasure::DomainAllocator;

fuzz_target!(|data: &[u8]| sentinel_fuzz::targets::guardian(data));
