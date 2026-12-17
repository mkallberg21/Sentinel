#![no_main]
//! Oblivious HTTP: encapsulated requests at the gateway, the binary HTTP inside them, and responses at the device.
use libfuzzer_sys::fuzz_target;

#[global_allocator]
static A: sentinel_erasure::DomainAllocator = sentinel_erasure::DomainAllocator;

fuzz_target!(|data: &[u8]| sentinel_fuzz::targets::ohttp(data));
