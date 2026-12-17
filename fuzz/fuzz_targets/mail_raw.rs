#![no_main]
//! Raw email (RFC 5322 and MIME) through the patched mail parser, then the engine.
use libfuzzer_sys::fuzz_target;

#[global_allocator]
static A: sentinel_erasure::DomainAllocator = sentinel_erasure::DomainAllocator;

fuzz_target!(|data: &[u8]| sentinel_fuzz::targets::mail_raw(data));
