#![no_main]
//! Range proofs (Bulletproofs over Ristretto) from untrusted bytes.
use libfuzzer_sys::fuzz_target;

#[global_allocator]
static A: sentinel_erasure::DomainAllocator = sentinel_erasure::DomainAllocator;

fuzz_target!(|data: &[u8]| sentinel_fuzz::targets::range_proof(data));
