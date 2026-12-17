#![no_main]
//! Replies from a hostile or broken IMAP server through a whole Inbox Check session.
use libfuzzer_sys::fuzz_target;

#[global_allocator]
static A: sentinel_erasure::DomainAllocator = sentinel_erasure::DomainAllocator;

fuzz_target!(|data: &[u8]| sentinel_fuzz::targets::imap_server(data));
