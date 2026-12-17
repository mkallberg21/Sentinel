#![no_main]
//! Free text on every channel: texts, chat, email, links, QR payloads, pasted and screenshot text (screenshot text reaches the engine as pasted text after on-device recognition).
use libfuzzer_sys::fuzz_target;

#[global_allocator]
static A: sentinel_erasure::DomainAllocator = sentinel_erasure::DomainAllocator;

fuzz_target!(|data: &[u8]| sentinel_fuzz::targets::engine_text(data));
