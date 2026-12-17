#![no_main]
//! Greyscale images through the QR decoder the desktop app uses for on-screen codes.
use libfuzzer_sys::fuzz_target;

#[global_allocator]
static A: sentinel_erasure::DomainAllocator = sentinel_erasure::DomainAllocator;

fuzz_target!(|data: &[u8]| sentinel_fuzz::targets::qr_image(data));
