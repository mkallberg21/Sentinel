//! Locked intake memory and the erase-before-settle gate (design steps S1 and S8).
//!
//! What runs for real, on the device that executes it:
//! * an intake arena mapped and locked in RAM (`VirtualLock` on Windows, `mlock` on
//!   Linux, Android, macOS and iOS), excluded from crash dumps where the OS allows;
//! * a global allocator that serves every allocation made during an inspection from
//!   that arena;
//! * zeroing with non-temporal stores, cache flush, stack scrub and register clear on
//!   x86-64 and ARM64, then a read-back of the whole arena before any result is released;
//! * a separate locked key store for keys that must never reach storage.
//!
//! What it does not provide: memory encryption or a hardware quote. A phone's secure
//! enclave is not used for inspection memory in this build.

pub mod arena;
pub mod cpu;
pub mod gate;
pub mod keystore;

pub use arena::DomainAllocator;
pub use gate::{ErasureReport, Export, Fault, Gate, GateError, Settled};
pub use keystore::KeyStore;

/// Published hash of this erasure build (see build.rs).
pub const MEASUREMENT: &str = env!("SENTINEL_ERASURE_MEASUREMENT");

pub fn fault_injection_enabled() -> bool {
    cfg!(feature = "fault-injection")
}

#[cfg(test)]
#[global_allocator]
static TEST_ALLOCATOR: DomainAllocator = DomainAllocator;
