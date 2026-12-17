//! Erase-before-settle gate (S1 intake and S8 erasure).
//!
//! [`Gate::inspect`] is the only way to look at an incoming item:
//! 1. the raw bytes are copied into the locked arena, and the caller's copy is zeroized;
//! 2. the inspection closure runs with every heap allocation on this thread served from
//!    the arena (the [`crate::DomainAllocator`] must be the process's global allocator);
//! 3. the closure's result is deep-copied out of the arena (the [`Export`] contract);
//! 4. the arena is overwritten with non-temporal zero stores, the range is flushed from
//!    the caches, the stack below the call is scrubbed and the registers are cleared;
//! 5. the whole arena is read back. Only when every byte is zero, no register residue was
//!    read back and nothing overflowed to the ordinary heap does the caller receive the
//!    result, together with the [`ErasureReport`].
//!
//! There is no other path to the result, so nothing can ring, notify or settle the item
//! before the erasure is verified. A failed check poisons the gate: it refuses further
//! items until it is recreated, and the item is held, not delivered.

use crate::arena::{self, Arena, LockStatus};
use crate::cpu::{self, Platform};
use serde::{Deserialize, Serialize};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::{Mutex, OnceLock};
use zeroize::Zeroize;

/// Values that may leave the arena. Implement only for types whose `clone` copies every
/// heap byte (`String`, `Vec`, plain structs of those). `Rc`/`Arc` must never appear:
/// cloning one would hand out a pointer into memory that is about to be erased.
///
/// # Safety
/// The implementer guarantees that `Clone` performs a deep copy.
pub unsafe trait Export: Clone {}
// SAFETY: (), bool, u64 and byte arrays hold no pointers; String's clone allocates a new
// buffer and copies every byte; Vec, Option and pairs clone each element, which is itself
// Export, so the copy reaches no arena memory.
unsafe impl Export for () {}
// SAFETY: see above.
unsafe impl Export for bool {}
// SAFETY: see above.
unsafe impl Export for u64 {}
// SAFETY: see above.
unsafe impl Export for String {}
// SAFETY: see above.
unsafe impl<T: Export> Export for Vec<T> {}
// SAFETY: see above.
unsafe impl<T: Export> Export for Option<T> {}
// SAFETY: see above.
unsafe impl<A: Export, B: Export> Export for (A, B) {}
// SAFETY: see above.
unsafe impl<const N: usize> Export for [u8; N] {}

/// Faults compiled only with the `fault-injection` feature, which also changes the
/// measurement, so a receipt from such a build never matches an approved one.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Fault {
    #[default]
    None,
    /// Step 612 is not executed.
    SkipZero,
    /// Step 612 covers only half of the memory the item used.
    PartialZero,
}

/// Fault-injection probe: fills 100,000 bytes of arena memory with the item's first byte
/// using volatile writes, which the compiler may not remove (an optimized build dropped a
/// plain `vec![x; n]` and the fault went undetected for the wrong reason).
#[cfg(feature = "fault-injection")]
pub fn probe(item: &[u8]) -> u64 {
    let mut v = vec![0u8; 100_000];
    for x in v.iter_mut() {
        // SAFETY: `x` is a valid, exclusive reference into `v`.
        unsafe { std::ptr::write_volatile(x, item[0]) };
    }
    std::hint::black_box(&v);
    v.len() as u64
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Step {
    pub step: u16,
    pub name: String,
    pub detail: String,
}

/// What the erasure did and what the read-back found. Holds no content and no hash of
/// content. The engine signs it with the device receipt key.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ErasureReport {
    pub format: u32,
    pub seq: u64,
    pub measurement: String,
    pub fault_injection_build: bool,
    pub arch: String,
    pub lock: LockStatus,
    pub arena_bytes: u64,
    pub high_water: u64,
    pub allocations: u64,
    pub overflow: u64,
    pub steps: Vec<Step>,
    /// Non-zero bytes found in the arena after erasure.
    pub residue_bytes: u64,
    /// Non-zero bytes read back from the vector registers right after clearing.
    pub register_residue: u64,
    pub verified: bool,
    pub micros: u64,
    /// Fault-injection builds only: non-zero bytes in the arena just before erasure, so a
    /// fault test can tell "the erasure missed data" from "there was no data to miss".
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pre_erasure_nonzero: Option<u64>,
}

#[derive(Debug, Clone, PartialEq)]
pub enum GateError {
    /// The process's global allocator is not [`crate::DomainAllocator`], so nothing went
    /// into locked memory.
    AllocatorMissing,
    /// The item was empty.
    EmptyInput,
    /// The gate refused an earlier erasure and must be recreated.
    Poisoned(String),
    /// Erasure ran but the read-back failed; the item is held.
    NotVerified(Box<ErasureReport>),
    /// The inspection panicked; the arena was erased and the item is held.
    InspectionPanicked(Box<ErasureReport>),
}

impl std::fmt::Display for GateError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::AllocatorMissing => write!(f, "the domain allocator is not installed"),
            Self::EmptyInput => write!(f, "empty input"),
            Self::Poisoned(r) => write!(f, "gate poisoned: {r}"),
            Self::NotVerified(r) => write!(
                f,
                "erasure not verified: {} residue bytes, {} register bytes, {} overflow allocations",
                r.residue_bytes, r.register_residue, r.overflow
            ),
            Self::InspectionPanicked(_) => write!(f, "inspection panicked; arena erased, item held"),
        }
    }
}
impl std::error::Error for GateError {}

/// The result of a settled item: only produced after verified erasure.
#[derive(Debug)]
pub struct Settled<T> {
    pub value: T,
    pub report: ErasureReport,
}

struct Inner {
    arena: Arena,
    poisoned: Option<String>,
    seq: u64,
    fault: Fault,
}

pub struct Gate {
    inner: Mutex<Inner>,
    pub platform: Platform,
}

impl Drop for Gate {
    fn drop(&mut self) {
        let g = self.inner.get_mut().unwrap_or_else(|e| e.into_inner());
        // SAFETY: the arena's own mapping; `&mut self` means no inspection is running, and
        // the arena is released right after, so nothing uses its blocks again.
        unsafe { cpu::zero_nontemporal(g.arena.base_ptr(), g.arena.len()) };
        g.arena.release();
    }
}

/// Restores the thread's domain flag even if the inspection unwinds.
struct DomainFlag(bool);
impl Drop for DomainFlag {
    fn drop(&mut self) {
        arena::set_in_domain(self.0);
    }
}

/// Run `f` with allocations going to the ordinary heap.
fn outside<R>(f: impl FnOnce() -> R) -> R {
    let was = arena::set_in_domain(false);
    let _restore = DomainFlag(was);
    f()
}

/// A panic inside an inspection must not print the item (the message may quote it) and
/// must not allocate long-lived buffers in the arena (the panic output path does). The
/// hook runs the previous hook for panics elsewhere, and for a panic inside the domain
/// prints a fixed line with allocation switched to the ordinary heap.
fn install_panic_hook() {
    static ONCE: OnceLock<()> = OnceLock::new();
    ONCE.get_or_init(|| {
        let prev = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            if arena::in_domain() {
                outside(|| eprintln!("sentinel: inspection panicked; message withheld, item held"));
            } else {
                prev(info)
            }
        }));
    });
}

pub const DEFAULT_ARENA_BYTES: usize = 4 << 20;
/// Fits under Android's 64 KB locked-memory limit together with the 4 KB key store.
/// One inspection of the scam library uses at most about 6 KB.
pub const SMALL_ARENA_BYTES: usize = 56 << 10;
const STACK_SCRUB_BYTES: usize = 128 * 1024;

impl Gate {
    pub fn create(arena_bytes: usize) -> Result<Self, String> {
        install_panic_hook();
        let arena = Arena::create(arena_bytes)?;
        Ok(Self {
            inner: Mutex::new(Inner { arena, poisoned: None, seq: 0, fault: Fault::None }),
            platform: cpu::detect(),
        })
    }

    /// One gate per process (the arena is process-wide). Created on first use.
    pub fn shared() -> &'static Gate {
        static G: OnceLock<Gate> = OnceLock::new();
        G.get_or_init(|| Gate::create_fitted(DEFAULT_ARENA_BYTES, SMALL_ARENA_BYTES).expect("create the intake arena"))
    }

    /// Create the preferred arena; if the OS will not lock it in RAM (Android limits an
    /// app to 64 KB of locked memory), create the smaller one instead, which it will. An
    /// item larger than the small arena overflows and is held, never inspected in
    /// unlocked memory.
    pub fn create_fitted(preferred: usize, fallback: usize) -> Result<Self, String> {
        let g = Gate::create(preferred)?;
        if g.lock_status().locked_in_ram || fallback >= preferred {
            return Ok(g);
        }
        drop(g);
        Gate::create(fallback)
    }

    pub fn lock_status(&self) -> LockStatus {
        self.inner.lock().unwrap_or_else(|e| e.into_inner()).arena.lock.clone()
    }

    #[cfg(feature = "fault-injection")]
    pub fn inject(&self, fault: Fault) {
        self.inner.lock().unwrap_or_else(|e| e.into_inner()).fault = fault;
    }

    /// Size of the locked arena in bytes (4 MB on computers; 56 KB on Android, where an
    /// app may lock only 64 KB).
    pub fn arena_bytes(&self) -> usize {
        self.inner.lock().unwrap_or_else(|e| e.into_inner()).arena.len()
    }

    /// Recreate after a refusal (the arena is erased again first).
    pub fn clear_poison(&self) {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        // SAFETY: the arena's own mapping, with the gate mutex held so no inspection is
        // running; every value from the refused item was dropped inside the inspection.
        unsafe { cpu::zero_nontemporal(g.arena.base_ptr(), g.arena.len()) };
        g.arena.reset();
        g.poisoned = None;
        g.fault = Fault::None;
    }

    pub fn inspect<T: Export, F: FnOnce(&[u8]) -> T>(&self, mut input: Vec<u8>, f: F) -> Result<Settled<T>, GateError> {
        if input.is_empty() {
            return Err(GateError::EmptyInput);
        }
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(r) = &g.poisoned {
            input.zeroize();
            return Err(GateError::Poisoned(r.clone()));
        }
        g.seq += 1;
        let t0 = std::time::Instant::now();
        // Initialize lazily created per-thread state now, outside the domain, so it is
        // never allocated in memory that is about to be erased.
        let _ = std::thread::current();

        // S1: copy into the arena and run the inspection inside the domain
        let outcome = {
            let _restore = DomainFlag(arena::set_in_domain(true));
            // the panic payload is allocated in the arena: drop it here, inside the domain
            catch_unwind(AssertUnwindSafe(|| {
                let mut local = input.as_slice().to_vec();
                let r = f(&local);
                let out = outside(|| r.clone());
                drop(r);
                local.zeroize();
                drop(local);
                out
            }))
            .map_err(drop)
        };
        input.zeroize();
        drop(input);

        let stats = g.arena.stats();
        if stats.allocations == 0 {
            // nothing reached the arena: the allocator is not installed
            g.poisoned = Some("domain allocator not installed".into());
            return Err(GateError::AllocatorMissing);
        }

        let pre_erasure_nonzero = if crate::fault_injection_enabled() { Some(g.arena.nonzero_bytes()) } else { None };

        // S8: the ordered erasure
        let mut steps = Vec::new();
        let len = g.arena.len();
        let span = match g.fault {
            Fault::SkipZero => 0,
            Fault::PartialZero => (stats.high_water as usize / 2).min(len),
            Fault::None => len,
        };
        if span > 0 {
            // SAFETY: `span` is at most the arena length; the inspection has returned and the
            // gate mutex is held, so no arena block is in use.
            unsafe { cpu::zero_nontemporal(g.arena.base_ptr(), span) };
        }
        steps.push(Step { step: 612, name: "zero".into(), detail: format!("{span} of {len} B, non-temporal stores") });
        // SAFETY: the arena's own mapping, `len` bytes; flushing does not change contents.
        let used = unsafe { cpu::flush_and_fence(g.arena.base_ptr(), len, &self.platform) };
        steps.push(Step { step: 614, name: "flush".into(), detail: used.into() });
        let scrubbed = cpu::scrub_stack(STACK_SCRUB_BYTES);
        steps.push(Step {
            step: 615,
            name: "stack".into(),
            detail: format!("{scrubbed} B below the call overwritten"),
        });
        let register_residue = cpu::clear_registers(&self.platform);
        steps.push(Step {
            step: 616,
            name: "registers".into(),
            detail: format!(
                "general registers and {} x {}-bit vector registers cleared",
                self.platform.vector_registers, self.platform.vector_bits
            ),
        });
        let residue_bytes = g.arena.nonzero_bytes();
        steps.push(Step { step: 620, name: "read-back".into(), detail: format!("{residue_bytes} non-zero bytes") });

        let verified = residue_bytes == 0 && register_residue == 0 && stats.overflow == 0;
        let report = ErasureReport {
            format: 1,
            seq: g.seq,
            measurement: crate::MEASUREMENT.into(),
            fault_injection_build: crate::fault_injection_enabled(),
            arch: self.platform.arch.clone(),
            lock: g.arena.lock.clone(),
            arena_bytes: len as u64,
            high_water: stats.high_water,
            allocations: stats.allocations,
            overflow: stats.overflow,
            steps,
            residue_bytes,
            register_residue,
            verified,
            micros: t0.elapsed().as_micros() as u64,
            pre_erasure_nonzero,
        };
        if !verified {
            if residue_bytes == 0 && register_residue == 0 {
                // Only an overflow: the item used more memory than the arena holds, so part
                // of it was in the ordinary heap (wiped as it was freed). The item is
                // refused and held. The arena itself read back clean, so the gate stays
                // usable; before finding F-9 one long text switched protection off until
                // the app restarted.
                g.arena.reset();
                return Err(GateError::NotVerified(Box::new(report)));
            }
            g.poisoned = Some(format!("erasure of item {} not verified", g.seq));
            return Err(GateError::NotVerified(Box::new(report)));
        }
        g.arena.reset();
        match outcome {
            Ok(value) => Ok(Settled { value, report }),
            Err(_) => Err(GateError::InspectionPanicked(Box::new(report))),
        }
    }
}
