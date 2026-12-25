//! The intake arena (S1) and the allocator that routes inspection memory into it.
//!
//! Copied from Project ROBZ `robz-erasure::arena` (see docs/PROVENANCE.md). Changes for
//! Sentinel: the arena is long-lived and is [`Arena::reset`] after each verified erasure
//! instead of being retired per job, and an allocation that does not fit falls back to
//! the system allocator and is counted as an overflow (ROBZ returned null, which aborts
//! the process; a phone app must not abort). An overflow means data left locked memory,
//! so the erasure gate refuses to settle that item.
//!
//! * The arena is one OS mapping, locked in RAM (no paging or swap) and excluded from
//!   crash and core dumps where the OS supports it.
//! * [`DomainAllocator`] is a global allocator. On threads that are inside the domain,
//!   every heap allocation is served from the arena; free-list links (the allocator's own
//!   metadata) are stored inside the arena blocks. Other threads use the system allocator.
//! * Only one arena is live at a time.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Mutex;

const NCLASS: usize = 40;
/// Alignment of arena blocks (a cache line). It was min(size, 4096), which wasted up to
/// 4 KB of a phone's 56 KB locked arena per large block (finding F-9). A block split in
/// halves keeps min(half, BLOCK_ALIGN) alignment, so free lists stay correctly aligned.
const BLOCK_ALIGN: usize = 64;

/// Mapping granularity: Windows reserves address space in 64 KB units; elsewhere a page.
#[cfg(windows)]
pub(crate) const MAP_GRANULE: usize = 1 << 16;
#[cfg(not(windows))]
pub(crate) const MAP_GRANULE: usize = 4096;

static BASE: AtomicUsize = AtomicUsize::new(0);
static LEN: AtomicUsize = AtomicUsize::new(0);
static BUMP: AtomicUsize = AtomicUsize::new(0);
static FREE: Mutex<[usize; NCLASS]> = Mutex::new([0; NCLASS]);
static LIVE: AtomicU64 = AtomicU64::new(0);
static TOTAL: AtomicU64 = AtomicU64::new(0);
static FAILED: AtomicU64 = AtomicU64::new(0);
/// Allocations made inside the domain that were served by the system allocator.
static OVERFLOW: AtomicU64 = AtomicU64::new(0);

thread_local! {
    static IN_DOMAIN: Cell<bool> = const { Cell::new(false) };
}

pub fn set_in_domain(v: bool) -> bool {
    IN_DOMAIN.with(|c| c.replace(v))
}
pub fn in_domain() -> bool {
    IN_DOMAIN.with(|c| c.get())
}

fn class_of(l: &Layout) -> usize {
    let need = l.size().max(l.align()).max(16);
    (usize::BITS - (need - 1).leading_zeros()) as usize - 4
}
fn class_size(c: usize) -> usize {
    16usize << c
}
fn in_arena(p: usize) -> bool {
    let b = BASE.load(Ordering::Acquire);
    b != 0 && p >= b && p < b + LEN.load(Ordering::Acquire)
}

/// Global allocator: install with `#[global_allocator]` in any binary that runs domains.
pub struct DomainAllocator;

// The invariant the whole allocator relies on: a value allocated inside an inspection does
// not outlive it (the Export contract in gate.rs deep-copies results out), so no arena
// pointer is used after the arena is reset or released.
//
// SAFETY: every block fits its layout. Outside the domain, and for anything that does not
// fit, the system allocator serves it. Arena blocks are a power of two of at least
// max(size, align, 16) bytes aligned to min(block size, BLOCK_ALIGN) (stricter requests are
// carved at their own alignment); FREE's mutex and the bump pointer's compare-and-swap keep
// threads from receiving the same block.
unsafe impl GlobalAlloc for DomainAllocator {
    // SAFETY: `l` comes from the caller per the GlobalAlloc contract. A free-list head
    // is an arena block at least 16 bytes long and 16-byte aligned, so reading the next-link
    // usize stored in its first word is in bounds and aligned; the same holds for the upper
    // halves written when a larger block is split.
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        if !in_domain() || BASE.load(Ordering::Acquire) == 0 {
            return System.alloc(l);
        }
        let c = class_of(&l);
        if c >= NCLASS {
            OVERFLOW.fetch_add(1, Ordering::Relaxed);
            return System.alloc(l);
        }
        let sz = class_size(c);
        // Blocks are aligned to min(size, BLOCK_ALIGN); a stricter request skips the free
        // lists and is carved fresh with its own alignment.
        let pooled = l.align() <= BLOCK_ALIGN;
        if pooled {
            let mut f = FREE.lock().unwrap_or_else(|e| e.into_inner());
            let head = f[c];
            if head != 0 {
                f[c] = *(head as *const usize);
                LIVE.fetch_add(1, Ordering::Relaxed);
                TOTAL.fetch_add(1, Ordering::Relaxed);
                return head as *mut u8;
            }
            // No free block of this size: split the smallest larger free block in halves
            // (keeping the lower half each time) before taking fresh arena memory. A
            // growing buffer frees ever larger blocks, so without this every size step
            // drew new memory, and phones, which lock only 56 KB, could check only short
            // texts (finding F-9). Halves of an aligned block keep the class alignment.
            if let Some(k) = (c + 1..NCLASS).find(|&k| f[k] != 0) {
                let b = f[k];
                f[k] = *(b as *const usize);
                for j in (c..k).rev() {
                    let upper = b + class_size(j);
                    *(upper as *mut usize) = f[j];
                    f[j] = upper;
                }
                LIVE.fetch_add(1, Ordering::Relaxed);
                TOTAL.fetch_add(1, Ordering::Relaxed);
                return b as *mut u8;
            }
        }
        let align = sz.min(BLOCK_ALIGN).max(l.align());
        let base = BASE.load(Ordering::Acquire);
        let len = LEN.load(Ordering::Acquire);
        let mut cur = BUMP.load(Ordering::Relaxed);
        loop {
            let start = (base + cur).next_multiple_of(align) - base;
            let end = start + sz;
            if end > len {
                OVERFLOW.fetch_add(1, Ordering::Relaxed);
                return System.alloc(l);
            }
            match BUMP.compare_exchange_weak(cur, end, Ordering::AcqRel, Ordering::Relaxed) {
                Ok(_) => {
                    LIVE.fetch_add(1, Ordering::Relaxed);
                    TOTAL.fetch_add(1, Ordering::Relaxed);
                    return (base + start) as *mut u8;
                }
                Err(x) => cur = x,
            }
        }
    }
    // SAFETY: `p` was returned by this allocator with layout `l` (GlobalAlloc
    // contract), so an arena pointer is a block of class_of(l) that is at least 16 bytes and
    // may hold the free-list link; a system pointer is wiped over its own `l.size()` bytes and
    // returned to the system allocator. A pointer into a retired arena is never passed on.
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        if in_arena(p as usize) {
            let c = class_of(&l);
            let mut f = FREE.lock().unwrap_or_else(|e| e.into_inner());
            *(p as *mut usize) = f[c];
            f[c] = p as usize;
            LIVE.fetch_sub(1, Ordering::Relaxed);
        } else if !retired_range(p as usize) {
            if in_domain() {
                // Freed inside an inspection but not arena memory: an overflow, which may
                // hold message text. Wipe it before the ordinary heap reuses it. The item
                // is still refused (the overflow is counted); this limits what is left.
                wipe(p, l.size());
            }
            System.dealloc(p, l)
        }
    }
    // SAFETY: the GlobalAlloc contract guarantees `new` is non-zero and, rounded up to
    // `l.align()`, fits in isize, so `from_size_align_unchecked` is valid. Copies take
    // min(old, new) bytes from a live block into a fresh one that cannot overlap it. A
    // pointer into a retired arena would mean a value outlived its inspection, which the
    // Export contract rules out.
    unsafe fn realloc(&self, p: *mut u8, l: Layout, new: usize) -> *mut u8 {
        let from_arena = in_arena(p as usize);
        if !from_arena && !in_domain() {
            return System.realloc(p, l, new);
        }
        if !from_arena && !retired_range(p as usize) {
            // A buffer that lives outside the arena grew during an inspection. Moving it
            // into the arena would leave a long-lived structure pointing into memory that
            // is about to be erased; keeping it outside means whatever was written to it
            // may have left locked memory. Keep it outside and count it, so the gate
            // refuses to settle the item. Move it by hand so the old copy is wiped.
            OVERFLOW.fetch_add(1, Ordering::Relaxed);
            let q = System.alloc(Layout::from_size_align_unchecked(new, l.align()));
            if !q.is_null() {
                std::ptr::copy_nonoverlapping(p, q, l.size().min(new));
                wipe(p, l.size());
                System.dealloc(p, l);
            }
            return q;
        }
        let nl = Layout::from_size_align_unchecked(new, l.align());
        if from_arena && class_of(&nl) == class_of(&l) {
            return p;
        }
        let q = self.alloc(nl);
        if !q.is_null() {
            std::ptr::copy_nonoverlapping(p, q, l.size().min(new));
            self.dealloc(p, l);
        }
        q
    }
}

/// Address ranges of retired arenas. A pointer into one is never handed to the system
/// allocator (it was never a system allocation). A cheap bounds check runs first so
/// ordinary frees never take the lock.
static RETIRED: Mutex<Vec<(usize, usize)>> = Mutex::new(Vec::new());
static RET_LO: AtomicUsize = AtomicUsize::new(usize::MAX);
static RET_HI: AtomicUsize = AtomicUsize::new(0);
/// Zero `len` bytes with volatile writes, so the compiler cannot drop them before a free.
///
/// # Safety
/// `p..p+len` must be one live allocation the caller owns and is about to free.
unsafe fn wipe(p: *mut u8, len: usize) {
    for i in 0..len {
        p.add(i).write_volatile(0);
    }
    std::sync::atomic::compiler_fence(Ordering::SeqCst);
}

fn retired_range(p: usize) -> bool {
    if p < RET_LO.load(Ordering::Acquire) || p >= RET_HI.load(Ordering::Acquire) {
        return false;
    }
    RETIRED.lock().map(|v| v.iter().any(|(b, l)| p >= *b && p < b + l)).unwrap_or(false)
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize, PartialEq)]
pub struct LockStatus {
    pub locked_in_ram: bool,
    pub excluded_from_dumps: bool,
    pub process_not_dumpable: bool,
    pub detail: String,
}

pub struct Arena {
    pub(crate) base: *mut u8,
    pub(crate) len: usize,
    pub lock: LockStatus,
}
// SAFETY: `base` is a process-wide mapping, not owned by a thread. All writes to it go
// through the allocator (mutex and atomics) or the gate, which holds its mutex; reading it
// as bytes is `unsafe` and documented on `bytes`.
unsafe impl Send for Arena {}
// SAFETY: as for Send; `&Arena` only exposes counters, the base pointer and the unsafe `bytes`.
unsafe impl Sync for Arena {}

#[derive(Clone, Debug, Default, serde::Serialize, serde::Deserialize, PartialEq)]
pub struct AllocStats {
    pub high_water: u64,
    pub allocations: u64,
    pub live_at_erasure: u64,
    pub failed: u64,
    /// Allocations made inside the domain that did not fit and went to the system heap.
    pub overflow: u64,
}

impl Arena {
    /// Map, lock and register the arena. Fails if another arena is live.
    pub fn create(len: usize) -> Result<Self, String> {
        let len = len.next_multiple_of(MAP_GRANULE);
        if BASE.load(Ordering::Acquire) != 0 {
            return Err("another domain arena is live".into());
        }
        let (base, lock) = os::map_locked(len)?;
        *FREE.lock().unwrap_or_else(|e| e.into_inner()) = [0; NCLASS];
        BUMP.store(0, Ordering::Release);
        LIVE.store(0, Ordering::Release);
        TOTAL.store(0, Ordering::Release);
        FAILED.store(0, Ordering::Release);
        OVERFLOW.store(0, Ordering::Release);
        LEN.store(len, Ordering::Release);
        BASE.store(base as usize, Ordering::Release);
        Ok(Self { base, len, lock })
    }
    pub fn len(&self) -> usize {
        self.len
    }
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }
    pub fn high_water(&self) -> usize {
        BUMP.load(Ordering::Acquire)
    }
    pub fn stats(&self) -> AllocStats {
        AllocStats {
            high_water: BUMP.load(Ordering::Acquire) as u64,
            allocations: TOTAL.load(Ordering::Acquire),
            live_at_erasure: LIVE.load(Ordering::Acquire),
            failed: FAILED.load(Ordering::Acquire),
            overflow: OVERFLOW.load(Ordering::Acquire),
        }
    }
    /// # Safety
    /// Caller must ensure no concurrent mutation through other references.
    pub unsafe fn bytes(&self) -> &[u8] {
        std::slice::from_raw_parts(self.base, self.len)
    }
    pub fn base_ptr(&self) -> *mut u8 {
        self.base
    }
    pub fn nonzero_bytes(&self) -> u64 {
        // SAFETY: called by the gate while it holds its mutex and no inspection is running.
        // Only threads inside the domain allocate in the arena, and only the gate's own
        // thread is, so nothing writes the arena while it is read.
        let s = unsafe { self.bytes() };
        // SAFETY: every bit pattern is a valid u64; align_to only splits the slice.
        let (pre, mid, post) = unsafe { s.align_to::<u64>() };
        let mut n = pre.iter().filter(|b| **b != 0).count() as u64 + post.iter().filter(|b| **b != 0).count() as u64;
        for w in mid {
            if *w != 0 {
                n += w.to_ne_bytes().iter().filter(|b| **b != 0).count() as u64;
            }
        }
        n
    }
    /// Start a fresh item after a verified erasure: empty free lists and counters. The
    /// caller must have zeroed the arena and dropped every value allocated in it.
    pub(crate) fn reset(&self) {
        *FREE.lock().unwrap_or_else(|e| e.into_inner()) = [0; NCLASS];
        BUMP.store(0, Ordering::Release);
        LIVE.store(0, Ordering::Release);
        TOTAL.store(0, Ordering::Release);
        FAILED.store(0, Ordering::Release);
        OVERFLOW.store(0, Ordering::Release);
    }
    /// Release when the owner is dropped: unregister, unlock and make inaccessible, so a
    /// new arena can be created. The caller zeroes the arena first.
    pub(crate) fn release(&self) -> bool {
        BASE.store(0, Ordering::Release);
        LEN.store(0, Ordering::Release);
        if let Ok(mut v) = RETIRED.lock() {
            let was = set_in_domain(false);
            v.push((self.base as usize, self.len));
            set_in_domain(was);
        }
        RET_LO.fetch_min(self.base as usize, Ordering::AcqRel);
        RET_HI.fetch_max(self.base as usize + self.len, Ordering::AcqRel);
        // SAFETY: `base..base+len` is the mapping `map_locked` returned for this arena; it is
        // unregistered above, so the allocator no longer hands out or frees blocks in it.
        unsafe { os::retire(self.base, self.len) }
    }
    /// Retire: unregister, unlock and make inaccessible.
    #[allow(dead_code)]
    pub(crate) fn retire(self) -> bool {
        BASE.store(0, Ordering::Release);
        LEN.store(0, Ordering::Release);
        if let Ok(mut v) = RETIRED.lock() {
            let was = set_in_domain(false);
            v.push((self.base as usize, self.len));
            set_in_domain(was);
        }
        RET_LO.fetch_min(self.base as usize, Ordering::AcqRel);
        RET_HI.fetch_max(self.base as usize + self.len, Ordering::AcqRel);
        // SAFETY: as in `release`: this arena's own mapping, unregistered above.
        let ok = unsafe { os::retire(self.base, self.len) };
        std::mem::forget(self);
        ok
    }
}

#[cfg(windows)]
pub(crate) mod os {
    use super::LockStatus;
    use windows_sys::Win32::System::Memory::*;
    use windows_sys::Win32::System::Threading::*;

    pub fn map_locked(len: usize) -> Result<(*mut u8, LockStatus), String> {
        // SAFETY: Win32 calls on a fresh mapping of `len` bytes that this function owns; every
        // pointer passed is that mapping or a local, and a null mapping returns early.
        unsafe {
            let p = VirtualAlloc(std::ptr::null(), len, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE) as *mut u8;
            if p.is_null() {
                return Err("VirtualAlloc failed".into());
            }
            // raise the working-set minimum so the whole arena can be locked
            let h = GetCurrentProcess();
            let (mut mn, mut mx) = (0usize, 0usize);
            GetProcessWorkingSetSize(h, &mut mn, &mut mx);
            SetProcessWorkingSetSize(h, mn + len + (16 << 20), mx.max(mn + len + (64 << 20)));
            let locked = VirtualLock(p as _, len) != 0;
            let excl =
                windows_sys::Win32::System::ErrorReporting::WerRegisterExcludedMemoryBlock(p as _, len as u32) == 0;
            let detail = format!(
                "VirtualAlloc {len} B; VirtualLock {}; WerRegisterExcludedMemoryBlock {}",
                if locked { "ok" } else { "failed" },
                if excl { "ok" } else { "failed" }
            );
            Ok((
                p,
                LockStatus { locked_in_ram: locked, excluded_from_dumps: excl, process_not_dumpable: false, detail },
            ))
        }
    }
    /// # Safety
    /// `p..p+len` must be a mapping from `map_locked` that nothing uses any more.
    pub unsafe fn retire(p: *mut u8, len: usize) -> bool {
        let _ = windows_sys::Win32::System::ErrorReporting::WerUnregisterExcludedMemoryBlock(p as _);
        VirtualUnlock(p as _, len);
        VirtualFree(p as _, len, MEM_DECOMMIT) != 0
    }
}

#[cfg(unix)]
pub(crate) mod os {
    use super::LockStatus;
    pub fn map_locked(len: usize) -> Result<(*mut u8, LockStatus), String> {
        // SAFETY: libc calls on a fresh anonymous mapping of `len` bytes that this function
        // owns; MAP_FAILED returns early, and the other calls take that mapping or constants.
        unsafe {
            let p = libc::mmap(
                std::ptr::null_mut(),
                len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            );
            if p == libc::MAP_FAILED {
                return Err("mmap failed".into());
            }
            let locked = libc::mlock(p, len) == 0;
            #[cfg(target_os = "linux")]
            let excl = libc::madvise(p, len, libc::MADV_DONTDUMP) == 0;
            #[cfg(not(target_os = "linux"))]
            let excl = false;
            #[cfg(target_os = "linux")]
            let nd = libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) == 0;
            #[cfg(not(target_os = "linux"))]
            let nd = false;
            let detail = format!(
                "mmap {len} B; mlock {}; MADV_DONTDUMP {}; PR_SET_DUMPABLE=0 {}",
                if locked { "ok" } else { "failed (raise RLIMIT_MEMLOCK)" },
                if excl { "ok" } else { "n/a" },
                if nd { "ok" } else { "n/a" }
            );
            Ok((
                p as *mut u8,
                LockStatus { locked_in_ram: locked, excluded_from_dumps: excl, process_not_dumpable: nd, detail },
            ))
        }
    }
    /// # Safety
    /// `p..p+len` must be a mapping from `map_locked` that nothing uses any more.
    pub unsafe fn retire(p: *mut u8, len: usize) -> bool {
        libc::munlock(p as _, len);
        libc::madvise(p as _, len, libc::MADV_DONTNEED);
        libc::mprotect(p as _, len, libc::PROT_NONE) == 0
    }
}
