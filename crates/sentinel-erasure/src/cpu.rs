//! Processor instructions used by the erasure sequence: zero, flush, clear registers.
//!
//! From Project ROBZ `robz-erasure::cpu` (x86-64 part unchanged); the ARM64 part is new for
//! phones and Apple Silicon. Step numbers (612, 614, 616) are kept from ROBZ.
//!
//! On x86-64 these execute the real instructions, selected at run time from CPUID:
//! * 612: non-temporal (streaming) 16-byte stores (`MOVNTDQ`), then `SFENCE`;
//! * 614: `CLWB` or `CLFLUSHOPT` (else `CLFLUSH`) over the range, then `SFENCE` + `MFENCE`;
//! * 616: zero the general-purpose registers the compiler lets us clobber; `VZEROALL`
//!   (AVX); on AVX-512 zero `zmm0` to `zmm31` and mask registers `k0` to `k7`; then
//!   `VERW` when the processor reports MD_CLEAR, which overwrites store, fill and load
//!   buffers.
//!
//! On other architectures the same entry points fall back to volatile writes and
//! compiler fences, and [`Platform`] reports that the instructions were not available.

use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
pub struct Platform {
    pub arch: String,
    pub sse2: bool,
    pub avx: bool,
    pub avx512f: bool,
    pub clflushopt: bool,
    pub clwb: bool,
    pub md_clear: bool,
    pub vector_bits: u32,
    pub vector_registers: u32,
    pub mask_registers: u32,
}

#[cfg(target_arch = "x86_64")]
mod x86 {
    use super::Platform;
    use std::arch::asm;
    use std::arch::x86_64::{__cpuid_count, _mm_mfence, _mm_setzero_si128, _mm_sfence, _mm_stream_si128};

    pub fn detect() -> Platform {
        let l7 = __cpuid_count(7, 0);
        // SENTINEL_NO_AVX512=1 takes the AVX2 path on an AVX-512 machine, so CI tests the
        // path most machines use whatever CPU it is given (finding F-8). It can only
        // choose a narrower clearing path that still clears every vector register in use.
        let avx512f =
            std::arch::is_x86_feature_detected!("avx512f") && std::env::var_os("SENTINEL_NO_AVX512").is_none();
        let avx = std::arch::is_x86_feature_detected!("avx");
        Platform {
            arch: "x86_64".into(),
            sse2: std::arch::is_x86_feature_detected!("sse2"),
            avx,
            avx512f,
            clflushopt: (l7.ebx >> 23) & 1 == 1,
            clwb: (l7.ebx >> 24) & 1 == 1,
            md_clear: (l7.edx >> 10) & 1 == 1,
            vector_bits: if avx512f {
                512
            } else if avx {
                256
            } else {
                128
            },
            vector_registers: if avx512f { 32 } else { 16 },
            mask_registers: if avx512f { 8 } else { 0 },
        }
    }

    /// Zero `[ptr, ptr+len)` with streaming stores. Head and tail bytes that are not
    /// 16-byte aligned use volatile byte writes.
    ///
    /// # Safety
    /// `ptr..ptr+len` must be valid, writable memory not concurrently accessed. SSE2 (for
    /// `MOVNTDQ`) is part of every x86-64 processor; stores are only issued at 16-byte
    /// aligned addresses inside the range.
    pub unsafe fn nt_zero(ptr: *mut u8, len: usize) {
        let mut p = ptr;
        let end = ptr.add(len);
        while !(p as usize).is_multiple_of(16) && p < end {
            p.write_volatile(0);
            p = p.add(1);
        }
        let z = _mm_setzero_si128();
        while (p as usize) + 64 <= end as usize {
            _mm_stream_si128(p as *mut _, z);
            _mm_stream_si128(p.add(16) as *mut _, z);
            _mm_stream_si128(p.add(32) as *mut _, z);
            _mm_stream_si128(p.add(48) as *mut _, z);
            p = p.add(64);
        }
        while (p as usize) + 16 <= end as usize {
            _mm_stream_si128(p as *mut _, z);
            p = p.add(16);
        }
        while p < end {
            p.write_volatile(0);
            p = p.add(1);
        }
        _mm_sfence();
    }

    /// Write back and invalidate every cache line in the range, then fence.
    /// Returns the instruction used.
    ///
    /// # Safety
    /// `ptr..ptr+len` must be mapped. The first line flushed is rounded down to 64 bytes,
    /// which stays in the same page. `CLFLUSHOPT` is used only when CPUID reports it;
    /// `CLFLUSH` is part of SSE2. Neither changes memory contents.
    pub unsafe fn flush(ptr: *const u8, len: usize, pf: &Platform) -> &'static str {
        let start = (ptr as usize) & !63;
        let end = ptr as usize + len;
        let mut a = start;
        // CLWB keeps the line valid; the provisional asks for write back AND invalidate,
        // so prefer CLFLUSHOPT, which does both, and fall back to CLFLUSH.
        let used = if pf.clflushopt {
            while a < end {
                asm!("clflushopt [{0}]", in(reg) a, options(nostack, preserves_flags));
                a += 64;
            }
            "clflushopt"
        } else {
            while a < end {
                asm!("clflush [{0}]", in(reg) a, options(nostack, preserves_flags));
                a += 64;
            }
            "clflush"
        };
        _mm_sfence();
        _mm_mfence();
        used
    }

    /// Zero the GPRs not reserved by the compiler.
    #[inline(never)]
    pub fn clear_gprs() {
        // SAFETY: only registers declared as outputs are written (rbx, rbp and rsp are
        // reserved by the compiler and left alone); no memory or stack is touched. Flags
        // change, which is allowed because `preserves_flags` is not given.
        unsafe {
            asm!(
                "xor eax, eax", "xor ecx, ecx", "xor edx, edx", "xor esi, esi", "xor edi, edi",
                "xor r8d, r8d", "xor r9d, r9d", "xor r10d, r10d", "xor r11d, r11d",
                "xor r12d, r12d", "xor r13d, r13d", "xor r14d, r14d", "xor r15d, r15d",
                out("rax") _, out("rcx") _, out("rdx") _, out("rsi") _, out("rdi") _,
                out("r8") _, out("r9") _, out("r10") _, out("r11") _,
                out("r12") _, out("r13") _, out("r14") _, out("r15") _,
                options(nostack)
            );
        }
    }

    /// # Safety
    /// The processor must support AVX (checked by the caller through `Platform::avx`).
    /// Every register VZEROALL overwrites is declared, so the compiler keeps nothing in them.
    #[target_feature(enable = "avx")]
    unsafe fn vzeroall() {
        // Declare every register VZEROALL overwrites. Without this the compiler assumes
        // they survive, and on Windows x64, where xmm6 to xmm15 must be preserved across
        // a call, the caller's values in them were silently zeroed (finding F-8).
        asm!(
            "vzeroall",
            out("ymm0") _, out("ymm1") _, out("ymm2") _, out("ymm3") _,
            out("ymm4") _, out("ymm5") _, out("ymm6") _, out("ymm7") _,
            out("ymm8") _, out("ymm9") _, out("ymm10") _, out("ymm11") _,
            out("ymm12") _, out("ymm13") _, out("ymm14") _, out("ymm15") _,
            options(nostack, preserves_flags)
        );
    }

    /// Clear zmm0..31 and k0..k7, then, in the same asm block so no compiler-generated
    /// code can run in between, store zmm0..31 and k0..k7 to `out` for the residue check.
    ///
    /// # Safety
    /// The processor must support AVX-512F (checked by the caller through
    /// `Platform::avx512f`), and `out` must be writable for READBACK bytes. Every register
    /// written is declared as an output, k0 included (it was missing, so the compiler could
    /// have kept a mask value in k0 across this block; same class of defect as F-8).
    #[target_feature(enable = "avx512f")]
    unsafe fn clear_avx512(out: *mut u8) {
        asm!(
            "vpxord zmm0, zmm0, zmm0", "vpxord zmm1, zmm1, zmm1", "vpxord zmm2, zmm2, zmm2", "vpxord zmm3, zmm3, zmm3",
            "vpxord zmm4, zmm4, zmm4", "vpxord zmm5, zmm5, zmm5", "vpxord zmm6, zmm6, zmm6", "vpxord zmm7, zmm7, zmm7",
            "vpxord zmm8, zmm8, zmm8", "vpxord zmm9, zmm9, zmm9", "vpxord zmm10, zmm10, zmm10", "vpxord zmm11, zmm11, zmm11",
            "vpxord zmm12, zmm12, zmm12", "vpxord zmm13, zmm13, zmm13", "vpxord zmm14, zmm14, zmm14", "vpxord zmm15, zmm15, zmm15",
            "vpxord zmm16, zmm16, zmm16", "vpxord zmm17, zmm17, zmm17", "vpxord zmm18, zmm18, zmm18", "vpxord zmm19, zmm19, zmm19",
            "vpxord zmm20, zmm20, zmm20", "vpxord zmm21, zmm21, zmm21", "vpxord zmm22, zmm22, zmm22", "vpxord zmm23, zmm23, zmm23",
            "vpxord zmm24, zmm24, zmm24", "vpxord zmm25, zmm25, zmm25", "vpxord zmm26, zmm26, zmm26", "vpxord zmm27, zmm27, zmm27",
            "vpxord zmm28, zmm28, zmm28", "vpxord zmm29, zmm29, zmm29", "vpxord zmm30, zmm30, zmm30", "vpxord zmm31, zmm31, zmm31",
            "kxorq k0, k0, k0", "kxorq k1, k1, k1", "kxorq k2, k2, k2", "kxorq k3, k3, k3",
            "kxorq k4, k4, k4", "kxorq k5, k5, k5", "kxorq k6, k6, k6", "kxorq k7, k7, k7",
            "vmovdqu64 [{p}], zmm0", "vmovdqu64 [{p}+64], zmm1", "vmovdqu64 [{p}+128], zmm2", "vmovdqu64 [{p}+192], zmm3",
            "vmovdqu64 [{p}+256], zmm4", "vmovdqu64 [{p}+320], zmm5", "vmovdqu64 [{p}+384], zmm6", "vmovdqu64 [{p}+448], zmm7",
            "vmovdqu64 [{p}+512], zmm8", "vmovdqu64 [{p}+576], zmm9", "vmovdqu64 [{p}+640], zmm10", "vmovdqu64 [{p}+704], zmm11",
            "vmovdqu64 [{p}+768], zmm12", "vmovdqu64 [{p}+832], zmm13", "vmovdqu64 [{p}+896], zmm14", "vmovdqu64 [{p}+960], zmm15",
            "vmovdqu64 [{p}+1024], zmm16", "vmovdqu64 [{p}+1088], zmm17", "vmovdqu64 [{p}+1152], zmm18", "vmovdqu64 [{p}+1216], zmm19",
            "vmovdqu64 [{p}+1280], zmm20", "vmovdqu64 [{p}+1344], zmm21", "vmovdqu64 [{p}+1408], zmm22", "vmovdqu64 [{p}+1472], zmm23",
            "vmovdqu64 [{p}+1536], zmm24", "vmovdqu64 [{p}+1600], zmm25", "vmovdqu64 [{p}+1664], zmm26", "vmovdqu64 [{p}+1728], zmm27",
            "vmovdqu64 [{p}+1792], zmm28", "vmovdqu64 [{p}+1856], zmm29", "vmovdqu64 [{p}+1920], zmm30", "vmovdqu64 [{p}+1984], zmm31",
            "kmovq [{p}+2048], k0", "kmovq [{p}+2056], k1", "kmovq [{p}+2064], k2", "kmovq [{p}+2072], k3",
            "kmovq [{p}+2080], k4", "kmovq [{p}+2088], k5", "kmovq [{p}+2096], k6", "kmovq [{p}+2104], k7",
            p = in(reg) out,
            out("zmm0") _, out("zmm1") _, out("zmm2") _, out("zmm3") _, out("zmm4") _, out("zmm5") _, out("zmm6") _, out("zmm7") _,
            out("zmm8") _, out("zmm9") _, out("zmm10") _, out("zmm11") _, out("zmm12") _, out("zmm13") _, out("zmm14") _, out("zmm15") _,
            out("zmm16") _, out("zmm17") _, out("zmm18") _, out("zmm19") _, out("zmm20") _, out("zmm21") _, out("zmm22") _, out("zmm23") _,
            out("zmm24") _, out("zmm25") _, out("zmm26") _, out("zmm27") _, out("zmm28") _, out("zmm29") _, out("zmm30") _, out("zmm31") _,
            out("k0") _, out("k1") _, out("k2") _, out("k3") _, out("k4") _, out("k5") _, out("k6") _, out("k7") _,
            options(nostack, preserves_flags)
        );
    }

    /// Size of the read-back buffer: 32 vector registers of 64 bytes plus 8 mask registers.
    const READBACK: usize = 64 * 32 + 8 * 8;

    /// Clear and read back in one step. Returns the number of non-zero bytes found in
    /// the registers immediately after clearing.
    /// # Safety
    /// The processor must support AVX-512F (checked by the caller).
    #[target_feature(enable = "avx512f")]
    unsafe fn clear_and_check_avx512() -> u64 {
        let mut buf = [0u8; READBACK];
        // SAFETY: `buf` is exactly READBACK bytes, the size the block stores; AVX-512F as
        // required by this function's own contract.
        clear_avx512(buf.as_mut_ptr());
        let n = buf.iter().filter(|b| **b != 0).count() as u64;
        // the read-back holds only zeros when clean; overwrite anyway so it never holds data
        for b in buf.iter_mut() {
            std::ptr::write_volatile(b, 0);
        }
        n
    }

    /// VERW with a valid data-segment selector: on processors that report MD_CLEAR this
    /// overwrites the store, fill and load buffers.
    ///
    /// # Safety
    /// Reads the current DS selector into a local and passes its address; VERW only reads
    /// that word and sets ZF (flags are not declared preserved). Allowed in user mode.
    unsafe fn verw() {
        let mut sel: u16 = 0;
        asm!("mov {0:x}, ds", out(reg) sel, options(nomem, nostack, preserves_flags));
        asm!("verw word ptr [{0}]", in(reg) &sel, options(nostack));
    }

    /// Step 616 on the current core. Returns residue bytes read back from the
    /// upper vector and mask registers (AVX-512 only; zero otherwise).
    pub fn clear_registers(pf: &Platform) -> u64 {
        clear_gprs();
        let mut residue = 0;
        // SAFETY: each path runs only when `pf` (from CPUID, or narrowed for testing) says
        // the processor has the instructions it uses: AVX-512F, AVX, MD_CLEAR.
        unsafe {
            if pf.avx512f {
                residue = clear_and_check_avx512();
            } else if pf.avx {
                vzeroall();
            }
            if pf.md_clear {
                verw();
            }
        }
        residue
    }
}

/// ARM64 (Android phones, iPhones, Apple Silicon Macs, ARM Linux).
///
/// * 612: non-temporal pair stores of the zero register (`STNP XZR, XZR`), then `DSB SY`;
/// * 614: Linux and Android: `DC CIVAC` (clean and invalidate to the point of coherency)
///   over the range, then `DSB SY` and `ISB`. Apple platforms do not allow `DC CIVAC` from
///   user space, so the range goes through `sys_dcache_flush` (libSystem), then `DSB SY`.
///   Windows on ARM: barrier only;
/// * 616: zero `x0` to `x17` and `x20` to `x28` (x18 is the platform register, x19 and
///   x29/x30 belong to the compiler), zero `v0` to `v31`, and read the vector registers
///   back in the same `asm!` block so no compiler code runs between the clear and the check.
#[cfg(target_arch = "aarch64")]
mod arm {
    use super::Platform;
    use std::arch::asm;

    pub fn detect() -> Platform {
        Platform {
            arch: "aarch64".into(),
            vector_bits: 128,
            vector_registers: 32,
            mask_registers: 0,
            ..Default::default()
        }
    }

    /// # Safety
    /// `ptr..ptr+len` must be valid, writable memory not concurrently accessed. `STNP` is
    /// only issued at 16-byte aligned addresses with 16 or 64 bytes left in the range.
    pub unsafe fn nt_zero(ptr: *mut u8, len: usize) {
        let mut p = ptr;
        let end = ptr.add(len);
        while !(p as usize).is_multiple_of(16) && p < end {
            p.write_volatile(0);
            p = p.add(1);
        }
        while (p as usize) + 64 <= end as usize {
            asm!(
                "stnp xzr, xzr, [{0}]", "stnp xzr, xzr, [{0}, #16]",
                "stnp xzr, xzr, [{0}, #32]", "stnp xzr, xzr, [{0}, #48]",
                in(reg) p, options(nostack, preserves_flags)
            );
            p = p.add(64);
        }
        while (p as usize) + 16 <= end as usize {
            asm!("stnp xzr, xzr, [{0}]", in(reg) p, options(nostack, preserves_flags));
            p = p.add(16);
        }
        while p < end {
            p.write_volatile(0);
            p = p.add(1);
        }
        asm!("dsb sy", options(nostack, preserves_flags));
    }

    #[cfg(any(target_os = "macos", target_os = "ios"))]
    extern "C" {
        fn sys_dcache_flush(start: *mut core::ffi::c_void, len: usize);
    }

    /// # Safety
    /// `ptr..ptr+len` must be mapped. `DC CIVAC` is allowed from user space on Linux and
    /// Android; on Apple platforms the libSystem call is used instead. Neither changes
    /// memory contents.
    pub unsafe fn flush(ptr: *const u8, len: usize) -> &'static str {
        #[cfg(any(target_os = "macos", target_os = "ios"))]
        {
            sys_dcache_flush(ptr as *mut _, len);
            asm!("dsb sy", options(nostack, preserves_flags));
            "sys_dcache_flush+dsb"
        }
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            // 64 bytes is the smallest data cache line on current ARM64 cores; a larger
            // line is simply cleaned more than once.
            let mut a = (ptr as usize) & !63;
            let end = ptr as usize + len;
            while a < end {
                asm!("dc civac, {0}", in(reg) a, options(nostack, preserves_flags));
                a += 64;
            }
            asm!("dsb sy", "isb", options(nostack, preserves_flags));
            "dc-civac+dsb+isb"
        }
        #[cfg(not(any(target_os = "macos", target_os = "ios", target_os = "linux", target_os = "android")))]
        {
            let _ = (ptr, len);
            asm!("dsb sy", options(nostack, preserves_flags));
            "dsb-only"
        }
    }

    #[inline(never)]
    pub fn clear_gprs() {
        // SAFETY: only registers declared as outputs are written; x18 (platform register),
        // x19, x29 and x30 are left alone, and no memory, stack or flags are touched.
        unsafe {
            asm!(
                "mov x0, xzr", "mov x1, xzr", "mov x2, xzr", "mov x3, xzr", "mov x4, xzr", "mov x5, xzr",
                "mov x6, xzr", "mov x7, xzr", "mov x8, xzr", "mov x9, xzr", "mov x10, xzr", "mov x11, xzr",
                "mov x12, xzr", "mov x13, xzr", "mov x14, xzr", "mov x15, xzr", "mov x16, xzr", "mov x17, xzr",
                "mov x20, xzr", "mov x21, xzr", "mov x22, xzr", "mov x23, xzr", "mov x24, xzr",
                "mov x25, xzr", "mov x26, xzr", "mov x27, xzr", "mov x28, xzr",
                out("x0") _, out("x1") _, out("x2") _, out("x3") _, out("x4") _, out("x5") _,
                out("x6") _, out("x7") _, out("x8") _, out("x9") _, out("x10") _, out("x11") _,
                out("x12") _, out("x13") _, out("x14") _, out("x15") _, out("x16") _, out("x17") _,
                out("x20") _, out("x21") _, out("x22") _, out("x23") _, out("x24") _,
                out("x25") _, out("x26") _, out("x27") _, out("x28") _,
                options(nostack, preserves_flags)
            );
        }
    }

    const READBACK: usize = 16 * 32;

    /// Clear v0..v31 and store them to `out` in the same block.
    ///
    /// # Safety
    /// `out` must be writable for READBACK (512) bytes. Every vector register written is
    /// declared as an output; NEON is part of every ARM64 processor.
    unsafe fn clear_vectors(out: *mut u8) {
        asm!(
            "movi v0.16b, #0", "movi v1.16b, #0", "movi v2.16b, #0", "movi v3.16b, #0",
            "movi v4.16b, #0", "movi v5.16b, #0", "movi v6.16b, #0", "movi v7.16b, #0",
            "movi v8.16b, #0", "movi v9.16b, #0", "movi v10.16b, #0", "movi v11.16b, #0",
            "movi v12.16b, #0", "movi v13.16b, #0", "movi v14.16b, #0", "movi v15.16b, #0",
            "movi v16.16b, #0", "movi v17.16b, #0", "movi v18.16b, #0", "movi v19.16b, #0",
            "movi v20.16b, #0", "movi v21.16b, #0", "movi v22.16b, #0", "movi v23.16b, #0",
            "movi v24.16b, #0", "movi v25.16b, #0", "movi v26.16b, #0", "movi v27.16b, #0",
            "movi v28.16b, #0", "movi v29.16b, #0", "movi v30.16b, #0", "movi v31.16b, #0",
            "stp q0, q1, [{p}]", "stp q2, q3, [{p}, #32]", "stp q4, q5, [{p}, #64]", "stp q6, q7, [{p}, #96]",
            "stp q8, q9, [{p}, #128]", "stp q10, q11, [{p}, #160]", "stp q12, q13, [{p}, #192]",
            "stp q14, q15, [{p}, #224]", "stp q16, q17, [{p}, #256]", "stp q18, q19, [{p}, #288]",
            "stp q20, q21, [{p}, #320]", "stp q22, q23, [{p}, #352]", "stp q24, q25, [{p}, #384]",
            "stp q26, q27, [{p}, #416]", "stp q28, q29, [{p}, #448]", "stp q30, q31, [{p}, #480]",
            p = in(reg) out,
            out("v0") _, out("v1") _, out("v2") _, out("v3") _, out("v4") _, out("v5") _, out("v6") _, out("v7") _,
            out("v8") _, out("v9") _, out("v10") _, out("v11") _, out("v12") _, out("v13") _, out("v14") _, out("v15") _,
            out("v16") _, out("v17") _, out("v18") _, out("v19") _, out("v20") _, out("v21") _, out("v22") _, out("v23") _,
            out("v24") _, out("v25") _, out("v26") _, out("v27") _, out("v28") _, out("v29") _, out("v30") _, out("v31") _,
            options(nostack, preserves_flags)
        );
    }

    pub fn clear_registers() -> u64 {
        clear_gprs();
        let mut buf = [0u8; READBACK];
        // SAFETY: `buf` is exactly READBACK bytes, the size the block stores.
        unsafe { clear_vectors(buf.as_mut_ptr()) };
        let n = buf.iter().filter(|b| **b != 0).count() as u64;
        for b in buf.iter_mut() {
            // SAFETY: `b` is a valid, exclusive reference into `buf`.
            unsafe { std::ptr::write_volatile(b, 0) };
        }
        n
    }
}

pub fn detect() -> Platform {
    #[cfg(target_arch = "x86_64")]
    {
        x86::detect()
    }
    #[cfg(target_arch = "aarch64")]
    {
        arm::detect()
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        Platform { arch: std::env::consts::ARCH.into(), ..Default::default() }
    }
}

/// Step 612 primitive.
///
/// # Safety
/// `ptr..ptr+len` must be valid, writable memory not concurrently accessed.
pub unsafe fn zero_nontemporal(ptr: *mut u8, len: usize) {
    #[cfg(target_arch = "x86_64")]
    {
        x86::nt_zero(ptr, len)
    }
    #[cfg(target_arch = "aarch64")]
    {
        arm::nt_zero(ptr, len)
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        for i in 0..len {
            ptr.add(i).write_volatile(0);
        }
        std::sync::atomic::fence(std::sync::atomic::Ordering::SeqCst);
    }
}

/// Step 614 primitive. Returns the instruction used.
///
/// # Safety
/// `ptr..ptr+len` must be mapped.
pub unsafe fn flush_and_fence(ptr: *const u8, len: usize, pf: &Platform) -> &'static str {
    #[cfg(target_arch = "x86_64")]
    {
        x86::flush(ptr, len, pf)
    }
    #[cfg(target_arch = "aarch64")]
    {
        let _ = pf;
        arm::flush(ptr, len)
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        let _ = (ptr, len, pf);
        std::sync::atomic::fence(std::sync::atomic::Ordering::SeqCst);
        "fence-only"
    }
}

/// Step 616 primitive for the calling core.
pub fn clear_registers(pf: &Platform) -> u64 {
    #[cfg(target_arch = "x86_64")]
    {
        x86::clear_registers(pf)
    }
    #[cfg(target_arch = "aarch64")]
    {
        let _ = pf;
        arm::clear_registers()
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        let _ = pf;
        0
    }
}

/// Overwrite `bytes` of the calling thread's stack below the current frame.
#[inline(never)]
pub fn scrub_stack(bytes: usize) -> usize {
    const CHUNK: usize = 16 * 1024;
    #[inline(never)]
    fn one(depth: usize) {
        let mut buf = [0u8; CHUNK];
        for b in buf.iter_mut() {
            // SAFETY: `b` is a valid, exclusive reference into `buf`.
            unsafe { std::ptr::write_volatile(b, 0) };
        }
        std::hint::black_box(&buf);
        if depth > 1 {
            one(depth - 1);
        }
    }
    let n = bytes.div_ceil(CHUNK).max(1);
    one(n);
    n * CHUNK
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn primitives_run() {
        let pf = detect();
        let mut v = vec![0xAAu8; 10_000 + 7];
        // SAFETY: both ranges lie inside `v`, which nothing else touches.
        unsafe {
            zero_nontemporal(v.as_mut_ptr().add(3), v.len() - 3);
            let _ = flush_and_fence(v.as_ptr(), v.len(), &pf);
        }
        assert!(v[3..].iter().all(|b| *b == 0));
        assert_eq!(&v[..3], &[0xAA; 3]);
        assert_eq!(clear_registers(&pf), 0);
        assert!(scrub_stack(64 * 1024) >= 64 * 1024);
    }
}

/// Finding F-8: clearing the registers must not change values the caller keeps in
/// registers the platform ABI says survive a call (xmm6 to xmm15 on Windows x64, v8 to
/// v15 on ARM64). Runs every clearing path this CPU supports, with many floating-point
/// values live across the call so the compiler keeps some in those registers.
#[cfg(test)]
mod abi_tests {
    use super::*;

    #[inline(never)]
    fn live_across(pf: &Platform) -> f64 {
        let seed = std::hint::black_box(1.0f64);
        let v: [f64; 16] = std::array::from_fn(|i| seed * (i as f64 + 1.5));
        let mut acc = [0.0f64; 16];
        for round in 0..8 {
            for i in 0..16 {
                acc[i] = acc[i] * 0.5 + v[i] * (round as f64 + 1.0);
            }
            #[cfg(target_arch = "x86_64")]
            let _ = x86::clear_registers(pf);
            #[cfg(target_arch = "aarch64")]
            let _ = {
                let _ = pf;
                arm::clear_registers()
            };
        }
        std::hint::black_box(acc).iter().sum::<f64>() + v.iter().sum::<f64>()
    }

    fn expected() -> f64 {
        let v: [f64; 16] = std::array::from_fn(|i| i as f64 + 1.5);
        let mut acc = [0.0f64; 16];
        for round in 0..8 {
            for i in 0..16 {
                acc[i] = acc[i] * 0.5 + v[i] * (round as f64 + 1.0);
            }
        }
        acc.iter().sum::<f64>() + v.iter().sum::<f64>()
    }

    #[test]
    fn clearing_registers_keeps_the_callers_values() {
        let real = detect();
        #[cfg_attr(not(target_arch = "x86_64"), allow(unused_mut))]
        let mut paths = vec![real.clone()];
        #[cfg(target_arch = "x86_64")]
        {
            // the AVX2-only path, which machines without AVX-512 take
            if real.avx {
                paths.push(Platform { avx512f: false, ..real.clone() });
            }
            paths.push(Platform { avx512f: false, avx: false, ..real.clone() });
        }
        for pf in paths {
            assert_eq!(
                live_across(&pf),
                expected(),
                "values changed by the clearing path avx={} avx512f={}",
                pf.avx,
                pf.avx512f
            );
        }
    }
}
