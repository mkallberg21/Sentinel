# Provenance of code taken from Project ROBZ

Source: `mkallberg21/ROBZ`, branch `pqc-scoping`, commit `0cca9ad` (December 9, 2026). The copied files had no uncommitted changes at that commit.

| Sentinel file | ROBZ source | Changes |
|---|---|---|
| `crates/sentinel-erasure/src/arena.rs` | `crates/robz-erasure/src/arena.rs` | Arena is reset after each verified erasure instead of retired per job; an allocation that does not fit falls back to the system heap and is counted as overflow (ROBZ returned null, which aborts); a buffer from outside the arena that grows during an inspection stays outside and is counted; `release` added so a dropped gate frees the arena |
| `crates/sentinel-erasure/src/cpu.rs` | `crates/robz-erasure/src/cpu.rs` | x86-64 code unchanged. New ARM64 module: `STNP` zero stores, `DC CIVAC` (Linux, Android) or `sys_dcache_flush` (Apple) flush, general and `v0` to `v31` register clear with read-back in one `asm!` block |
| `crates/sentinel-erasure/build.rs` | `crates/robz-erasure/build.rs` | Domain string and variable name only |
| `crates/sentinel-trust/src/pq.rs` | `crates/robz-core/src/pq.rs` | Domain separation strings; hex check moved into this crate |
| `crates/sentinel-trust/src/sig.rs` | `crates/robz-core/src/sig.rs`, `crates/robz-stmt/src/sig.rs` | Signing and verification both on p256 0.14 (ROBZ keeps 0.13 for its zkVM); certificate type not taken |
| `crates/sentinel-trust/src/lib.rs` (`canon`, `h256`, `canonical_hex`) | `crates/robz-stmt/src/lib.rs`, `crates/robz-stmt/src/sig.rs` | `hmac256` and `Reason` added |
| `crates/sentinel-zk/src/lib.rs` (copied later, from commit `19a5928`) | `crates/robz-zk/src/lib.rs` | Pedersen and Bulletproofs scheme only (the STARK backend and the ROBZ statements were not taken); domain strings changed to `sentinel-zk`, so a proof made for one product never verifies in the other. Used for the guardian's proven daily band (`guardian.rs`) |

Patterns reused without copying code: the signed registry with revocation (ROBZ `registry.rs`, `rootkey.rs`), the measured erasure routine (ROBZ `erasure.rs`, `domain.rs`), and fail-closed gating with reason codes.

## Rules

- A security fix to any file above lands in both repositories, in the same week.
- The erasure measurement is a hash of this crate's own source, so it differs from ROBZ's even where the code is the same.
- When both products are in production, move the shared pieces into one versioned core crate that both repositories pin, and delete the copies. Copied security code drifts and would need a separate audit per copy.
- Ownership of the copied code follows the Project ROBZ agreement. Confirm with counsel before Sentinel is licensed separately.
