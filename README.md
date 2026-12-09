# Project ROBZ Sentinel

Consumer protection against bank, card and payment impersonation on phones, tablets and PCs.

Sentinel compares **who a call, text, email or link claims to be** with **who it can be proven to be**. When the two differ, it can ask the claimed institution privately whether it really made the contact (the contact beacon). It links events across channels without keeping a history, and it adds friction at the moment of harm (opening the link, calling back, paying). Every item is inspected in locked memory, and that memory is erased and read back before anything rings or notifies.

Confidential. Internal working repository.

## Status

This repository holds the **shared Rust core** that the Android, iOS and desktop apps will call. The apps are not built yet. Progress is tracked by milestone in [docs/MILESTONE-STATUS.md](docs/MILESTONE-STATUS.md), and each design step is mapped to code in [docs/CLAIMS-MAP.md](docs/CLAIMS-MAP.md).

| Step | What it does | State |
|---|---|---|
| S1 Locked intake | Item copied into a RAM-locked arena; all inspection memory comes from it | Built |
| S2 Asserted identity | Names, aliases, sender, lookalike link domains, matched to the signed registry | Built (word-list baseline) |
| S3 Proven identity | Sender Pass, DKIM with DMARC alignment, STIR/SHAKEN A, contact beacon | Built (the platforms must supply DKIM and STIR results) |
| S4 Impersonation delta | Proven, unproven or contradicted, with the reasons | Built |
| S5 Contact beacon | Pairwise-keyed tokens, signed per-minute filter, device-side check | Built (the relay transport and enrollment UI are not) |
| S6 Cross-channel chain | Keyed tokens under RAM-only epoch keys, stage labels, risk score | Built |
| S7 Harm-point interlock | Allow, warn or hold, with the institution's real number | Built (the platform hooks are not) |
| S8 Erase before settle | Zero, flush, stack scrub, register clear, read-back, signed receipt | Built on x86-64; ARM64 code compiles, runs in CI on Apple Silicon |
| S9 Guardian signal | Tier-only alert flag | Flag only |
| S10 Threshold intel | | Not started |

## Layout

```
crates/sentinel-trust    signatures (P-256, ML-DSA-65, hybrid), registry, Sender Pass
crates/sentinel-erasure  locked arena, domain allocator, erase-before-settle gate, key store
crates/sentinel-core     the engine: S2 to S7, beacon, chain, worked example
crates/sentinel-cli      `sentinel demo`, `sentinel check`
docs/                    status, claims map, provenance, threat model
```

## Run it

Windows (GNU toolchain) needs the portable MinGW on `PATH` for tests: `export PATH="$LOCALAPPDATA/robz-tools/mingw64/bin:$PATH"`.

```
cargo test --workspace
cargo run --release -p sentinel-cli -- demo
cargo run --release -p sentinel-cli -- check --channel sms --from "+1 555 0199" --body "Harbor Financial: unusual activity, call 555-0100"
cargo run --release -p sentinel-cli --features fault-injection -- faults
```

`sentinel demo` runs the worked example from the solution design (scam text, spoofed call, lookalike link) and the control cases (real calls and emails must pass), and exits non-zero if any check fails. All institutions, numbers and domains in the samples are fictional.

## Rules for this repository

- Every refusal carries a reason code, and tests assert the code.
- Nothing that inspects content may run outside `Gate::inspect`. The result leaves the gate only after the erasure is read back.
- Code taken from Project ROBZ is listed in [docs/PROVENANCE.md](docs/PROVENANCE.md). A security fix to that code lands in both repositories.
- Do not claim hardware protection this build does not have: the arena is locked RAM, not encrypted memory.
