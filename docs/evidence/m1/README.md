# Milestone 1 evidence pack

What the Milestone Agreement asks for ("Test report and recordings, ARM64 erasure log, format specifications, threat model") and where each item is.

| Agreement item | Document or log | State |
|---|---|---|
| Test report covering every (verify) item | [docs/M1-FEASIBILITY-REPORT.md](../../M1-FEASIBILITY-REPORT.md) | Written. Every item has a result; device recordings for V1, V3, V4 and E2 are pending hardware |
| Recordings | `recordings/` (to be added) | Pending: iPhone with an Apple Developer account; Android ARM64 phone |
| ARM64 erasure log, Apple Silicon | [apple-silicon-erasure.log](apple-silicon-erasure.log) | Done (GitHub macos-26-arm64, run 48676721548) |
| ARM64 erasure log, phone | [android-real-phones.log](android-real-phones.log) | Done on three real ARM64 phones (Pixel 9, Galaxy S24, moto g(30)) in Firebase Test Lab: erasure with read-back, locked memory, ring-time check. Emulator results: [android-emulator.log](android-emulator.log). iPhone pending |
| Data formats | [docs/FORMATS.md](../../FORMATS.md) | Done: registry entry, Sender Pass, beacon, chain event, erasure receipt, advisories, each with a version number; checked by a second implementation in CI (`scripts/check-format-vectors.py`) |
| Threat model | [docs/THREAT-MODEL.md](../../THREAT-MODEL.md) | Done: 25 threats, including spoofing (T-1, T-4), replay (T-3, T-5), relay abuse (T-23), beacon timing (T-21, T-22) and lost phones (T-24) |
| Scope for milestones 2 to 5 | [docs/M1-SCOPE-CONFIRMATION.md](../../M1-SCOPE-CONFIRMATION.md) | Written, with targets for milestone 2 and 5 sign-off; needs Project ROBZ's signature |

Findings opened by the milestone 1 tests: F-9 (phone arena size) in [docs/FINDINGS.md](../../FINDINGS.md).
