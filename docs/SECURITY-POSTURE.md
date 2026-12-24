# Security posture

A one-page summary for security reviewers, with links to the evidence. Status words: **Built** (in the code and tested), **Partial**, **GAP** (not done, with what closes it).

## What Sentinel is

A member-side app: Sentinel runs on the member's own phone or computer and checks calls, texts, email, chat and links there. It never runs on the institution's staff devices or networks. The institution runs one service (the beacon service) inside its own controls. Sentinel works alongside enterprise security vendors and replaces none of them (docs/ENTERPRISE-COEXISTENCE.md).

## Design commitments

| Commitment | How | Status |
|---|---|---|
| Message content never leaves the device | Every check runs on the device in a locked memory arena that is erased and read back before a result is shown; signed erasure receipts | **Built** (docs/THREAT-MODEL.md T-12, T-14) |
| Proof, not guessing | Signed registry, contact beacons, Sender Passes, signed enrollment links, safe codes; refusal codes for every failure | **Built** (docs/FORMATS.md) |
| A breach at the institution cannot reach members through phones | Per-member limits, spike pause, kill switch without a resume route, emergency stop notices, security events without member data | **Built** (docs/BREACH-CONTAINMENT.md) |
| Fail safe | With the service unreachable, protection keeps running and warns more, never vouches more | **Built** in the engine (docs/RESILIENCE.md) |
| Small attack surface | Inventory of exported components, permissions, listeners, unsafe code and update channels | **Built** (docs/ATTACK-SURFACE.md) |
| No update channel can run code | Data updates are signed and can only add warnings or remove trust | **Built**; registry signing moving to 2 of 3 signers (**Partial**, docs/spec/verified-contact.md) |

## Testing

| Practice | Status |
|---|---|
| Worked example of every behaviour, with controls a genuine institution must pass | **Built** (`sentinel demo`) |
| Fault injection: the erasure gate must refuse two injected faults | **Built** (`sentinel faults`) |
| Fuzzing of every parser that takes outside input | **Built**: mutation fuzzing in the ordinary tests (engine and signed formats in `crates/sentinel-core/tests/fuzz.rs`; browser native host framing and requests in `desktop/src/native_host.rs`, 20,000 mutated streams), and 15 coverage-guided libFuzzer targets in `fuzz/` including raw mail, IMAP server replies, QR images, oblivious HTTP and the app boundary (docs/ASSURANCE.md section 1; first campaigns found 2 real defects in third-party parsers, both fixed: F-22, F-25). **Partial**: campaigns run on this development PC when started; no dedicated runner (GAP, docs/ASSURANCE.md section 6) |
| Format test vectors any implementation can check | **Built** (`testdata/format-vectors.json`) |
| Published known-answer and edge-case vectors for the primitives as we call them | **Built**: NIST ACVP ML-DSA signature verification (30), Project Wycheproof ECDSA P-256 through our own verifier (262) and AES-256-GCM (66), all agreeing (docs/audit/CRYPTO-AUDIT-PACK.md) |
| Security scans on every change: secrets, undocumented `unsafe`, attack surface drift, insecure storage, cryptography inventory, open-source notices | **Built** (`scripts/assurance/scan.py all`, part of the local gate; docs/ASSURANCE.md section 2) |
| Known vulnerabilities in dependencies | **Built**: Rust crates of both workspaces through `cargo audit` (RustSec), the Android app's 84 release runtime libraries through the OSV database; each advisory present needs a written review with a review-by date (`assurance/advisories-reviewed.json`). GAP: the browser extension's test-only npm packages are not checked |
| Mutation testing of the security-critical code | **Partial**: `sentinel-trust` run (one real gap found and fixed, F-21); `sentinel-core`, `sentinel-zk`, `sentinel-erasure` need a dedicated runner (docs/ASSURANCE.md section 3) |
| Internal adversarial review, findings register | **Built** (docs/FINDINGS.md) |
| Device tests on Android emulator, iPhone Simulator, real Android phones | **Partial**: paused with GitHub Actions until 1 January 2027 |

## Releases

| Item | Status |
|---|---|
| Reproducible build check for the Rust components | **Built** (`scripts/repro-check.sh` builds the command-line tool and both services twice in separate folders, with build paths mapped to fixed names, and compares SHA-256). First run on this PC (Windows, GNU toolchain): every loaded section (code, data, read-only data, unwind and relocation tables) was identical; the files differed only in the header time stamp and in the linker's symbol table, which is not loaded at run time. The check now builds without the time stamp and without the symbol table, and on its second run all three binaries were byte for byte identical (16 December 2026). GAP: release builds that ship are not yet stripped the same way, and the check has not run on Linux or macOS |
| Software bill of materials | **Built**: CycloneDX 1.5 (`assurance/sbom.cdx.json`) for both Rust workspaces and the Android libraries, regenerated and diffed by every scan, with a licence policy. GAP: a copy attached to each tagged release (there are no releases yet) |
| Signed releases | **GAP**: needs code-signing certificates (Windows, Apple) and the Play signing key |
| Production registry root and institution keys in an HSM, key ceremony | **GAP** (docs/BREACH-CONTAINMENT.md, section 5) |

## Outside review

| Item | Status |
|---|---|
| Independent cryptography audit | **GAP**: milestone 6; the federated registry construction is flagged for it |
| Independent app security audit and penetration test | **GAP**: milestone 6. Ready for the auditors: docs/audit/ (scope packs, request for proposal, self-assessments against OWASP MASVS and ASVS, internal penetration test of the pilot test environment) |
| SOC 2 for the hosted service | **GAP** |
| Vulnerability disclosure policy | **Built** (SECURITY.md, 90 days); contact mkallberg@projectrobz.com; the counsel review of the safe-harbor paragraph is **GAP** |
