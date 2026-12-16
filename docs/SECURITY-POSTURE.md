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
| Mutation fuzzing of every parser that takes outside input | **Built** for the engine and signed formats (`crates/sentinel-core/tests/fuzz.rs`); mail, native host framing and QR decoding **GAP**; coverage-guided fuzzing on Linux CI **GAP** |
| Format test vectors any implementation can check | **Built** (`testdata/format-vectors.json`) |
| Internal adversarial review, findings register | **Built** (docs/FINDINGS.md) |
| Device tests on Android emulator, iPhone Simulator, real Android phones | **Partial**: paused with GitHub Actions until 1 January 2027 |

## Releases

| Item | Status |
|---|---|
| Reproducible build check for the Rust components | **Built** (`scripts/repro-check.sh` builds the command-line tool and both services twice in separate folders, with build paths mapped to fixed names, and compares SHA-256). First run on this PC (Windows, GNU toolchain): every loaded section (code, data, read-only data, unwind and relocation tables) was identical; the files differed only in the header time stamp and in the linker's symbol table, which is not loaded at run time. The check now builds without the time stamp and without the symbol table, and on its second run all three binaries were byte for byte identical (16 December 2026). GAP: release builds that ship are not yet stripped the same way, and the check has not run on Linux or macOS |
| Software bill of materials | **GAP**: generate per release from `Cargo.lock` and the Gradle lockfile |
| Signed releases | **GAP**: needs code-signing certificates (Windows, Apple) and the Play signing key |
| Production registry root and institution keys in an HSM, key ceremony | **GAP** (docs/BREACH-CONTAINMENT.md, section 5) |

## Outside review

| Item | Status |
|---|---|
| Independent cryptography audit | **GAP**: milestone 6; the federated registry construction is flagged for it |
| Independent app security audit and penetration test | **GAP**: milestone 6 |
| SOC 2 for the hosted service | **GAP** |
| Vulnerability disclosure policy | **Built** (SECURITY.md, 90 days); contact mkallberg@projectrobz.com; the counsel review of the safe-harbor paragraph is **GAP** |
