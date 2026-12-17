# Verified contact: conformance suite

`crates/sentinel-core/testdata/conformance.json` is a fixed set of signed objects and the answers a conforming device gives for each. It covers the four formats a device checks: the institution registry, the Sender Pass, the contact beacon and the emergency stop notice (docs/FORMATS.md, docs/spec/verified-contact.md).

## File

| Field | Meaning |
|---|---|
| `format` | 1 |
| `root` | The registry root public key a device pins (hybrid: P-256 and ML-DSA-65) |
| `registry`, `registry_time` | A signed registry, valid at `registry_time`, used as the context for pass, beacon and stop cases |
| `cases[]` | `id`, `what` (in words), `kind` (`registry`, `pass`, `beacon`, `stop`), `input` (the signed object as JSON), `now` (device time), and per kind: `last_serial` (registry: highest serial accepted before); `channel`, `enrolled` (64 hex), `address`, `seen` (pass: the channel it arrived on, the device's enrollment secret with the institution, the address it was sent to, nonces already accepted); `expect`: `ok` or a refusal code from docs/FORMATS.md section 1 |

A case passes when the implementation's answer equals `expect`. An implementation that cannot parse an input answers `malformed`.

## Running it

- This implementation: `cargo run -p sentinel-core --example conformance -- check crates/sentinel-core/testdata/conformance.json` prints one line per case and exits non-zero on any difference; `cargo test -p sentinel-core --test conformance` runs it in the gate, also against a freshly generated suite, and checks that a wrong answer is reported.
- Another implementation: read the file, check each case with its own code, compare with `expect`.

## What it covers and what it does not

Covered: valid objects of each kind; edits after signing; unknown and revoked keys; another root; rollback, expiry and not-yet-valid times; unknown format numbers; duplicate institutions; pass replay, wrong channel, wrong member, address binding with case and spaces, non-canonical nonce, unknown institution; beacon windows over five minutes and unordered fingerprints; stop notices signed by a signing key, reaching another institution's key, edited or empty.

Not covered yet: federated registry bundles (their tests are in `sentinel-trust` and `tests/federated.rs`), agent passes (format 2), and the member-facing verdicts built on top of these checks. The suite was made by this implementation, so it shows consistency, not independent agreement: a second implementation written from the spec alone is what would show the spec is complete. **GAP**: no second implementation exists.
