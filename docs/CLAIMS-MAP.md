# Design steps mapped to code

BUILT = runs and is tested here. PARTIAL = part built, the rest named. NOT BUILT = nothing yet. The design document is the Sentinel Solution Design (December 2026); step numbers follow it.

| Step | Design wording (short) | State | Where | Differences from the design wording |
|---|---|---|---|---|
| S1 | Item copied into page-locked memory that cannot swap | BUILT | `sentinel-erasure/src/arena.rs`, `gate.rs` | Locked with `VirtualLock` or `mlock`. On iOS and Android the OS may refuse to lock a large region; the report records `locked_in_ram` per item and the engine does not yet refuse unlocked runs |
| S2 | Claimed identity from names, sender, links, callback numbers, matched to a signed registry | BUILT | `sentinel-core/src/origin.rs` | Word-list matching, no on-device model yet. Logos in email are not read |
| S3 | Proof ranked: Sender Pass, DKIM with DMARC and BIMI, STIR/SHAKEN A, contact key | PARTIAL | `origin.rs`, `sentinel-trust/src/pass.rs` | BIMI and contact keys not used. DKIM and STIR results must be supplied by the platform layer; this code does not verify DKIM signatures itself |
| S4 | Claim versus proof: none, unproven, contradicted | BUILT | `origin.rs::delta` | A fourth tier, Proven, is reported when the claim is proven. Routing signals (sender domain, links) are notes, not contradictions, once the sender is proven |
| S5 | Pairwise secret, token HMAC(K, epoch, channel, origin), signed per-minute filter, fetched through an oblivious relay, 32-bit fingerprints | PARTIAL | `sentinel-core/src/beacon.rs`, `crates/sentinel-beacon-svc`, Android `BeaconFetcher` | Filter is a sorted fingerprint list (4 bytes per contact), not a fuse filter. Enrollment links and the institution service are built. **The oblivious relay is not built: the app fetches directly**, which exposes the device IP to the institution |
| S6 | HMAC tokens under a RAM-only rotating key, stages, chain score, crypto-shredding | BUILT | `sentinel-core/src/chain.rs`, `sentinel-erasure/src/keystore.rs` | Keys live in a separate locked mapping and are read back after destruction. Events hold tokens, stage bits, channel and tier only |
| S7 | Friction at the point of harm with a verified safe route | PARTIAL | `engine.rs::check_action` | Engine decision built and tested; the platform hooks (link taps, dialer, payment pages) are not |
| S8 | Zero, verify, then notify or drop; signed erasure receipt; epoch key destroyed at window end | BUILT | `gate.rs`, `engine.rs::SignedReceipt` | The result can only be obtained after the read-back passes, which is how "nothing notifies first" is enforced. Register clear covers general and vector registers; ARM64 code is not yet run on a phone |
| S9 | Guardian alert with tier and counts only | PARTIAL | `guardian.rs`, `sentinel-relay-svc`, `desktop/src/guardian.rs` | Alerts carry risk, stage, action kind, channel count, time and daily counts, sealed to the guardian; counts are signed, not yet proven with zero-knowledge proofs; mobile screens not built |
| S10 | Threshold publication of fingerprints after k reports | NOT BUILT | | |
| Pass | Zero-knowledge Trusted Sender Pass | PARTIAL | `sentinel-trust/src/pass.rs` | Signed pass bound to epoch, recipient commitment, channel and nonce. The zero-knowledge form is planned for milestone 5 |
| Registry root | | BUILT | `sentinel-trust/src/registry.rs`, `hybrid.rs` | Signed with P-256 and ML-DSA-65 together; serial rollback and expiry refused |
