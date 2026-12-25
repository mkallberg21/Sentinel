# Cryptography audit pack

For the independent cryptography audit (milestone 6). It lists every cryptographic construction in Sentinel, where it is specified, where the code is, which tests and fixed vectors check it, what we already know is weak or unfinished, and the questions we most want answered. Everything here points at files in this repository; nothing in it is a claim that has been reviewed by anyone outside Project ROBZ.

Status words as elsewhere: **Built** (in the code and tested), **Partial**, **GAP** (not done, with what closes it).

## 1. How to start

| Step | Command or file |
|---|---|
| Build and run every test | `cargo test --workspace --no-fail-fast` (Rust toolchain pinned in `rust-toolchain.toml`) |
| See every behaviour end to end, with controls | `cargo run --release -p sentinel-cli -- demo` (the worked example; every check prints) |
| Fixed format vectors any implementation must reproduce | `crates/sentinel-core/testdata/format-vectors.json`, checked by `crates/sentinel-core/tests/format_vectors.rs` |
| Conformance suite for the Verified Contact standard | `crates/sentinel-core/testdata/conformance.json`, `crates/sentinel-core/tests/conformance.rs` |
| Published known-answer and edge-case vectors run as tests | NIST ACVP ML-DSA sigVer (`crates/sentinel-trust/tests/acvp_mldsa.rs`, 30 cases), Project Wycheproof ECDSA P-256 through our own verifier (`crates/sentinel-trust/tests/wycheproof_p256.rs`, 262 cases) and AES-256-GCM (`crates/sentinel-core/tests/wycheproof_aes_gcm.rs`, 66 cases), Certificate Transparency tree vectors (`transparency.rs`), Twilio's webhook signature vectors from its own validator tests (`crates/sentinel-beacon-svc/src/connectors.rs` unit tests) |
| Every domain-separation label and where it is made | `python scripts/audit/labels.py` (43 labels today; `--check` fails if one label is made in two crates) |
| Inventory of algorithms, crates and versions, with every file that uses each | `assurance/cbom.json` (regenerated and diffed by `python scripts/assurance/scan.py cbom`) |
| Known problems in our own work, with evidence | docs/FINDINGS.md |
| Threat model | docs/THREAT-MODEL.md |
| Data formats, byte for byte | docs/FORMATS.md |
| The open standard (registry, beacon, pass, federation) | docs/spec/verified-contact.md |

## 2. Primitives and libraries

From `assurance/cbom.json`. We wrote no primitive ourselves; every one comes from a published crate.

| Algorithm | Crate and version | Used for |
|---|---|---|
| ECDSA P-256 with SHA-256, deterministic nonces (RFC 6979) | `p256` 0.14.0 | institution keys, Sender Pass, beacon, erasure receipts, device keys, reporter keys, advisories, stop notices, subscription tokens, transparency log and witnesses |
| ECDH P-256 | `p256` 0.14.0 | guardian alert sealing, caller verification |
| ML-DSA-65 and ML-DSA-87 (FIPS 204), hedged, context string `sentinel-pq-sig/v1` | `fips204` 0.5.1 | the post-quantum half of the registry root and federated signer signatures |
| SHA-256 | `sha2` 0.10.9 and 0.11.3 | hashes, key ids, commitments |
| HMAC-SHA-256, parts length-prefixed (8-byte big-endian) | `hmac` 0.12.1 and 0.13.0 | key derivation (HKDF extract and expand written out with HMAC), beacon tokens, tags, keyed fingerprints, safe codes |
| AES-256-GCM | `aes-gcm` 0.10.3 and 0.11.1 | guardian alerts, the institution service's sealed state |
| HPKE (X25519, HKDF-SHA-256, AES-128-GCM), RFC 9180, inside Oblivious HTTP (RFC 9458) and Binary HTTP (RFC 9292) | `ohttp` 0.8.0, `bhttp` | requests from devices through the oblivious relay |
| Pedersen commitments and Bulletproofs range proofs over Ristretto255 | `bulletproofs` 5.0.0 (on `curve25519-dalek` 4.1.3) | guardian daily summaries |
| Salted HMAC rounds (100,000) | `hmac` | the family code word (`crates/sentinel-core/src/challenge.rs`) |
| Randomness | operating system generator through `rand` 0.8 (`OsRng`, and `thread_rng`, which is ChaCha12 seeded from the OS) | keys, nonces, salts, secrets |

Two versions of `sha2`, `hmac` and `aes-gcm` are in the tree because `p256` 0.14 needs the newer digest traits; both are the RustSec-clean releases (`python scripts/assurance/scan.py advisories`). One reviewed advisory touches cryptography: RUSTSEC-2026-0620 (`curve25519-dalek` AVX-512 backend), judged not affected because that backend is built only on nightly compilers; the reasoning is in `assurance/advisories-reviewed.json`.

## 3. Constructions

Each row: what it is, the specification, the code, the tests, and what we know.

### 3.1 Common encoding (canonical JSON, hex, HMAC framing)

- **Spec:** docs/FORMATS.md section 1.
- **Code:** `sentinel_trust::canon`, `canonical_hex`, `hmac256`.
- **Tests:** `format_vectors.rs` (byte-exact), `fuzz/` targets `registry`, `sender_pass`, `beacon_stop`, `advisories` (accept only exactly what was signed).
- **We want checked:** that canonical JSON as `serde_json` writes numbers (floats in particular) cannot give two byte strings for one value across platforms; that refusing upper-case hex closes every dual-encoding path.

### 3.2 Signatures and domain separation

- **Spec:** docs/FORMATS.md sections 2 and 3.
- **Code:** `crates/sentinel-trust/src/{sig.rs, pq.rs, hybrid.rs}`; labels from `scripts/audit/labels.py`.
- **Tests:** Wycheproof ECDSA P-256 vectors through `sig::verify` (173 valid accepted, 89 invalid refused, including r and s edge values and wrong lengths); `hybrid::tests::each_half_binds_the_body_by_itself` (F-21), `pq.rs` parameter-set and relabel tests, mutation testing of `sentinel-trust` (docs/ASSURANCE.md section 3).
- **Known:** F-5 (a hybrid key once accepted any kind; now limited to `registry` and `registry-quorum`). Every production signing call goes through a message function that starts with its label; the label script lists them.
- **Known-answer tests:** `crates/sentinel-trust/tests/acvp_mldsa.rs` checks the `fips204` verifier at the exact interface we use (pure ML-DSA-65 and ML-DSA-87 with a context string) against NIST's ACVP sigVer vectors: 30 cases, 6 valid and 24 that must be refused, all agree. Signing is not covered by fixed vectors because our signatures are hedged (randomized); NIST's deterministic sigGen vectors would need the crate's internal interface.
- **We want checked:** the hybrid combiner (both halves must verify; the ML-DSA half signs the classical key id as well); that no two labels can collide as prefixes (`sentinel-pq-sig/v1` is an ML-DSA context string, the others are message prefixes).

### 3.3 Registry (single root)

- **Spec:** docs/FORMATS.md section 4; docs/spec/verified-contact.md section 4.
- **Code:** `crates/sentinel-trust/src/registry.rs`.
- **Tests:** `format_vectors.rs`; rollback, expiry, not-yet-valid and revocation in `crates/sentinel-core/tests/offline.rs` and the worked example; `Durable` keeps the highest serial across restarts (F-6).
- **Known:** an expired registry still loads at start so protection keeps running, with every proof cleared (docs/RESILIENCE.md). The production root key ceremony has not happened (docs/KEY-CEREMONY.md; rehearsed on SoftHSM only).

### 3.4 Federated registry: k-of-n signers, transparency log, witnesses (the main item)

- **Spec:** docs/spec/verified-contact.md section 9, including the security argument (9.4) and what it does not stop.
- **Code:** `crates/sentinel-trust/src/transparency.rs`; engine `Sentinel::resume_federated`, `update_registry_federated`; CLI `sentinel registry quorum-*`.
- **Tests:** RFC 9162 tree hashing against the Certificate Transparency reference vectors; every inclusion and consistency proof for trees of 1 to 40 leaves with wrong-leaf, wrong-index, wrong-size, truncated-path and forked-history controls; `crates/sentinel-core/tests/federated.rs`; `crates/sentinel-cli/tests/federated_release.rs`.
- **Known GAP:** devices do not gossip checkpoints; no log monitor; witnesses run inside one command in development; apps do not pin a federation policy yet (none exists until the signers and witnesses do).
- **We want checked:** the whole construction against its stated argument; the consistency-proof bundle (`consistency` keyed by every earlier size); the first-use and policy-pinning path; whether k-of-n plus witnesses is sound when the same operator runs several roles.

### 3.5 Enrollment and the contact beacon

- **Spec:** docs/FORMATS.md section 6; docs/spec/verified-contact.md sections 5 and 6.
- **Code:** `crates/sentinel-core/src/beacon.rs` (labels `sentinel-enroll/v2`, `sentinel-beacon/v1`, `sentinel-beacon-agent/v1`); institution side `crates/sentinel-beacon-svc`.
- **Tests:** the worked example (beacon checks with controls), `crates/sentinel-beacon-svc/tests/service.rs`, the pilot test environment (`scripts/pilot-test-env.py`: CONFIRMED for the real call, NOT CONFIRMED for a spoof of the same number).
- **Known:** F-4: a contact the institution did not make shows CONFIRMED about 6n / 2^32 of the time (n contacts in the filter's window), stated in the format doc. Enrollment links are signed by a registry-listed key with a short expiry, because an unsigned link let a texted link plant a scammer's secret (docs/ATTACK-SURFACE.md).
- **We want checked:** the false-confirmation bound; the per-minute token derivation and the window the device accepts; that a beacon's filter reveals nothing about which members were contacted.

### 3.6 Sender Pass

- **Spec:** docs/FORMATS.md section 5.
- **Code:** `crates/sentinel-trust/src/pass.rs` (labels `sentinel-pass/v1`, `sentinel-recipient/v1`).
- **Tests:** `format_vectors.rs`, fuzz target `sender_pass`, replay across restarts (F-6).
- **We want checked:** recipient binding by keyed hash; nonce replay window.

### 3.7 Emergency stop notices and revocation

- **Spec:** docs/BREACH-CONTAINMENT.md section 3.1; docs/FORMATS.md.
- **Code:** `crates/sentinel-trust/src/stop.rs` (`sentinel-stop/v1`), engine `stopped_secrets` (`sentinel-stopped-secret/v1`).
- **Tests:** `crates/sentinel-relay-svc/tests/breach.rs`, `crates/sentinel-beacon-svc/tests/containment.rs`, Android device test (revocation honoured offline).
- **We want checked:** that an older app that cannot parse a stop notice fails safe; that a stop cannot be replayed to deny service longer than intended.

### 3.8 Safe code

- **Spec and limits:** docs/SAFE-CODE.md.
- **Code:** `crates/sentinel-core/src/safecode.rs`: `HMAC-SHA256(K, "sentinel-safe-code/v1" || institution || step)`, first 8 bytes modulo 1,000,000, 30-second steps, four steps accepted, compared in constant time.
- **Tests:** `crates/sentinel-core/tests/safe_code.rs`, `crates/sentinel-beacon-svc/tests/safe_code.rs`.
- **Known:** relay by a scammer who calls the institution at the same time is not prevented by cryptography (stated in the doc and the API contract).

### 3.9 Member verification to the contact centre

- **Code:** `crates/sentinel-core/src/member_verify.rs` (labels `sentinel-member-key/v1`, `sentinel-member-verify/v1`, `sentinel-member-answer/v1`), `crates/sentinel-core/src/ask.rs` (`sentinel-ask/v1`, `sentinel-ask-id/v1`), service `crates/sentinel-beacon-svc/src/member_verify.rs`.
- **Tests:** `crates/sentinel-beacon-svc/tests/member_verify.rs`, `crates/sentinel-relay-svc/tests/member_forward.rs`.
- **We want checked:** the device-bound key registration (HMAC proof from the enrollment secret plus the per-minute tag), the 72-hour wait for new keys, and that the per-minute tag cannot link a member across minutes for the Sentinel service.

### 3.10 Guardian alerts and daily summaries

- **Spec:** docs/GUARDIAN.md (Security; Daily summaries).
- **Code:** `crates/sentinel-core/src/guardian.rs`: P-256 ECDSA by the device, sealed to the guardian with P-256 ECDH, HKDF (HMAC) with the ephemeral and guardian keys as salt and the mailbox in the info, AES-256-GCM, padded to 4,096 bytes; pairing comparison code = SHA-256 over both public keys, modulo 1,000,000. Summaries carry a Bulletproofs range proof (`crates/sentinel-zk`) bound to mailbox, sequence and minute.
- **Tests:** Wycheproof AES-256-GCM vectors for the cipher and parameters used (39 valid, 27 invalid); `guardian.rs` unit tests (band boundaries, relabelled bands, moved proofs, missing proofs), fuzz targets `guardian` and `range_proof`.
- **Known:** the proof shows the band fits committed counts, not that the counts are true (stated in GUARDIAN.md).
- **We want checked:** the pairing code has no commitment step. It protects only because the device's key travels sealed to the guardian's key, which reached the device in person; please confirm no path lets the relay see the device key before the codes are compared (if it could, a substituted key could be ground to match in about a million tries).

### 3.11 Oblivious HTTP

- **Spec:** docs/OBLIVIOUS-RELAY.md.
- **Code:** `crates/sentinel-oblivious` (wraps Mozilla `ohttp`/`bhttp`), gateway in `crates/sentinel-relay-svc/src/gateway.rs`, relay `crates/sentinel-relay-svc/src/bin/sentinel-oblivious-relay.rs` (network tag `sentinel-relay-network/v1`).
- **Tests:** `crates/sentinel-relay-svc/tests/relay.rs` (the upstream sees one request with no device headers), fuzz target `ohttp`, pilot environment.
- **Known:** the gateway key changes if its seed is lost; apps fetch the new key after a 400 (desktop and Android tested; iPhone code not yet run in CI).
- **We want checked:** replay of an encapsulated request (RFC 9458 section 6.5 leaves replay protection to the application: which of our routes are not idempotent through the gateway?); key configuration and rotation; the shared-secret network tag.

### 3.12 Threshold intel (scam stores, numbers and senders)

- **Spec:** docs/SHOP-CHECK.md (Reporting).
- **Code:** `crates/sentinel-core/src/shop.rs` (keyed fingerprints `sentinel-intel-shop/v1`, `sentinel-intel-number/v1`; reports `sentinel-intel-report/v1`; proof of work `sentinel-intel-pow/v1`), service `crates/sentinel-relay-svc/src/intel.rs`.
- **Tests:** `crates/sentinel-relay-svc/tests/intel_threshold.rs`, the worked example (N1 and S10 checks).
- **Known:** the service operator holds the fingerprint key and could test guesses; an attacker with many networks and days of patience can still reach the threshold (device attestation is the production answer and needs the developer accounts).

### 3.13 Erasure receipts

- **Spec:** docs/FORMATS.md section 7.
- **Code:** `crates/sentinel-core/src/engine.rs` (`sentinel-erasure-receipt/v1`), `crates/sentinel-erasure` (locked arena; build-time measurement label `sentinel-erasure-measurement/v1`).
- **Tests:** `crates/sentinel-erasure/tests/gate.rs`, `sentinel faults` (two injected faults must be refused), real phones in Firebase Test Lab (docs/evidence/m1).
- **Known:** a receipt proves what this build of the code reported about its own memory; a modified device can lie. The arena is locked RAM, not encrypted memory.

### 3.14 Secrets at rest on the institution's service

- **Spec:** docs/BREACH-CONTAINMENT.md section 3.3.
- **Code:** `crates/sentinel-beacon-svc/src/sealed_state.rs`: AES-256-GCM, a fresh random nonce per write, format and institution id as associated data, key in its own file, rotation with one restart.
- **Tests:** `crates/sentinel-beacon-svc/tests/{state_at_rest.rs, state_key_rotation.rs, tenant_state.rs}`.
- **We want checked:** nonce uniqueness under frequent saves (one write a minute or more per tenant over years); fail-closed start.

### 3.15 Signing keys in an HSM

- **Spec:** docs/BREACH-CONTAINMENT.md section 3.4; docs/KEY-CEREMONY.md.
- **Code:** `crates/sentinel-beacon-svc/src/hsm.rs` (PKCS#11; the key must be sensitive and never extractable).
- **Tests:** `crates/sentinel-beacon-svc/tests/hsm.rs` against SoftHSM. SoftHSM is software: a real HSM at the host is still needed, and the tests have not run against one.

### 3.16 Audit log, subscription tokens, code word

- **Audit log:** hash-chained, customer references only as a keyed hash (`sentinel-audit-customer/v1`); `sentinel-beacon-svc --verify-audit`.
- **Subscription tokens:** `crates/sentinel-core/src/subscription.rs` (`sentinel-subscription/v1`, claim hash `sentinel-billing-claim/v1`), signed by registry-listed billing keys, checked offline (docs/BILLING.md).
- **Family code word:** 100,000 salted HMAC-SHA-256 rounds, kept in the OS key store. **We want checked:** whether a memory-hard function (Argon2id) is needed here given that the stored value sits in the OS key store and a code word has little entropy.

## 4. Out of scope for this audit

The scam-detection rules and model (accuracy is measured separately: docs/MODEL.md), the voice detector (docs/VOICE.md), app user interfaces, and the hosting setup (covered by the application security test and operations review).

## 5. What we will provide during the audit

Read access to this repository at a tagged commit, a person who wrote each construction for questions, the pilot test environment (one command, `scripts/pilot-test-env.py`), and fixes as pull requests with a regression test and a row in docs/FINDINGS.md for each finding.
