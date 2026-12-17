# Verified Contact: proving that an institution really made contact

**Draft 0.1, 15 December 2026.** Project ROBZ. Status: working draft. It has not been submitted to any standards body, and no other implementation exists yet.

This document specifies how a financial institution or government agency proves to its customer that a call, text, email or chat really came from it, and how the customer's device checks that proof offline, without the institution or anyone else learning which customer checked. It is written from the code in this repository; every section says what is built, what exists only as a library, and what is a GAP. Byte-level formats are in `docs/FORMATS.md` and are part of this specification by reference; the threat model is `docs/THREAT-MODEL.md`.

The key words MUST, MUST NOT, SHOULD and MAY are used as in RFC 2119.

## 1. The problem and the approach

Caller ID, SMS sender names and email From lines can be forged, and scammers who claim to be the customer's bank are the costliest impersonation scams. Guessing from wording fails against a well-written script. This specification replaces the guess with a check: a contact counts as genuine only if the institution can prove it made it, using keys the customer's device already trusts.

Three proofs, one per kind of contact:

| Proof | Answers | Channel | Section |
|---|---|---|---|
| Contact beacon | "Did my bank contact me just now, from this number or domain?" | call, text, email, chat, link, QR, VoIP | 6 |
| Sender Pass | "Is this message signed by my bank, for me, right now?" | email, in-app, rich text | 7 |
| Safe code | "Is the person on this call really my bank's agent?" | live call | 8 |

Plus the existing evidence platforms already give: DKIM and DMARC for email, STIR/SHAKEN for calls (section 10).

## 2. Roles

| Role | Holds | Trusted with | Not trusted with |
|---|---|---|---|
| **Registry signers** | Hybrid (P-256 and ML-DSA-65) signing keys | Saying which institutions exist and which keys, numbers and domains are theirs | Message content; who checks what |
| **Transparency log** | A P-256 checkpoint key | Appending every registry release and never rewriting history | Anything else; witnesses watch it |
| **Witnesses** | P-256 cosigning keys | Checking the log only moves forward before cosigning | Nothing else |
| **Institution** | Its beacon and pass signing keys, emergency keys, member secrets | Recording its real contacts | Learning which member checked, or when |
| **Beacon service** | Run by or for the institution (self-hosted or hosted) | Publishing the institution's signed beacon | Member data on phones |
| **Relay service and oblivious relay** | Run by separate operators | Forwarding encrypted requests | Seeing both who asks and what for |
| **Device** | The pinned trust anchors, pairwise secrets K, accepted state | Deciding, offline, whether proof is present | |

## 3. Trust anchors pinned on the device

A device MUST be built with one of:

- **Single root** (format 1, used by every app today): one hybrid public key, the registry root. A release is valid if both halves of its hybrid signature verify.
- **Federation policy** (section 9, library only): the public keys of n registry signers and a threshold k of at least 2, the log key and origin, and m witness keys with a witness threshold of at least 1. `FederationPolicy::well_formed` refuses a policy where one party alone could sign or hide a release.

A device MUST NOT accept trust anchors from the network.

## 4. The registry

Specified in FORMATS.md section 4. Summary of the device rules:

- Lists each institution's id, names and aliases, kind, the numbers and short codes it contacts from, its domains, its safe route (the number and address the device offers instead of anything in a suspicious message), its signing keys, its beacon address and its emergency keys.
- `serial` only moves forward: a device MUST refuse a release with a lower serial than one it accepted (`stale`), and MUST remember the highest across restarts.
- A release expires; a device MUST refuse it before `issued_at` and at or after `expires_at`.
- `revoked` lists key ids no longer valid for passes, beacons, advisories or billing.
- Listing any sender number for an institution is a completeness claim: a contact claiming that institution from an unlisted number is contradicted.

Status: **Built** (`sentinel_trust::registry`, Android, iPhone, desktop). The US starter registry holds real institutions whose numbers were read from their own contact pages (`registry/us-starter.json`).

## 5. Enrollment

The institution and the customer's device share a 32-byte pairwise secret K per institution, created by the institution's beacon service and delivered once through the institution's own authenticated channel (its app or online banking), as `sentinel://enroll?v=1&i=<institution id>&k=<64 hex>` in a QR code or deep link.

- The device MUST store K in the platform key store and MUST NOT back it up.
- The institution MUST NOT show the link anywhere a third party could read it, and SHOULD show it only after the customer has signed in.
- Unenrolling at the institution removes K there; the member's contacts then stop appearing in beacons.

Status: **Built** (beacon service `POST /v1/enroll` and `/v1/unenroll`; QR and deep link on Android, iPhone and desktop; key store on each, docs/SECRETS-AT-REST.md).

## 6. Contact beacon

Specified in FORMATS.md section 6. For each contact, the institution records `T = first 4 bytes of HMAC(K, "sentinel-beacon/v1", minute, channel, origin)`. Every minute it publishes a beacon covering the last 5 minutes: every recorded token, sorted, signed by one of its registry-listed keys. The device computes its own tokens for the contact it is checking and answers:

| Answer | When |
|---|---|
| `confirmed` | One of the device's tokens is in a valid beacon |
| `not-confirmed` | A valid, fresh beacon does not contain it |
| `not-enrolled` | The device holds no K for that institution |
| `unavailable` | No beacon could be fetched, it is stale (more than 3 minutes old), or a valid stop notice was served (section 8) |

Rules:

- A device MUST verify the beacon's signature against a key listed for that institution and not revoked, and MUST refuse a beacon with more than 100,000 entries or a window longer than 5 minutes.
- A device MUST fetch beacons on a fixed schedule or through a relay, never in a way that reveals that a call is ringing (threat model T-21).
- A device SHOULD fetch through the oblivious relay, so the institution sees only the relay service and the relay service never sees the device's address.
- Institutions record contacts at the earliest moment (a dialer's "initiated" event), so a phone can confirm while it rings.

Known limit: a 32-bit token means a contact the institution did not make is confirmed by chance about 6n / 2^32 of the time (1 in 7,000 checks at n = 100,000). The attacker cannot aim for it; at volume it will happen. FINDINGS F-4 lists the options; a longer token is a format change.

Status: **Built** (`sentinel_core::beacon`, beacon service, relay route `/v1/beacon/{institution}`, Android, iPhone, desktop Verify caller, docs/VERIFY-CALLER.md).

## 7. Sender Pass

Specified in FORMATS.md section 5. A pass is signed by the institution, bound to the recipient (through K when enrolled), the channel, a 10-minute epoch and a single-use nonce. A device MUST refuse a pass whose key is not listed for that institution or is revoked, whose channel differs, whose epoch is outside its own and the next, whose recipient commitment does not match, or whose nonce it accepted before (remembered across restarts).

Known limit: for customers who have not enrolled, the recipient commitment uses the address with a public key, so anyone holding the pass can test a guess of the address (T-9).

Status: **Built** (`sentinel_trust::pass`, beacon service `POST /v1/pass`).

## 8. Safe code, revocation and emergency stop

- **Safe code** (docs/SAFE-CODE.md): `HMAC(K, "sentinel-safe-code/v1", institution, time step)` reduced to six digits, valid about 90 seconds; the agent reads it out, the member types it in, and the device compares in constant time. The phone never shows a code. **Built.**
- **Revocation**: the registry's `revoked` list (section 4). It reaches a device only with a new release.
- **Emergency stop** (docs/BREACH-CONTAINMENT.md): a notice signed by an offline emergency key of the institution, or of the operator, is served in place of the beacon and revokes the named keys on every device at its next beacon download (about a minute). A stop can only remove trust; there is no resume message. A device MUST show "cannot confirm", never a statement about a breach. **Built.**

## 9. Federation and transparency

A single registry root lets whoever holds it list any key or number as any bank's, for every phone. This section removes that single point.

### 9.1 Quorum release

A `QuorumRelease` is a registry body plus one signature per signer that agreed to it. Each signature is a hybrid signature of kind `registry-quorum` over the canonical body (a kind distinct from the single-root `registry`, so one can never count as the other). A device MUST count only signatures by distinct pinned signers that verify, MUST refuse any signature by a signer it does not pin (`unknown-signer`) or that does not verify (`bad-signature`), and MUST refuse a release with fewer valid signers than the threshold (`quorum`).

Intended signers: K6 Labs, an independent operator, and an institution council (2 of 3). **GAP**: none of these parties or keys exist; the council and the independent operator need agreements.

### 9.2 Transparency log

Every quorum release is appended to an append-only Merkle tree log exactly as in RFC 9162 (Certificate Transparency 2.0) section 2.1: leaf hash `SHA-256(0x00 || data)`, node hash `SHA-256(0x01 || left || right)`, inclusion and consistency proofs as specified there. The leaf data is `sentinel-registry-leaf/v1|` followed by the canonical JSON of the whole quorum release (body and signatures), so the log also shows who signed.

A **checkpoint** is `{format: 1, origin, size, root, timestamp}`, signed by the log over `sentinel-checkpoint/v1|` + canonical form. A **witness** cosigns `sentinel-cosign/v1|` + the same canonical form, and only after checking the log's signature and a consistency proof from the last checkpoint it cosigned; it refuses a smaller tree, an earlier timestamp or a fork (`witnesses_refuse_to_cosign_a_fork`).

### 9.3 What a device checks, offline

A `FederatedRegistry` is `{format: 1, release, index, inclusion, checkpoint}`. Order of checks, each with its refusal code:

1. format and a well-formed pinned policy (`malformed`);
2. quorum of distinct pinned signers (section 9.1);
3. checkpoint origin is the pinned origin (`malformed`), signed by the pinned log key (`bad-signature`), and cosigned by at least the witness threshold of distinct pinned witnesses (`not-logged`);
4. the release's leaf is included at `index` in that checkpoint's tree (`not-logged`);
5. if the device accepted a checkpoint before: same origin and a tree at least as large (`stale`), and a consistency proof from the old checkpoint to the new one (`not-logged`);
6. the registry checks of section 4: time, serial, structure.

On success the device keeps the release's serial and the new checkpoint. Proofs are capped at 64 hashes.

### 9.4 Security argument

This is not new cryptography; each piece is used as its source specifies.

- **Forging a release** needs valid signatures from k distinct pinned signers. Each is a hybrid signature, so for each signer both P-256 and ML-DSA-65 must be broken, or k signers' keys stolen or k signers colluding.
- **A release shown to some devices but hidden from the public** (a targeted registry): the device requires an inclusion proof into a checkpoint cosigned by at least the witness threshold of independent witnesses. Every witness checked that the checkpoint extends the history it cosigned before, so a hidden release is either in the public log (and visible to anyone auditing it) or needs the log key plus enough witness keys. A stolen log key alone gives a checkpoint with no valid cosignatures (`a_forged_or_unlogged_registry_is_refused_offline`).
- **A fork** (one history for some devices, another for the rest): honest witnesses refuse to cosign a checkpoint inconsistent with the last one they cosigned, and a device refuses a checkpoint inconsistent with the last one it accepted. Two devices on different forks can only both be satisfied if the witness threshold of witnesses colluded.
- **Rollback**: the registry serial and the checkpoint size only move forward on a device.
- **Cross-object confusion**: every signed message starts with its own label; `registry-quorum` is a separate hybrid kind (FINDINGS F-5).
- **What it does not stop**: k colluding signers can publish a bad release, but it is then in the public log for anyone to see. Devices do not yet gossip checkpoints with each other or with auditors, so a device that only ever talks to a malicious log and colluding witnesses is not protected. Monitoring the log for unexpected entries is a GAP (section 13).

The construction (RFC 9162 trees, witness cosigning in the style of the C2SP tlog-witness protocol, k-of-n multisignature) is to be reviewed in the external crypto audit (milestone 6) like the rest of the trust layer.

**Bundle.** What a service serves (`GET /v1/registry/federated`) and a device downloads: `{format: 1, federated, consistency}`, where `consistency` maps every earlier log size (decimal) to the consistency proof from it to this checkpoint, so a device checks the bundle against whatever checkpoint it accepted before without asking for a proof made for it.

**Device state.** The engine keeps the last accepted checkpoint with the registry serial (`Durable.checkpoint`), starts from a saved bundle (`Sentinel::resume_federated`, FFI `resume_federated`), takes newer bundles (`update_registry_federated`), and once a federation policy is pinned refuses single-root updates (`quorum`), so the old root alone can no longer change the registry.

**Operator tooling.** `sentinel registry quorum-start | quorum-sign | log-keygen | policy | publish | verify-federated`: a release is started from a source file, each signer adds its signature on its own machine, the log appends it, signs a checkpoint and has the witnesses check consistency and cosign (development form: witnesses run in the same command with their state kept beside their keys), and the bundle is written for the relay service (`--federated-registry-file`).

Status: **Built in the engine, FFI, relay service and CLI** (`tests/federated.rs`: one history across updates and restarts, rollback, single-root updates refused; forged, one-signer, proof-stripped and forked bundles refused; `sentinel-cli/tests/federated_release.rs`: the operator cycle end to end). **Library and tests** (`sentinel_trust::transparency`): RFC 9162 tree hashing checked against the Certificate Transparency reference vectors, every inclusion and consistency proof for trees of 1 to 40 leaves plus wrong-leaf, wrong-index, wrong-size, truncated-path and forked-history controls, 2-of-3 quorum, witness cosigning, fork refusal and the offline refusal of forged and unlogged releases. **GAP**: the Android, iPhone and desktop apps do not yet pin a federation policy, because none exists until the three signers and the witnesses do (they keep using the single root); witnesses as separate services run by independent operators; log monitoring.

## 10. Platform evidence used alongside

- **Email**: an email is proven for an institution only by a DKIM signature from one of the institution's own registered domains plus a DMARC pass. An SPF-only DMARC pass is not proof (it is what the Microsoft 365 "SoftSeal" abuse of December 2026 produced; `crates/sentinel-core/testdata/threat-desk/`). An explicit `dmarc=fail` on the institution's own domain is a contradiction.
- **Calls**: a STIR/SHAKEN A attestation on a listed number is proof; an explicit failed verification on the institution's own number is a contradiction. iPhone gives apps no STIR result.
- Evidence is taken from what the platform reports (the mail provider's Authentication-Results, Android's caller verification status), not verified on the device.

## 11. Versioning

Every signed object carries `format`. A device MUST refuse an unknown format (`malformed`). Any change to the fields, the canonical form or a signed message needs a new format number; `crates/sentinel-core/testdata/format-vectors.json` changes on any byte change, which is the reminder. Optional fields are omitted from the signed form when empty, so older objects verify unchanged. A new institution kind is a format change, because older devices refuse unknown kinds.

## 12. Privacy properties

| Property | How | Status |
|---|---|---|
| The institution never learns which member checked, or when | Beacons are downloaded on a schedule, through the relay service and an oblivious relay, and cached for 20 seconds; the check runs on the device | **Built** (T-11, T-21; iPhone fetches on tap, so timing shows that someone checked) |
| The beacon reveals no member | Tokens are keyed by each member's K and truncated to 32 bits | **Built**; the institution's call volume per minute is visible (T-22, accepted) |
| No message content leaves the device | Every check runs on the device in the erasure gate | **Built** |
| Registry and log reveal nothing about members | They hold institution data only | **By construction** |
| The relay service cannot link a member's requests | Member alerts ("is this really you?") use a per-minute tag only the institution can match | **Built, in review** (member alerts pull request) |

## 13. Conformance

What an implementer can check today:

- `crates/sentinel-core/testdata/format-vectors.json`: byte-exact canonical forms, keys, signed messages, a registry, a pass, a beacon with tokens, an erasure receipt and a cross-object control, built in `tests/format_vectors.rs` from the rules in FORMATS.md without the library's signing helpers.
- The refusal codes in FORMATS.md section 1 plus `not-logged` and `quorum` (section 9).

**GAP**, to close for a usable conformance suite:

| Item | What it needs |
|---|---|
| Negative vectors with the expected refusal code for every rule above (stale, expired, revoked, wrong channel, replayed nonce, oversized beacon, unlogged release ...) | A generated `conformance/vectors.json` and a runner that drives any implementation through a small command-line contract |
| Vectors for the federated format | Fixed keys and a fixed log, after the format is reviewed |
| A publisher conformance check (does an institution's beacon service publish correct beacons?) | A probe against the service's public `GET /v1/beacon` and a test enrollment |
| A second, independent implementation | Someone other than the authors writing one from this document, which is the real test of the specification |
| Three independent test institutions interoperating | Three separately run beacon services with their own keys, checked by one device; with one implementation today this shows deployment independence, not implementation independence |

## 14. Adoption paths

| Who | Path today | Status |
|---|---|---|
| A credit union | Run the beacon service (one binary or the Docker deployment in `deploy/`, an OpenAPI contract, Python and JavaScript clients), enroll members from online banking, record contacts from its dialer (Twilio connector, or any platform that can send a web request when it dials: generic connector) | **Built**; a measured one-day onboarding with a real credit union is a **GAP** (needs a pilot) |
| Dialer, SMS and email platforms | Twilio is built and checked against Twilio's published signature vectors; other vendors through the generic connector | **GAP**: named connectors for Genesys, Five9, NICE, Amazon Connect, Salesforce Marketing Cloud and others, each tested against the vendor's real webhook |
| Carriers | Could record contacts at the network (the carrier knows the call left the institution's trunk) and would need only the beacon service API | **GAP**: not discussed with any carrier |
| Phone operating systems | Could run the beacon check in the dialer and messages app, giving the same answer on iPhone where apps cannot see calls | **GAP**: not discussed with Apple or Google |

## 15. Status summary

| Part | Status |
|---|---|
| Registry, enrollment, beacon, Sender Pass, safe code, emergency stop | Built and tested, in the apps |
| Oblivious relay for beacon and registry downloads | Built; production needs a separate relay operator |
| Federated registry (quorum, transparency log, witnesses) | Engine, FFI, relay route and operator CLI built and tested; apps not switched over until the signers and witnesses exist |
| Conformance suite | Positive format vectors only |
| Multi-CDN mirrors and institution-hosted copies | GAP: releases are self-verifying, so any copy works, but no mirror is set up |
| Independent implementation, external audit | GAP |
