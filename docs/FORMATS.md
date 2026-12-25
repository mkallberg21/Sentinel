# Sentinel data formats, version 1

This is the specification of every object Sentinel signs, hashes or sends between parties. It is written from the code in this repository and checked against it: `crates/sentinel-core/tests/format_vectors.rs` builds each object from the rules below, without the library's own signing helpers, and the library must accept it. The same test compares its output with `crates/sentinel-core/testdata/format-vectors.json`, so another implementation (Kotlin, Swift, an institution's own tooling) can check itself against that file.

Milestone 1 asks for "data formats with version numbers". Each object below carries `format: 1`. The threat model is `docs/THREAT-MODEL.md`.

## 1. Common rules

**Canonical JSON.** Everything that is signed or hashed is serialized as canonical JSON: object keys sorted by byte value at every level, no whitespace, strings and numbers as `serde_json` writes them. Arrays keep their order. Example: `{"b":1,"a":{"d":[true,null],"c":"x"},"aa":2.5}` becomes `{"a":{"c":"x","d":[true,null]},"aa":2.5,"b":1}`. Implementation: `sentinel_trust::canon`.

Field order in the struct definitions below is for reading only; the bytes signed are always the canonical form.

**Hex.** All binary values travel as lower-case hex with an even length. Upper-case hex is refused, so a value can never appear under two encodings inside a signed object (`sentinel_trust::canonical_hex`).

**Hashes.** SHA-256 throughout. `h256(x)` is the lower-case hex of SHA-256(x).

**HMAC.** HMAC-SHA-256 over a list of parts, each part preceded by its length as an 8-byte big-endian integer, so `("ab","c")` and `("a","bc")` differ (`sentinel_trust::hmac256`).

**Times.** Unix seconds (UTC) unless a field says minutes or epochs.

**Format numbers.** Every signed object has a `format` field. A verifier refuses any format number it does not know (`malformed`). A change to the fields, the canonical form or the signed message of an object needs a new format number for that object; the vectors test fails on any change to the bytes, which is the reminder.

**Refusal codes.** Every refusal carries one code: `bad-signature`, `unknown-signer`, `revoked-key`, `expired`, `not-yet-valid`, `wrong-recipient`, `replayed`, `malformed`, `unknown-institution`, `stale`, and for federated registry releases `not-logged` and `quorum` (`sentinel_trust::Reason`).

## 2. Keys

**P-256 public key** (`sentinel_trust::sig::PublicKey`):

| Field | Content |
|---|---|
| `sec1` | Compressed SEC1 point, 33 bytes, hex |
| `id` | `h256(sec1 bytes)`: the key identifier used in the registry, passes, beacons and the revocation list |

A verifier recomputes `id` from `sec1` and refuses a key whose identifier does not match. Signatures are ECDSA P-256 with SHA-256, 64 bytes (r then s), hex. Signing is deterministic (RFC 6979).

**ML-DSA public key** (`sentinel_trust::pq::PqPublic`):

| Field | Content |
|---|---|
| `alg` | `mldsa65` (FIPS 204, category 3, the default) or `mldsa87` (category 5, the CNSA 2.0 profile). The parameter set is never guessed from a length |
| `key` | Public key bytes, hex (1,952 bytes for ML-DSA-65, 2,592 for ML-DSA-87) |
| `id` | `h256(key bytes)` |

ML-DSA signatures use the FIPS 204 context string `sentinel-pq-sig/v1` and are hedged (randomized), so two signatures over one message differ. A signature travels as `{"key": <PqPublic>, "sig": <hex>}` (3,309 bytes for ML-DSA-65, 4,627 for ML-DSA-87).

**Hybrid public key and signature** (`sentinel_trust::hybrid`): `{"ec": <P-256 key>, "pq": <ML-DSA key>}` and `{"ec": <hex>, "pq": <PqSig>}`. A hybrid signature is accepted only if both halves verify, so a forgery needs both schemes broken. The ML-DSA half must be made by the pinned ML-DSA key itself; a valid half from another key is refused.

## 3. Signed messages

Every signature covers a message that starts with a label naming the object and its version, so a signature made for one kind of object can never verify as another.

| Object | Signer | Scheme | Message signed |
|---|---|---|---|
| Registry | registry root | hybrid | P-256: `sentinel-registry/v1\|` + canonical body. ML-DSA: `sentinel-pq-registry/v1\|` + root P-256 key id + `\|` + canonical body |
| Sender Pass | institution key listed in the registry | P-256 | `sentinel-pass/v1\|` + canonical body |
| Contact beacon | institution key listed in the registry | P-256 | `sentinel-beacon/v1\|` + canonical body |
| Erasure receipt | the device's receipt key | P-256 | `sentinel-erasure-receipt/v1\|` + canonical report |
| Threat advisories | advisory key listed in the registry | P-256 | `sentinel-advisory/v1\|` + canonical body |
| Federated registry release, per signer | each pinned registry signer | hybrid | kind `registry-quorum`: P-256 `sentinel-registry-quorum/v1\|` + canonical body; ML-DSA as for the registry |
| Transparency log checkpoint | the log key | P-256 | `sentinel-checkpoint/v1\|` + canonical checkpoint body |
| Checkpoint cosignature | each witness key | P-256 | `sentinel-cosign/v1\|` + canonical checkpoint body |

Hybrid keys sign only the kinds in `sentinel_trust::hybrid::KINDS`, today `registry` and `registry-quorum`. Signing or verifying any other kind is refused, because the P-256 half of a hybrid signature has the same `sentinel-{kind}/v1|` form as the single-key objects (finding F-5).

Keyed hashes, which are not signatures, use their own labels: `sentinel-recipient/v1` (pass recipient), `sentinel-beacon/v1` (beacon token, an HMAC input, never a signed message), `sentinel-chain/v1` (on-device chain tokens, never leave the device).

## 4. Institution registry (format 1)

Signed by the registry root (hybrid). The root public key is pinned in the app. Code: `sentinel_trust::registry`.

`SignedRegistry = {"body": RegistryBody, "sig": HybridSig}`

| Field | Type | Rule |
|---|---|---|
| `format` | integer | 1 |
| `serial` | integer | Only moves forward. A device refuses a registry with a lower serial than the highest it has accepted (`stale`); an equal serial is accepted |
| `issued_at`, `expires_at` | seconds | Refused before `issued_at` (`not-yet-valid`) and at or after `expires_at` (`expired`) |
| `institutions` | array of Institution | Identifiers unique (`malformed` otherwise) |
| `revoked` | array of key ids | Sorted and unique (`malformed` otherwise). A key listed here is refused for passes, beacons and advisories (`revoked-key`), including on a device that was offline when it was revoked, once that device has this registry |
| `advisory_keys` | array of P-256 keys, optional | Keys that sign threat advisories. Omitted from the body (and so from the signed form) when empty, so registries without it verify unchanged |
| `min_app_versions` | array of `{"platform", "build"}`, optional | The oldest app build each platform should still use; platform is `android`, `desktop` or `ios`, at most one entry each, sorted by platform (`malformed` otherwise). An older app asks the member to update and keeps working. Omitted when empty (docs/REGISTRY-RELEASES.md) |

Institution:

| Field | Type | Rule |
|---|---|---|
| `id` | string | Stable lower-case slug |
| `name` | string | Display name |
| `aliases` | array of strings | Other names customers and scammers use |
| `kind` | string | `bank`, `credit-union`, `card-issuer`, `brokerage`, `insurer`, `payment-app`, `government` |
| `numbers` | array of strings | Numbers the institution calls and texts from. Compared after normalization: digits only, `1` added in front of a 10-digit number |
| `short_codes` | array of strings | Registered SMS short codes, same normalization |
| `domains` | array of strings | Mail and web domains. Compared lower case, trailing dot and leading `www.` removed; a subdomain of a listed domain matches, a lookalike (`evilharbor...`, `harbor....evil.test`) does not |
| `safe_route` | `{"phone", "url"}` | What Sentinel offers instead of a number or link from a suspicious message |
| `keys` | array of P-256 keys | Keys that sign this institution's passes and beacons |
| `beacon_url` | string or null | Where the institution publishes its contact beacon |

Order of checks on a device: format, signature, time, serial, then structure. Verification is the only way to obtain a usable registry in the code (`Registry` has no public constructor).

## 4a. Company directory (format 1, workforce edition)

A company's own signed list of the contacts its staff must trust (`sentinel_trust::directory`; design in docs/workforce/PHASE0-DESIGN.md D1). Separate from the institution registry, whose format is unchanged.

- Body: `format` 1, `tenant` (slug), `company`, `serial`, `issued_at`, `expires_at`, `entries[]`, `revoked` (sorted, unique), optional `emergency_keys`, `policy` (`payment_threshold_cents`, `hardware_key_required`, `fresh_claim_at_sign_in`, `report_period` `monthly` or `weekly`). Every object refuses unknown fields.
- Entry: `id` (slug, unique), `name`, optional `aliases`, `role` (`help-desk`, `executive`, `finance`, `hr`, `security`, `vendor`, `other`), optional `numbers`, `addresses` (exact, stored lower case), `domains` (only for `vendor` and `help-desk`), `keys`, `may_ask` (`code`, `password`, `payment`, `remote-access`, `card-number`, `personal-id`, `bank-detail-change`), and `safe_route`. At least one of numbers, addresses, domains or keys.
- Signature: hybrid, kind `directory` (`sentinel-directory/v1|<canonical body>` for the P-256 half), by the company's directory key. A directory signature never verifies as a registry signature or the reverse.
- Device check: against a pin from device management (`tenant`, `key`, optional `institution`): bad signature `bad-signature`, other tenant `wrong-recipient`, times `not-yet-valid` and `expired`, lower serial `stale`, anything malformed `malformed`. Then each entry using a registry institution's name or alias, number, or a domain or address under its domains is left out (`claims-institution-name`, `claims-institution-number`, `claims-institution-domain`), except for the institution named in the pin.
- Emergency stop (`SignedDirectoryStop`): `{format, tenant, revoke (key ids, sorted, unique, 1 to 16), issued_at, key_id}` signed with P-256 over `sentinel-directory-stop/v1|<canonical body>` by one of the directory's `emergency_keys` (never a key an entry uses). It only revokes. Its label and fields differ from an institution's stop notice (section on emergency stops), so neither can be read as the other. `Directory::apply_stop`; CLI `sentinel directory emergency-keygen` and `sentinel directory stop`.

## 5. Trusted Sender Pass (format 1)

Attached by an institution to an email, an in-app message or a rich text message. Code: `sentinel_trust::pass`.

`SenderPass = {"body": PassBody, "sig": <P-256 signature hex>}`

| Field | Rule |
|---|---|
| `format` | 1 |
| `institution` | Registry id |
| `key_id` | Id of a key listed under that institution and not revoked |
| `epoch` | `floor(time / 600)`. Accepted in its own epoch and the next one (10 to 20 minutes), refused before (`not-yet-valid`) and after (`expired`) |
| `recipient` | Recipient commitment, below |
| `channel` | `email`, `sms`, `app` or `call`; must equal the channel the item arrived on (`wrong-recipient`) |
| `nonce` | 16 random bytes, 32 hex characters. A device accepts each nonce once (`replayed`) |

Recipient commitment, hex of:

- enrolled customer: `HMAC(K, ["sentinel-recipient/v1", "enrolled", institution])`, where K is the pairwise secret from enrollment;
- customer not enrolled: `HMAC("sentinel-recipient/v1", ["address", institution, address])`, where the address is trimmed and lower-cased. This form has a public key, so anyone holding the pass and a guess of the address can test the guess (see the threat model, T-9).

Order of checks: format and nonce form, key (`unknown-institution`, `unknown-signer`, `revoked-key`), signature, time, channel, recipient, nonce.

**Agent passes (format 2).** A pass from one of the institution's automated assistants (docs/AGENT-CONTACT.md) has `format` 2 and an `agent` field (the agent's id), and is signed by the key the registry lists for that agent (`institutions[].agents[]`: `id`, `label`, `key`, `channels`, optional `may_ask` from `code`, `password`, `payment`, `remote-access`, `card-number`, `personal-id`). A device refuses a format 2 pass whose agent and key do not match a listed, unrevoked agent (`unknown-signer`, `revoked-key`), on a channel the agent is not listed for (`wrong-recipient`), and any format 1 pass carrying `agent` or format 2 pass without it (`malformed`). Format 1 passes are unchanged (`agent` is absent from their signed form). An agent's contact is recorded in the beacon with `HMAC(K, "sentinel-beacon-agent/v1", minute, channel, origin, agent id)`, truncated like other tokens.

## 6. Contact beacon (format 1)

An institution publishes one every minute. Code: `sentinel_core::beacon`.

**Token.** For each contact the institution makes, `T = first 4 bytes, big-endian, of HMAC(K, ["sentinel-beacon/v1", minute as 8-byte big-endian, channel, origin])`, where `minute = floor(time / 60)`, `channel` is one of `sms`, `call`, `email`, `link`, `qr`, `voip`, `chat` (a chat or social-media app, added in version 1 without changing existing tokens), and `origin` is the calling or texting number normalized as in the registry, or for email the domain after `@` normalized as in the registry.

`SignedBeacon = {"body": BeaconBody, "sig": <P-256 signature hex>}`

| Field | Rule |
|---|---|
| `format` | 1 |
| `institution`, `key_id` | As for passes |
| `from_minute`, `to_minute` | The window covered: `to_minute` is the publishing minute, `from_minute = to_minute - 5`. `from_minute > to_minute` is `malformed` |
| `fingerprints` | All tokens recorded in the window, sorted ascending, unique, each as 8 hex characters, concatenated into one string. Unsorted, duplicate, upper-case or wrong-length content is `malformed` |

Device check: the beacon is `stale` if `to_minute + 3` is before the current minute. Otherwise the device computes its own token for each minute from `max(now - 5 min, from_minute)` to `min(now, to_minute)` (up to 6 minutes) and answers `confirmed` if any is in the filter, else `not-confirmed`. With no pairwise secret the answer is `not-enrolled`; with no beacon, `unavailable`.

False confirmations. A token is 32 bits and the device tests up to 6 of them against all n fingerprints in the filter, so the chance that a contact the institution did not make shows `confirmed` is about 6n / 2^32: about 1 in 7,000 checks for a filter of 100,000 contacts, 1 in 72,000 for 10,000. An attacker cannot aim for a match without K. Earlier text (the code comment and the solution design) gave a far smaller figure; finding F-4 records the correction and the options.

Size: 8 hex characters per contact in the JSON, so 100,000 contacts make about 800 KB before compression (400 KB as raw bytes).

**Enrollment link, version 2 (signed).** `sentinel://enroll?v=2&i=<institution id>&k=<K, 64 hex>&x=<expires_at, seconds>&key=<key id>&s=<signature>`. The signature is P-256 by one of the institution's registry-listed keys over `sentinel-enroll/v2|` + the canonical JSON of `{"expires_at", "format": 2, "institution", "k": h256(K), "key_id"}`; the service sets `expires_at` 24 hours after issuing. A link that reaches the device from outside the app (tapped, scanned or pasted) is accepted only in version 2, with a listed, unrevoked key, a valid signature and a time before `expires_at` that is at most 24 hours and 10 minutes ahead; repeated fields are refused. Version 1 (`v=1&i=&k=`, unsigned) is accepted only for links the app saved itself, because anyone can make one and its K would let the maker produce safe codes the phone accepts (FINDINGS F-19). The link carries the secret and is shown once (QR code or deep link).

## 7. Erasure receipt (format 1)

Made on the device for every item inspected, signed with the device's receipt key. Holds no content and no hash of content. Code: `sentinel_erasure::gate::ErasureReport`, `sentinel_core::engine::SignedReceipt`.

`SignedReceipt = {"report": ErasureReport, "device_key": <P-256 key>, "sig": <hex>}`

| Field | Content |
|---|---|
| `format` | 1 |
| `seq` | Item number in this process |
| `measurement` | Hash of the erasure code as built; a fault-injection build has a different one |
| `fault_injection_build` | True only in test builds |
| `arch` | Processor architecture |
| `lock` | `{"locked_in_ram", "excluded_from_dumps", "process_not_dumpable", "detail"}` |
| `arena_bytes`, `high_water`, `allocations`, `overflow` | Arena size and use; `overflow` counts allocations that did not fit (the item is refused) |
| `steps` | `[{"step", "name", "detail"}]`: 612 zero, 614 flush, 615 stack, 616 registers, 620 read-back |
| `residue_bytes`, `register_residue` | Non-zero bytes read back after erasure |
| `verified` | True only when both residues and `overflow` are zero |
| `micros` | Time taken |
| `pre_erasure_nonzero` | Fault-injection builds only; absent from the JSON otherwise |

The device receipt key is created when the engine starts and is not yet kept in the platform key store, so a receipt proves what this running process did, not which device did it.

## 7a. Threat advisories (format 1)

Signed by an advisory key the registry lists. Code: `sentinel_core::advisory`; meaning in docs/ADVISORIES.md.

`SignedAdvisories = {"body": {"format": 1, "serial", "issued_at", "key_id", "advisories": [Advisory]}, "sig"}`; `Advisory = {"scope", "reason", "source", "from", "until"}`.

Rules on a device: format 1; key listed and not revoked (`unknown-signer`, `revoked-key`); signature (`bad-signature`); serial not lower than the highest accepted (`stale`); `issued_at` at most 10 minutes ahead; each scope is `all`, `institution:<id of a registry institution>` or `brand:<domain>`; `until` after `from` and at most 120 days later; `reason` at most 200 characters (`malformed` otherwise). A new list replaces the old one.

## 7b. Chain event (format 1)

The cross-channel chain (step S6). Chain events exist **only in the device's memory** and are never written to storage, sent, or exported; this section fixes their content so the privacy claim can be checked. Code: `sentinel_core::chain`.

| Field | Type | Rules |
|---|---|---|
| `at` | u64 seconds | When the item was checked |
| `window` | u64 | `at / 3600`: the epoch-key window |
| `channel` | enum | `call`, `sms`, `email`, `link`, `voip`, `chat` |
| `stages` | u8 bit set | bit 0 pretext, bit 1 contact, bit 2 pressure, bit 3 ask |
| `tier` | enum | the item's impersonation tier (`no-claim`, `proven`, `unproven`, `contradicted`) |
| `tokens` | list of 16-byte tokens | one per entity in the item, see below |

**Token**: first 16 bytes of `HMAC-SHA256(E_w, "sentinel-chain/v1" | kind | value)`, each part length-prefixed as in section 3, where `kind` is `inst`, `num` or `dom` and `value` is the registry institution id, the number normalized by `registry::normalize_number` (digits with country code), or the lower-case host. Entities taken from an item: the claimed institution, the sender's number or mail domain, numbers in the text, and link hosts.

**Epoch key** `E_w`: 32 random bytes per window `w`, held only in the locked key store. The current and previous windows' keys exist; at each rotation the older key is overwritten and read back as zero, and its events are dropped (crypto-shredding: tokens made with a destroyed key match nothing). At most 256 events are kept (oldest dropped first). Linking: an item joins every event sharing a token computed under that event's window key.

What leaves the chain: only the summary in an outcome (`events`, `channels`, `stages`, `worst_tier`, `risk`). Worked example checks W1 to W4 and S8 cover linking, unlinkability after two windows, and key destruction.

## 8. Device and app interfaces

These are not signed and carry no format number; they are versioned with the app.

- **Item handed to the engine** (`sentinel_core::Communication`): `{"channel", "from", "to", "display_name", "subject", "body", "evidence": {"dkim_domain", "dmarc_pass", "stir": "A"|"B"|"C"|null, "stir_failed": bool, "sender_pass": SenderPass|null}}`. Every field except `channel` may be omitted (`stir_failed` is left out when false). The platform layer fills `evidence` from what the operating system reports: Inbox Check reads the provider's Authentication-Results header for DKIM and DMARC, and Android's call screening reads the carrier's caller verification status for `stir` and `stir_failed`.
- **Browser extension to desktop app** (native messaging, host `com.projectrobz.sentinel`): each message is a 32-bit length in native byte order and that many bytes of JSON, at most 64 KB in. Requests `{"id", "type": "check-link", "url"}` (at most 8 KB, `http` or `https`) and `{"id", "type": "ping"}`. Replies `{"id", "level", "headline", "erased", "institution"}` or `{"id", "error"}`.
- **Beacon service HTTP API**: `docs/BEACON-SERVICE.md`.

## 9. Other formats and where they are specified

| Format | Version | Specified in |
|---|---|---|
| Guardian alert envelope (S9): ECIES to the guardian's key, padded to 640 bytes, no content | 1 | `sentinel_core::guardian`, docs/GUARDIAN.md |
| Threshold report of a scam store or number (S10): keyed fingerprint, week, reporter signature | 1 | `sentinel_core::shop`, docs/SHOP-CHECK.md |
| Oblivious HTTP request and response (RFC 9458) | RFC 9458 | `sentinel-oblivious`, docs/OBLIVIOUS-RELAY.md |
| Enrollment link `sentinel://enroll?v=2&...` (signed by the institution; version 1 only for links the app saved) | 2 | `sentinel_core::beacon`, section 6 |
| Federated registry release, transparency log checkpoint and cosignature (RFC 9162 Merkle tree, leaf `sentinel-registry-leaf/v1\|` + canonical quorum release); library only, not yet read by the apps | 1 | `sentinel_trust::transparency`, docs/spec/verified-contact.md section 9 |
| Staff device statements (workforce edition W3, W16): registration, help-desk approval, payment verification, risk claim, report to security (category, verdict, minute, claimed directory contact, optional attachment named by size and SHA-256); signed by the employee's device-bound key over `sentinel-staff-device/v1\n` + canonical JSON; every field from a closed form, unknown fields refused, at most 5 minutes' life, nonce and audience; one refusal code each | 1 | `sentinel_trust::devicekey`, docs/workforce/PHASE0-DESIGN.md D3, 6.2, 6.3, 9.3 |

Not yet specified: the zero-knowledge form of the Sender Pass (milestone 5) and a binary encoding of the beacon (the JSON form above is used everywhere today).
