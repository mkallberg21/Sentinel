# Pilot institution package: security questionnaire answers

Answers for the pilot institution's vendor security review, grouped as most bank vendor questionnaires are (SIG Lite and similar). Where the institution sends its own questionnaire, these answers are the source for it.

Each answer says what is true of the code today, with the file or test that shows it. Three kinds of answer:
- **Yes / No**: the code does it, or does not.
- **Planned**: named in the milestone plan, not built yet.
- **K6 Labs to supply**: a company policy, contract or certificate, not something the code can answer. These are left open on purpose rather than filled with wording nobody has committed to.

Architecture and data flows: `ARCHITECTURE.md` in this folder. Threat model: `docs/THREAT-MODEL.md`. Data formats: `docs/FORMATS.md`. Known issues: `docs/FINDINGS.md`.

## A. Scope and data

| # | Question | Answer |
|---|---|---|
| A1 | What does the service do? | It lets a customer's Sentinel app confirm that the institution really contacted that customer in the last five minutes, without the institution or anyone else learning when the customer checks. Details in `ARCHITECTURE.md` section 1 |
| A2 | What institution data does the vendor receive? | The institution's own systems send the beacon service a customer reference (the institution's identifier, any opaque string), a channel and the number or domain used for a contact. If the institution runs the service itself, none of this leaves its network. If K6 Labs hosts it, the same data reaches K6's host |
| A3 | Is customer personal information (name, account number, SSN, address, balance) processed? | No. The service needs no name, account number or contact detail of the customer. The customer reference can be a random identifier the institution maps internally |
| A4 | Is nonpublic personal information under GLBA processed? | The fact that a customer enrolled, and the institution's own outbound number, are processed by the institution's instance. If K6 Labs hosts it, whether an opaque customer reference counts as NPI is for the institution's counsel; using a random reference with no mapping outside the institution keeps the hosted copy free of customer identity |
| A5 | What is retained, and for how long? | Per customer: a 32-byte secret, until unenroll; if the institution gives phone numbers at enrollment for connectors, a keyed hash (HMAC-SHA256 under a random per-institution key) of each, never the number, until unenroll (`connectors.rs`). Per contact: a 32-bit token and its minute, for five minutes. No number, reference or message is kept with a contact (`crates/sentinel-core/src/beacon.rs`, `BeaconPublisher::record` and `publish`). Audit log: by the institution's policy |
| A6 | Does the vendor see message, call or email content? | No. Content is checked on the customer's device only; verdicts, receipts and reports carry no content and no hash of content (threat model T-14). The beacon service never receives content |
| A7 | Is data sold, shared or used for advertising or model training? | The code sends nothing that could be used so. Contractual commitment: **K6 Labs to supply** |
| A8 | Where is data stored geographically? | Institution-run: its own data centre. K6-hosted: **K6 Labs to supply** (hosting not chosen) |

## B. Encryption and key management

| # | Question | Answer |
|---|---|---|
| B1 | Encryption in transit? | Device to Sentinel service: Oblivious HTTP (RFC 9458), HPKE with X25519, HKDF-SHA-256 and AES-128-GCM, inside TLS (`crates/sentinel-oblivious`). Between services and from the institution's systems: TLS, terminated by the host. The beacon service itself listens on plain HTTP and expects TLS in front of it |
| B2 | Encryption at rest? | Customer secrets: in memory in `Zeroizing` buffers; the optional state file is sealed with AES-256-GCM under a key kept in its own file, bound to the institution, and the service will not start on a file that does not open (docs/BREACH-CONTAINMENT.md section 3.3). **Planned**: the institution's own database, with the key in its key management. On the customer's device: Android Keystore, iOS Keychain, Windows Credential Manager, macOS Keychain (`docs/SECRETS-AT-REST.md`) |
| B3 | Signing keys and where they are held | One ECDSA P-256 key per institution signs beacons and Sender Passes. Either a key file, or a key made inside an HSM over PKCS#11 that never leaves it (built, tested against SoftHSM; docs/BREACH-CONTAINMENT.md section 3.4). **Needed**: an HSM at the host. Devices accept only keys listed for the institution in the signed registry, and refuse revoked keys; a stolen or misused key is revoked on phones within a minute by an emergency stop |
| B4 | Key rotation and revocation | Rotation: add the new key to the registry, then retire the old one. Revocation: the registry carries a revocation list; a device refuses a revoked key once it has the new registry, including when offline afterwards (`a_revoked_key_is_refused`). A device that has not synced still accepts the key until it does (threat model T-7) |
| B5 | Post-quantum protection | The registry is signed with ECDSA P-256 and ML-DSA-65 together; both must verify (`both_halves_are_required`). Beacons and passes are P-256 only, short-lived (minutes) and checked against the registry |
| B6 | Who holds the registry root key? | Today a development key. **Planned**: an HSM and a recorded key ceremony with several custodians |
| B7 | Approved cryptographic libraries | RustCrypto `p256`, `hmac`, `sha2`, `aes-gcm`; `ohttp` with `rust-hpke`; ML-DSA from the `fips204` crate. None is a FIPS 140-3 validated module; outside review is in milestone 6 |

## C. Access control and authentication

| # | Question | Answer |
|---|---|---|
| C1 | How do the institution's systems authenticate? | A bearer API key per system (enrollment desk, dialer, mail). The configuration holds only each key's SHA-256; comparison has no early exit; the body is read only after authentication |
| C2 | Least privilege | Each system key is limited to the routes it needs (`enroll`, `unenroll`, `contacts`, `pass`) and has its own per-minute rate limit. Wrong route: 403; over the rate: 429 (`each_system_gets_only_its_routes_its_rate_and_an_audit_trail`) |
| C3 | Mutual TLS, key rotation | **Planned** (milestone 3: rotation and mutual TLS) |
| C4 | Vendor staff access to production | **K6 Labs to supply** (hosting not chosen) |
| C5 | Multi-factor authentication for administrators | **K6 Labs to supply** |

## D. Logging and monitoring

| # | Question | Answer |
|---|---|---|
| D1 | Is there an audit log? | Yes: one JSON line per authenticated call with time, system, route, result and a keyed hash of the customer reference. Each line includes the hash of the previous one; the chain is checked at start and an edited or removed line is reported (`crates/sentinel-beacon-svc/src/audit.rs`) |
| D2 | Does the log contain sensitive data? | No secret, number or link; the customer reference appears only as a 16-byte keyed hash (`scripts/test-institution-clients.py` checks the log for references and numbers) |
| D3 | Can logs be sent to the institution's SIEM? | The log is a plain append-only file; shipping it is **Host's**. Write-once storage is **Planned** |
| D4 | Health and availability monitoring | `GET /healthz`. Metrics and alerting: **Planned** with hosting |

## E. Application security and development

| # | Question | Answer |
|---|---|---|
| E1 | Language and memory safety | Rust for the engine and every service. On the device, each message is checked in a locked memory region that is erased and read back afterwards, with a signed receipt (`crates/sentinel-erasure`) |
| E2 | Secure development practices | Every change runs formatting, a lint pass with warnings as errors, the full test suite, fault-injection tests and a 62-check worked example in CI on Windows, macOS and Linux, plus emulator and real-phone tests for Android. Written policy: **K6 Labs to supply** |
| E3 | Dependency and supply-chain controls | Locked dependency versions (`Cargo.lock`); dependency audit tooling **Planned** for the release pipeline |
| E4 | Penetration test or code review by a third party | Not yet. An outside audit is milestone 6 |
| E5 | Known open issues | Listed with severity and status in `docs/FINDINGS.md`. Relevant to the institution: F-4 (chance of a false CONFIRMED, see `ARCHITECTURE.md` section 5) |
| E6 | Input handling | Request bodies are parsed only after authentication into fixed types; beacons and registry files that are unsorted, duplicated, wrongly cased or of the wrong length are refused as malformed (`docs/FORMATS.md`) |

## F. Privacy of the institution's customers

| # | Question | Answer |
|---|---|---|
| F1 | Can the institution, K6 Labs or a network observer learn when a customer checks a call? | No by design: devices fetch the beacon every 60 seconds while enrolled, never in response to a call; fetches go through an oblivious relay; the service fetches each beacon once per 20 seconds for all devices (threat model T-11, T-21). The relay must be run by a separate company for this to hold (**Planned**) |
| F2 | Does the beacon reveal who was contacted? | No: tokens are keyed by each customer's secret and truncated to 32 bits. It reveals the institution's contact volume per minute to anyone who downloads it (T-22); padding to a fixed size is possible |
| F3 | What happens when a customer leaves? | `POST /v1/unenroll` erases their secret; their contacts stop appearing at once. The device's copy is removed when the customer unenrolls in the app |
| F4 | Can a stolen phone be used against the customer? | A thief with an unlocked phone can see which institutions are enrolled and use Verify caller; no message history exists to read (T-24) |

## G. Incident response, continuity and third parties

| # | Question | Answer |
|---|---|---|
| G1 | Incident response plan and notification time | **K6 Labs to supply** |
| G2 | Business continuity and disaster recovery | The beacon service holds no long-term data except customer secrets; losing them means customers enroll again, and devices show NOT CONFIRMED (the safe direction) until then. Backup of the secrets: **Planned** with the institution's database. Plan: **Draft** (k6-policy-drafts/CONTINUITY.md: recovery targets, what is backed up and where, restore test); the restore itself is rehearsed (`scripts/ops/drills.py backup-restore`, 17 of 17). The decisions in it are K6 Labs' to make |
| G3 | What happens if the service is down? | Devices answer `unavailable` or, for a beacon older than 3 minutes, `stale`; neither shows CONFIRMED. Sentinel's other checks continue |
| G4 | Subprocessors | Planned: a host for the Sentinel service, and an independent oblivious relay operator. Names: **K6 Labs to supply** once chosen |
| G5 | Insurance, SOC 2, ISO 27001 | **K6 Labs to supply** |
| G6 | Right to audit | **K6 Labs to supply** (contract) |

## H. Testing the service before the pilot

A complete test environment runs on one machine: see `TEST-ENVIRONMENT.md` in this folder.
