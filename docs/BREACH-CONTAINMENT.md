# Breach containment

For the security team of an institution that uses Sentinel, and for its examiners. What a breach of the institution, of its calling or texting vendor, or of the Sentinel service can and cannot do to members through Sentinel; the controls that contain it; and the steps to take. Every control names its code and test. Status words: **Built** (in the code and tested), **Not built** (with what closes it), **Institution's** (a decision or system on the institution's side).

## 1. The short answer

- **Sentinel gives no path to member data through phones.** The app on a member's phone holds no account number, balance, credential, transaction or message history. For each institution it keeps one random 32-byte key, in the phone's key store (Android Keystore, iOS Keychain, the OS key store on desktop; docs/SECRETS-AT-REST.md). Nothing the institution runs can send a command, code or request to a phone: phones only download signed data (the registry and the contact beacon) through an oblivious relay, and never send anything to the institution.
- **The real risk is trust, not data.** Someone inside a breached institution could try to make a scam call show "CONFIRMED: your credit union really called". The controls below limit that, let the institution switch it off in about a minute, and record every attempt for the institution's own monitoring.

## 2. Blast radius: what each breach can do

| What is breached | What the attacker gets | What they can do through Sentinel | What stops or limits it | Status |
|---|---|---|---|---|
| The institution's beacon **signing key** | The ability to sign contact beacons and Sender Passes | Without members' secrets: a beacon full of random entries so most calls match by chance. With them: CONFIRMED on chosen members' phones | Phones refuse a beacon over 100,000 entries or longer than the 5-minute window, so a forged beacon can do no worse than the honest worst case (about 1 false confirmation in 7,000 checks, not aimable; `beacon.rs` `a_stolen_key_cannot_sign_an_oversized_or_long_filter`). **Emergency stop** revokes the key on every phone at its next routine download, about a minute (section 3) | **Built** |
| The beacon service's **stored member secrets** (state or database copied) | Each enrolled member's 32-byte secret | Combined with the signing key or a contacts key: CONFIRMED for chosen members. Alone: test whether the institution contacted a member in the last 5 minutes | The state file is sealed (AES-256-GCM, fresh nonce per write, bound to the institution) under a key in its own file (`--state-key-file`), so a copy of the state file alone gives nothing; a file that does not open stops the service and is never overwritten (`tests/state_at_rest.rs`). If the key is taken too: emergency stop (signing key); per-member limit (contacts key); re-enrollment issues new secrets | **Built**; the key in the institution's key management, and storage in its own database, **Not built** |
| A **dialer, texting or mail system API key**, or the **Twilio auth token** | Recording contacts | Make the next scam call to a chosen member show CONFIRMED | At most 20 confirmations per member per hour (configurable); an institution-wide spike over 20,000 a minute pauses the service; every refusal and bad signature is a security event; a Twilio connector can be pinned to one account (`AccountSid`) | **Built** (`tests/containment.rs`) |
| The **member phone lookup data** (keyed phone hashes, for connectors) | Hashes of member phone numbers | Without the key, nothing. With the key, the numbers can be recovered by trying every number (about 10 billion: seconds on a graphics card) | The key lives in its own file (`--lookup-key-file`), never in the state file; a copy of the state alone is useless (`the_phone_lookup_key_stays_out_of_the_state_file...`). Production: a secret store or HSM separate from the database | **Built**; separate secret store **Institution's** |
| An **agent desktop key** (`safe_code` scope) | Two-way safe codes for members | Make a scam caller look genuine to a chosen member, if the scammer can also reach that member's call | Codes count against the same per-member limit; refused while paused; audited; after an emergency stop, phones refuse codes from the secrets they held (docs/SAFE-CODE.md) | **Built** (`tests/safe_code.rs`) |
| A **fraud desk key** (`alerts` scope) | The member alert feed | Learn which members asked "is this really you?" or reported a scam, and when; no content | Per-key rate and audit log; the feed holds no message, number or name | **Built** |
| **Stolen member secrets**, used to send alerts | Forged member alerts | Bother the fraud team; never change what a phone shows | 5 alerts per member per hour; unproved alerts refused and capped at 600 a minute; events carry no member data (docs/MEMBER-ALERTS.md) | **Built** (`tests/alerts.rs`) |
| An **enrollment desk key** | Enrolling member references | Issue enrollment links for references it knows; a link is useless unless a member's phone scans it | Per-key routes, rates, audit log | **Built** |
| A **report key** (`report` scope) | Daily counts of what the service did | Nothing about members: no references, numbers, secrets or times finer than a day; small counts suppressed; it cannot change anything | Read-only route; counter names from a fixed list (docs/INSTITUTION-EXPORT.md, `tests/report.rs`) | **Built** |
| The **emergency key** of the institution | Signing stop notices | Switch verification off for that institution (members see "cannot confirm") | A stop can only take trust away; the registry operator can list a new emergency key in the next release | **Built** (by design, the safe direction) |
| The **Sentinel service** (K6 Labs) | Registry serving, beacon cache, stop notices | Serve an old registry (refused: serial only moves forward), withhold beacons (phones show cannot confirm), withhold a stop notice | Phones verify everything against keys built into the app or listed in the root-signed registry; the institution can also stop by pausing its own service | **Built** |
| The **registry root key** | Deciding which keys and numbers count as an institution's | List an attacker's key or number as the institution's, for every phone | Hybrid signature (P-256 and ML-DSA-65, both required) | **Partial**: development key file today. HSM, key ceremony and root rotation **Not built** (threat model T-8) |
| A **member's phone** (malware, theft) | That phone | Nothing about other members; nothing at the institution | Secrets in the key store, not backed up; unenroll at the institution | **Built** (threat model T-24) |

## 3. Controls

### 3.1 Emergency stop (phones)

`crates/sentinel-trust/src/stop.rs`, `crates/sentinel-core/src/engine.rs` (`apply_stop`), `crates/sentinel-relay-svc` (`POST /v1/stop`).

- A stop notice names signing key ids of one institution and is signed by an **emergency key**: the institution's (kept offline by its security team, listed in its registry entry as `emergency_keys`) or the Sentinel operator's (listed in the registry body), for when the institution cannot act in time. A signing key can never sign a stop.
- The security team posts it to the Sentinel service (`POST /v1/stop`), which checks it against the registry release it serves and keeps it across restarts (`--stops-file`). From then on, the beacon request phones already make is answered with the notice: once a minute while enrolled on Android and desktop, and when the member taps Verify caller on iPhone (threat model T-21). The institution's own beacon server is not asked, so a breached server cannot suppress it.
- The phone verifies the notice against its registry, revokes the keys for good (kept in its saved state, applied to every later registry release), and drops the institution's beacon. Calls then show **"cannot confirm"**, never CONFIRMED, and Sender Passes signed by the revoked key are refused. The wording on the phone is neutral: it does not tell members that a breach occurred, because breach disclosure is the institution's.
- Older apps that cannot read a notice treat it as a bad beacon and keep their last one, which goes stale within 3 minutes; after that they confirm nothing.
- No new background work: the notice rides the existing beacon download, which already runs only while the member is enrolled.
- Tested end to end (`crates/sentinel-relay-svc/tests/breach.rs`): a stolen key and a member's secret make a scam call CONFIRMED; the stolen key and an unknown key cannot post a stop; the security team's stop is served in place of the beacon without asking the breached server; the phone then shows cannot confirm, refuses the forged beacon and the key for passes, and still does after a restart; the service keeps the stop across its own restart; the operator's key works too.

### 3.2 Limits, kill switch and event feed (the institution's service)

`crates/sentinel-beacon-svc/src/guard.rs`; options `--member-contacts-per-hour`, `--max-contacts-per-minute`, `--pause-file`, `--security-log`, `--lookup-key-file` (or the same fields per tenant), and `--state-key-file` (section 3.3).

| Control | Behaviour |
|---|---|
| Per-member limit | At most 20 contacts recorded per member per hour (default). More are answered `recorded: false` and written as a `member_limit` event |
| Spike pause | More than 20,000 contacts in one minute (default; the rate at which the beacon reaches the size phones accept) pauses the service and writes `spike_pause` |
| Kill switch | `POST /v1/pause` with a key that has the `emergency` scope. While paused, `GET /v1/beacon` answers 503 and phones show cannot confirm. **There is no resume route**: with a pause file, only deleting the file on the host resumes, and a restart does not; a stolen key can pause but never resume |
| Security events | One JSON line per event in the security log: `unknown_key`, `key_not_allowed`, `rate_limited`, `webhook_signature_invalid`, `webhook_wrong_account`, `member_limit` (route `contacts` or `safe_code`), `spike_pause`, `paused`, `resumed`, `alert_unproved`, `alert_limit`, `alert_flood`, `state_not_saved`, `signing_failed`. Fields: `time`, `institution`, `event`, `system`, `route`, `status`; never a member reference, a number or a secret (checked field by field in `tests/containment.rs`). Unknown-key events are written at most twice a minute, so a guesser cannot flood the log |
| Separate lookup key | The phone lookup key is read from its own file and never written to the state file |
| Twilio account pin | `account_sid` in a Twilio connector refuses events from any other account, even correctly signed ones |

Forward the security log with the log shipper the institution already runs (for example the Splunk Universal Forwarder, the Azure Monitor Agent for Microsoft Sentinel, or syslog). Sentinel does not ship a connector for any monitoring product (**Not built**); the format is plain JSON lines so any of them can read it.

## 4. Incident runbook

For the institution's incident response plan. Steps 1 to 3 take minutes.

1. **Contain.** Pause the beacon service: `POST /v1/pause` with the security team's emergency-scope key, or create the pause file on the host by hand. Members' phones show "cannot confirm" within about a minute.
2. **Revoke on phones.** If a signing key may be exposed, sign a stop notice with the offline emergency key and post it to the Sentinel service (`POST /v1/stop`). Every enrolled phone revokes the key at its next download. If the institution cannot do this in time, ask the Sentinel operator, whose emergency key can do it too.
3. **Rotate.** Replace the exposed API keys (systems file holds only their hashes), the Twilio auth token, and, if the state or database may be copied, the lookup key; members' secrets are replaced by re-enrolling. Phones that received the stop refuse safe codes made from the secret they held until the member enrolls again, so plan re-enrollment as part of recovery.
4. **New signing key.** Generate a new signing key and ask the registry operator to list it in a new registry release. The operator then removes the stop notice from the service's stops file, so new beacons flow; phones that have not yet fetched the new release show cannot confirm until they do.
5. **Resume.** Delete the pause file on the host. The `resumed` event is written.
6. **Review.** The audit log (hash-chained, `--verify-audit`) and the security log show which systems called what and when.

### 3.3 Member secrets sealed at rest

`crates/sentinel-beacon-svc/src/sealed_state.rs`; option `--state-key-file` with `--state`.

| Control | Behaviour |
|---|---|
| Sealed state file | Member secrets, caller-verification device keys and keyed phone hashes are written sealed with AES-256-GCM under a 32-byte key read from its own file (created if missing). A fresh random nonce on every write. In clear the file shows only the format, the institution id, a key id (a keyed hash that names the key without revealing it), the nonce and the ciphertext: no member reference, secret or phone hash |
| Bound to the institution | The format name and the institution id are the associated data: a file moved to another institution's service, or with the institution rewritten, does not open |
| Fail closed | A sealed file that does not open (wrong key, another institution, any changed byte, or no key given) stops the service before it listens, and the file is left exactly as it was, so no later save can replace the members' secrets with an empty state |
| Older plain files | A plain file from an older build is read, then saved sealed at once; the service says so. Without `--state-key-file` the service still runs on a plain file (development) and warns at every start |
| Saved on every change | An enrollment, an unenrollment or a member's device key is saved before the route answers; there is no save timer. An enrollment link is given only once its secret is on disk (a link whose secret a restart lost would leave the member's phone unable to confirm), and an institution is told a member is unenrolled only once the secret is off the disk. If the save fails the route answers 503 and writes a `state_not_saved` security event, so the institution's system retries |
| Several institutions | In the tenants file each tenant has `state_file` and `state_key_file`; the key is required (a hosted service never keeps member secrets in plain form), each tenant's key must differ, and both files count among the files no two tenants may share. One tenant's file that does not open, or another tenant's file put in its place, stops the whole service at start. Without `state_file` a tenant is in memory only |
| Atomic save | Every save writes a temporary file and renames it into place, so a crash or full disk mid-write cannot leave a half-written file (the earlier build wrote in place) |
| Copies in memory | The JSON made for a save is built in a buffer sized once and every string in it is overwritten after use |

Tested (`tests/state_at_rest.rs`, 6 tests): nothing readable in the sealed file, with a control showing the plain form does contain the planted values; a restart with the key restores every member and phone hash; a wrong key, no key, another institution, the institution renamed in the file and one changed ciphertext character are each refused, load nothing and leave the file unchanged; plain files (current and oldest format) migrate; the key file is created once and never replaced; and the real service binary refuses to start on a wrong key, leaves the file unchanged, and starts with the right key.

Tested (`tests/tenant_state.rs`, 3 tests, and `tests/member_verify.rs` `a_registered_device_key_is_saved_before_the_phone_is_answered`): two tenants each saved at once under their own key, with no member reference readable; an unenrollment is off the disk before the answer; a restart gives each tenant its own members back; a state file without a key, a key without a file, a shared state file or key file, two key files holding the same key, and two tenants' files swapped are each refused, the swapped files left unchanged; when the state file cannot be written, enrollment and unenrollment answer 503 with two `state_not_saved` events that carry no member data, and a retry succeeds once the disk is back; a registered device key is on disk before the phone is answered. Removing the save from unenrollment or from device-key registration makes these tests fail.

Cost: each save rewrites the whole file (modelled from the format with a 17-character member reference: about 120 bytes per member sealed, about 530 with a phone number and a device key, so 50,000 members is about 6 to 27 MB per change; not measured at that size). Fine for a pilot; a credit union with heavy enrollment traffic needs the database adapter below.

Where to keep the key: on different storage from the state file (a secrets mount, or the institution's key management delivering it as a file). Changing the key: put the current key file aside, give the service a new `--state-key-file` (created if missing) and the old one as `--previous-state-key-file` (in a tenants file, `previous_state_key_file`), and restart once. A file sealed under the previous key is opened with it and saved under the new key before the service listens; the service says so, and the old key file can then be destroyed and the option removed. The save is atomic, so a crash leaves the file under the old key and the same start can be repeated. Refused: a file under neither key, a previous key equal to the new one, a previous key file that does not exist (never created), and a previous key that is another tenant's file or key. Tested in `tests/state_key_rotation.rs` (4 tests, one driving the real binary: the start with both keys reseals and serves, then the new key alone serves). Rotation on a timetable, and keys from the institution's key management, are not built.

### 3.4 Signing key in an HSM

`crates/sentinel-beacon-svc/src/hsm.rs`, built with the `pkcs11` feature; options `--pkcs11-key LABEL`, `--agent-pkcs11-key AGENT_ID=LABEL` and `--pkcs11-provision` (per tenant: `pkcs11_key`), with the token from `SENTINEL_PKCS11_MODULE`, `SENTINEL_PKCS11_TOKEN` and `SENTINEL_PKCS11_PIN_FILE` (or `SENTINEL_PKCS11_PIN`).

| Control | Behaviour |
|---|---|
| Key made in the HSM | `--pkcs11-provision` creates the institution's P-256 key inside the token, sensitive and not extractable, prints its public key for the registry and exits; a label already in use is refused, so a key is never silently replaced |
| Signed inside the HSM | Beacons, Sender Passes and enrollment links are signed with CKM_ECDSA inside the token over SHA-256 of the message (low s, as the key-file build signs). The private key never reaches the service, so a copy of the host's disk or memory does not give it away |
| Weak keys refused | The service will not use a key the token does not report as sensitive, not extractable, always sensitive and never extractable: a key made outside and imported, or one that was ever exportable, is refused at start, with the reason |
| Fails closed | If the HSM fails or cannot be reached, the beacon, Sender Pass and enrollment routes answer 503 and write a `signing_failed` event; phones then show cannot confirm, and an enrollment whose link could not be signed stores no secret. Nothing is signed another way |
| Automated assistants | Each assistant's Sender Pass key can be in the HSM as well (`--agent-pkcs11-key`; `--pkcs11-provision` creates it with the institution's), signed and failing closed the same way. The service refuses to start if an assistant's key is the institution's own or another assistant's, or an assistant id is given twice, whether the keys are files or in the HSM: phones refuse an assistant pass signed with the institution's key, and a shared key would let one assistant speak as another |
| One library load | The PKCS#11 module is loaded once per process and never finalized, so several tenants' keys on one module cannot break each other |

What it does not stop: someone in control of the host can still ask the HSM to sign while they are there. The emergency stop (section 3.1) and the HSM's own audit log are what limit that.

Tested: `tests/signer.rs` (any signer, not only a key in memory, gives a beacon, enrollment link and Sender Pass a phone accepts, with a control registry that accepts none; a failing signer gives 503 on all three, stores no secret and writes three `signing_failed` events with no member data; the same for an assistant's pass, with a control key the registry does not list) and `tests/agent_keys.rs` (the real binary refuses a reused or repeated assistant key before listening) run everywhere. `tests/hsm.rs` runs against SoftHSM on Linux (`SENTINEL_TEST_SOFTHSM=1 cargo test -p sentinel-beacon-svc --features pkcs11 --test hsm`): the three signed in the token are accepted on the phone; the private key value cannot be read out; an extractable key and an imported key are refused; a second provision of a label is refused; the service binary provisions the key, starts with it, refuses a key file given as well, and stops before listening on a wrong PIN. Ten runs in a row passed. SoftHSM is a program: these tests show the code is right, not that any device protects a key.

## 5. Not built yet

| Item | What closes it |
|---|---|
| Signing keys in an HSM | Built for the institution's key and its assistants' keys, tested against SoftHSM (section 3.4). Needed: an HSM at the host, and a run of the tests against it |
| Member secrets in the institution's own database, with the sealing key in its key management (the state file is sealed today; section 3.3) | A storage adapter for the institution's database, and a key management adapter (a cloud KMS or HSM unwrapping the sealing key) instead of a key file. Key rotation is built (section 3.3) |
| Registry root key ceremony and rotation | HSM, ceremony script and witnesses (threat model T-8) |
| Ready-made connectors for monitoring products | Per-product setup notes tested against a real Splunk or Microsoft Sentinel workspace |
| A registry release reaching phones faster than on app open | The stop notice covers revocation within a minute; other registry changes still arrive when the app fetches |
| Outside security review of these controls | Milestone 6 audit |
