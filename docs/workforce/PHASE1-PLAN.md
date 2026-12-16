# Sentinel Workforce Edition: Phase 1 build plan (credit union staff pilot)

Draft 0.1, 15 December 2026. Follows `PHASE0-DESIGN.md` and its approved decisions (section 12). Phase 1 is the smallest set that protects the pilot credit union's own staff, sold in the same contract as member protection. Estimates are **build days** (one engineer, including tests and docs, excluding waiting for outside parties). They are judgments, not measurements.

## 1. Scope

**In Phase 1:**
- the company directory;
- verified internal contacts;
- help-desk caller verification in both directions;
- payment and bank-detail change verification;
- scam in progress feeding a risk claim;
- conditional access for the pilot's identity provider (assumed Microsoft Entra ID; decision 5);
- managed app configuration on Android and iPhone, and silent Windows install through Intune;
- a command-line admin tool and a minimal help-desk page;
- monthly aggregate reports;
- the employee notice.

**Not in Phase 1** (Phase 2):
- hosted multi-tenant service;
- web admin console, SSO and SCIM;
- Okta and Google;
- meeting badges;
- ticket-tool and accounts-payable connectors;
- Slack and Teams chat on desktop;
- macOS work mode;
- SOC 2 work.

## 2. Work items

| # | Item | Crates and files touched | Needs from outside | Estimate |
|---|---|---|---|---|
| W1 | **Company directory format**: signed, serial, expiry, entries with roles, keys, safe routes, `may_ask`, signed `policy`, emergency keys; refuses rollback, unknown roles, duplicate ids, and any entry claiming a public institution's name, domain or number | `sentinel-trust/src/directory.rs` (new), `lib.rs`; `docs/FORMATS.md` new section; format vectors | None | 2 |
| W2 | **Engine with directories**: holds the public registry plus directories; origin matching for directory entries (`<tenant>/<entry>` ids); "Verified: [Company] [Role]" wording; executive-name rule (directory claim plus ask or pressure); bank-detail change pretext phrases with controls; `Durable` per-directory serial (optional field) | `sentinel-core/src/engine.rs`, `origin.rs`, `stage.rs`, new `workforce.rs`; tests `tests/workforce.rs`; worked example W-cases in `demo.rs` | None | 4 |
| W3 | **Device-bound key, core side**: registration record, approval, payment verification and risk claim formats (`deny_unknown_fields`, no text fields); verification with expiry, audience, nonce and revocation; reason codes | `sentinel-trust/src/devicekey.rs` (new); FFI entry points | None | 2 |
| W4 | **Device-bound key, Android**: Keystore key, StrongBox when present, user authentication required for every use; `BiometricPrompt` with device credential; attestation chain sent at registration | `android/.../DeviceKey.kt` (new), screens | Real phone to verify StrongBox and biometric behaviour (CI emulator has neither) | 3 |
| W5 | **Device-bound key, Windows**: TPM-backed key through the platform crypto provider, Windows Hello for each use | `desktop/src/devicekey.rs` (new) | VERIFY Windows Hello key API from Rust; a TPM machine (this PC) | 3 |
| W6 | **Device-bound key, iPhone**: Secure Enclave key with `.userPresence` | `apple/Sources/SentinelKit/DeviceKey.swift` | Not testable until CI returns in January; App Attest needs the Apple account | 2 |
| W7 | **Staff routes on the beacon service**: scopes `helpdesk`, `payments`, `risk`; `POST /v1/staff/register` (device key, after IdP sign-in or IT code), `POST /v1/staff/challenge`, `GET /v1/staff/challenge/{id}`, `POST /v1/staff/approve`, `POST /v1/staff/payment` (case and second approver), `POST /v1/staff/risk`; all audited; OpenAPI minor version; contract test | `sentinel-beacon-svc/src/staff.rs` (new), `lib.rs`, `openapi.json`, `tests/staff.rs` | None | 6 |
| W8 | **Help-desk page and clients**: a small page served by the staff service (start a check, read the code, see the result and reason); `verify_caller()` and `payment_case()` in the Python and JavaScript clients | `sentinel-beacon-svc/src/console.html`, `clients/python`, `clients/js`, `scripts/test-institution-clients.py` | None | 2 |
| W9 | **Employee screens**: "Verify me to the help desk" (with "Did YOU call the help desk?" and "Someone called me"); "Record a payment check"; "My risk record" with one-tap appeal; work-mode banner | Android, desktop, iPhone | None | 4 |
| W10 | **Managed configuration**: read `sentinel.*` keys (`RestrictionsManager` on Android, `com.apple.configuration.managed` on iPhone, registry policy on Windows); refuse work mode outside a work profile or managed app | Android `app_restrictions.xml`, iPhone, desktop | Intune test tenant to prove the profile end to end (VERIFY trial terms) | 2 |
| W11 | **Risk signals and claim**: signals from section 9.2 of the design computed on events (no timers); claim minted on change and at sign-in; cleared on condition end or a verified help-desk action | `sentinel-shield`, `sentinel-core/src/workforce.rs`, apps | None | 3 |
| W12 | **Shared Signals transmitter**: the staff service turns verified risk claims into CAEP events (signed Security Event Tokens) for any receiver; a reference receiver for CI | `sentinel-beacon-svc/src/ssf.rs` (new), `scripts/ssf-receiver.py` | VERIFY final SSF and CAEP specifications | 3 |
| W13 | **Entra ID path**: device risk through the Intune Mobile Threat Defense partner connector and step-up through an Entra external authentication method | New connector module | **Microsoft partner approval (decision 6)**; lead time unknown | 5 after access |
| W14 | **Admin tool**: `sentinel directory keygen | add | remove | sign | verify | stop` | `sentinel-cli` | None | 1 |
| W15 | **Monthly reports**: counters from a fixed list, monthly, floor of 5, read-only scope; reuse the `institution-export` branch | `sentinel-beacon-svc/src/export.rs` | Export branch merged first | 1 |
| W16 | **Report to security**: employee-initiated, shows exactly what is sent, content only as a separately confirmed attachment | Apps, staff service | None | 1 |
| W17 | **Windows install through Intune**: packaged for Intune's Win32 app or MSIX (VERIFY which), silent install, managed configuration | `desktop/` packaging | Code-signing certificate | 1.5 |
| W18 | **Docs and registers**: employee notice; `docs/workforce/STAFF-PILOT.md` runbook; THREAT-MODEL WT entries; CLAIMS-MAP rows; FINDINGS; blast-radius row for the staff service | docs | Company counsel reviews the notice | 1.5 |

**Total:**
- about 47 build days, with W13 needing partner access first;
- about 36 days for everything that needs no outside party (W1 to W3, W7 to W9, W11, W12, W14 to W16, W18, plus the Android and Windows key work).

**Order:**
1. W1, W3, W2, W14 (core, no accounts);
2. W7, W8, W12;
3. W4, W5, W9, W10, W11;
4. W15, W16, W17, W18;
5. W6 when CI returns;
6. W13 when access arrives.

## 3. Acceptance tests

Each test is in CI unless it says otherwise. Each refusal is asserted by its reason code.

**Directory and contacts**
1. A signed directory verifies. Edited, rolled back, expired, unknown-role and duplicate-id directories are refused.
2. A directory entry claiming a public institution's name, domain or number is refused, and the public registry still wins for that contact.
3. A genuine help-desk call recorded in the staff beacon shows "Verified: Harbor Credit Union IT Help Desk". The same number with no beacon record is not confirmed. A text "from IT" with a password-reset link from an unlisted number is contradicted.
4. Executive name rule:
   - a message naming the CFO, from an address not in the CFO's entry, that asks for a payment or gift cards, is contradicted;
   - the same name in an ordinary message with no ask is not;
   - ten friend-text controls with common first names produce no warnings.
5. A bank-detail change email claiming a directory vendor, without that vendor's proof, is contradicted. The advice shown names the directory route and never the contact details in the message. A genuine vendor email with the vendor's own-domain DKIM and DMARC and no change request is not flagged.

**Help-desk verification**

6. A voice-only caller with no enrolled device: the check ends `no-enrolled-device` or expires (`expired`). It never ends approved.
7. A stolen password plus SIM swap, simulated as a fresh device with the user's phone number and no registered key: the approval is refused (`unknown-device-key`).
8. Wrong code, expired code, replayed approval and revoked device key are each refused with their code.
9. "Someone called me" declines the check and creates an incident signal. The incident has no content, number or name beyond the employee.
10. An approval from a device whose shield reports a remote-access tool active returns `device-at-risk`.
11. A genuine approval passes, and the help-desk page shows the time and "hardware key". A software-key device shows "software key", and the policy can refuse it.
12. Outbound: the help desk's safe code shown on a staff call matches on the employee's app, and a wrong code does not.

**Payments**

13. A payment check above the threshold without a second approver is `needs-second-approver`. A second approval from the same device or the same person is refused. Two distinct people produce a signed receipt that verifies offline.

**Conditional access** (against the reference receiver until a provider test tenant exists, and labelled so)

14. Simulated attack: an unverified "IT help desk" call plus a remote-access tool started. A `high` claim reaches the receiver, measured in seconds (real, on the test machine), and an incident signal with no content goes to the security feed.
15. The call ends and the tool stops: a `none` claim follows. With the opt-in, access returns after step-up from the enrolled device.
16. Network capture: during test 14, the only bytes leaving the device are the signed claim. Its fields are exactly the design's list, and no number, URL, app name or text appears. This uses the recording-proxy method of `scripts/pilot-test-env.py`.
17. Provider or service unreachable: no claim is treated as "none", nothing is granted, and the existing policy applies.
18. Replay: expired, wrong-audience, reused-nonce, revoked-key and unregistered-key claims are each refused with their code.

**Privacy and separation**

19. Every staff format is `deny_unknown_fields` with no free-text field, and a test asserts that no format field can carry more than 64 characters except signatures and keys.
20. Work mode refuses to run outside a work profile or managed app. A personal-side source (a notification from a personal-profile app) never reaches the engine (on device, Android).
21. Monthly report: counts of 1 to 4 appear as 0 and are named as suppressed. No per-employee row exists.

**Platform notes**
- Android tests 6 to 11 and 20 need a real phone for biometric and StrongBox; the emulator covers the flow with a software key, labelled as such.
- iPhone tests wait for CI in January.

## 4. Risks

| Risk | Effect | Mitigation |
|---|---|---|
| Microsoft partner approval is slow or refused | No native Entra integration in the pilot | Pilot runs with help-desk verification, payment checks and incident signals. Conditional access goes through the standards path to whatever receiver the pilot can run, or waits |
| Pilot uses Okta or Google, not Entra | W13 changes | Okta's shared-signals path is closer to W12. Re-estimate when known |
| Work profile hides calls and texts on personal Android | Less coverage on personal phones | Stated in the notice. Company phones get full coverage |
| Executive-name rule false alarms | Staff ignore warnings | Rule needs an ask or pressure. Controls in CI. False-alarm budget measured in the pilot |
| Patent review of the help-desk flow | Possible redesign | Review before go-live (decision 2). The flow is kept pull-only and per-request |
| Help-desk adoption | Agents skip the check | Pilot metric "resets verified". The credit union sets the rule "no reset without approval" |
