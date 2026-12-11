# Milestone status

Groundwork percentage per milestone, from the item scores below. Method: average of item scores, rounded to 5. A milestone is done only when its sign-off checklist in the milestone plan is met and signed; the percentage measures groundwork, not acceptance. Items that need devices, store review or an outside party stay low until that happens. No fees in this file.

| # | Milestone | Groundwork | Sign-off items met |
|---|---|---|---|
| 1 | Design lock and feasibility tests | 95% | 0 of 4 (items 3 and 4 ready for Project ROBZ; 1 and 2 need devices) |
| 2 | Shared core, Android and desktop | 60% | 0 of 6 |
| 3 | Contact beacon and institution toolkit | 75% | 0 of 4 |
| 4 | iOS app | 40% | 0 of 4 |
| 5 | Guardian, threshold intel, VoIP voice | 60% | 0 of 3 |
| 6 | Audit, pilot and launch | 0% | 0 of 3 |

Overall, weighting each milestone by its share of the fixed price: about 59% of milestones 1 to 5.

Last updated with the voice check, voice challenge, institution toolkit hardening, reported numbers, Link Guard VPN and QR scanner on Android, and beacons through the relay.

## Milestone 1: Design lock and feasibility tests

| Item | Score | Evidence or what is missing |
|---|---|---|
| Platform tests on real devices (iOS extension data sharing, DNS proxy rules, Live Caller ID Lookup, Android call screening time limit, Play default SMS and dialer path) | 75 | docs/M1-FEASIBILITY-REPORT.md: every (verify) item answered (V1 works with limits, V2 blocked with two alternatives, V3 works with limits, V4 works, V5 works with limits). **Android done on real phones**: V4 ring-time check on a Pixel 9, Galaxy S24 and moto g(30), worst call 11.5 ms of the 5,000 ms limit (docs/evidence/m1/android-real-phones.log). Still pending: iPhone recordings for V1 (App Group probe, needs an iPhone with a SIM) and V3 (Live Caller ID, needs the Apple Developer account and Apple's entitlement); V5 proof is a Play submission |
| ARM64 erasure test on a phone and an Apple Silicon Mac | 100 | Apple Silicon: docs/evidence/m1/apple-silicon-erasure.log (62 of 62, zero residue, injected faults refused). **Phones: three real ARM64 Android phones** in Firebase Test Lab (Pixel 9, Galaxy S24, moto g(30)), all tests passed, erasure with read-back in locked memory on each: docs/evidence/m1/android-real-phones.log. Locked memory is 56 KB on the Pixel and 4 MB on the Samsung and Motorola (F-2, F-9). iPhone lock limit still to measure (not a sign-off item) |
| Data formats with version numbers | 100 | docs/FORMATS.md: registry entry, Sender Pass, beacon, chain event (added), erasure receipt, advisories, each versioned; second implementation in CI. To put in the shared folder |
| Sentinel threat model | 95 | docs/THREAT-MODEL.md: 25 threats incl. spoofing, replay, relay abuse (T-23), beacon timing (T-21, T-22), lost phones (T-24), voice (T-25); statuses brought up to date. To put in the shared folder |
| Scope confirmed in writing for milestones 2 to 5 | 100 | docs/M1-SCOPE-CONFIRMATION.md: changes from the tests, scam-library and voice targets. **Signed by Project ROBZ on 2026-12-11** (signed copy held by Project ROBZ); two items stay provisional on device tests |

## Milestone 2: Shared core, Android and desktop

| Item | Score | Evidence or what is missing |
|---|---|---|
| Shared core S1 to S4, S6 to S8 | 85 | `sentinel-core`, `sentinel-erasure`; worked example and controls pass (`sentinel demo`, 33 checks), including the on-device scam model (docs/MODEL.md). Missing: parsing DKIM and STIR results from real platform data |
| Bindings (UniFFI) for Kotlin, Swift and desktop | 85 | `crates/sentinel-ffi`: Kotlin bindings used by the Android app; Swift bindings and XCFramework in `apple/` (SentinelKit), tested in CI on macOS and in the iOS Simulator; the desktop app uses the same surface as a Rust library |
| Android app | 65 | Built; all 21 on-device tests pass on the CI emulator (Android 14), and **on three real phones** (Pixel 9, Galaxy S24, moto g(30); Firebase Test Lab, 18 passed and the 3 relay-service tests skipped by design on each; docs/evidence/m1/android-real-phones.log). Checks texts up to about 4.4 KB in locked memory (F-9): Link Guard in every app (local DNS-only VPN that stops scam, lookalike and reported sites, with a notification), QR scanner (enrollment, guardian pairing, and QR links checked before opening), unenroll, beacons and signed registry through the service and oblivious relay, report a scam number. `android/`: call screening (block, silence, warn), text warnings, share-to-check, enrollment deep links, beacon fetch, worked example on the device; APK built in CI. Missing: default SMS role (hiding texts, which needs Play approval of the SMS permission), a Play listing |
| Desktop app (Tauri), mail client, browser extension | 55 | `desktop/` (docs/DESKTOP.md): Tauri 2 app for Windows, macOS and Linux with message and link checks, Link Guard (clipboard), protection status, enrollment; CI builds installers and self-tests on all three. Browser extension (docs/BROWSER-EXTENSION.md) for Chrome, Edge, Brave and Firefox, using the app as native host: a real Chromium end-to-end test replaces an impersonating page with a warning and leaves the institution's real site alone (passes 10 of 10 on Windows here and in CI on Windows, macOS and Linux). Inbox Check (docs/MAIL.md): read-only IMAP scan of recent mail using the provider's DKIM and DMARC results and Sentinel-Pass headers; end-to-end test against a real IMAP server checks five messages and that all stay unread. Missing: OAuth sign-in (Gmail, Outlook), new-mail watching, notifications, store listings, code signing |
| Share-to-check | 65 | Android share sheet; paste-to-check in the iOS and desktop apps; `sentinel check`. Missing: iOS share extension |
| Starter registry of real US institutions | 50 | Signed releases: `sentinel registry keygen|sign|verify` (docs/REGISTRY-RELEASES.md), tested on this list. registry/us-starter.json: Chase, Wells Fargo, Capital One, Discover, Navy Federal, and now the IRS, USPS and Cash App (the most impersonated names in US scam texts; new kind `government`); names, own domains and the customer-service number quoted from each one's own contact page (page and date recorded, checked by test); impersonation of each is stopped and points to the real number; finding F-7 fixed on the way. Missing: the larger banks whose pages need a browser to read, sending numbers and short codes, a signed production release. A friend naming a service as the means ("pay me back on Cash App", "sent it by USPS") is not treated as a claim. Contact pages that load numbers with JavaScript: scripts/contact-numbers-rendered.py; Bank of America, Citi, Amex, PayPal and PNC pages did not yield a labelled number this way and still need checking by hand |
| Scam test library with miss and false-alarm rates | 90 | Tuning library (62 cases) asserted in CI as a regression floor. **Real texts** (SMS Spam Collection, the half not used in training, 2,351 genuine): **0.3% warned, 0% held** (targets 5% and 1%); spam flagged 87% (docs/MODEL.md, docs/real-sms-report.json). Synthetic held-out sets: 92% and 95% of scams caught, no legitimate message held. **Real phishing texts never trained on** (SMS Phishing Dataset, CC BY 4.0): 88% flagged, genuine 0.6% warned (docs/real-smishing-report.json). **Real texts impersonating the US registry institutions** (IMC 2025 dataset, CC BY 4.0, 390 reported texts naming the IRS, USPS, Chase, Wells Fargo, Navy Federal, Capital One or Cash App; held-out half never looked into): 85% flagged with the published placeholders, 94% with links restored (modeled); claim recognition widened for "CHASE:", "WellsFargo" and "I.R.S" spellings from the development half only, genuine rates unchanged (docs/MODEL.md, docs/real-impersonation-report.json). Missing: genuine texts from these institutions to measure false alarms on real bank alerts |
| Google Play submission | 0 | |

## Milestone 3: Contact beacon and institution toolkit

| Item | Score | Evidence or what is missing |
|---|---|---|
| Beacon publisher | 80 | `crates/sentinel-beacon-svc`: HTTP service, per-minute signed beacon, tested end to end with the device engine. Missing: hosting, HSM key |
| Enrollment (pairing device and institution) | 85 | Unenroll on Android, iPhone, desktop and the service; desktop keeps enrollment links in the OS key store (Windows Credential Manager, macOS Keychain; round trip tested); Android QR scanner. Service issues `sentinel://enroll` links; Android, iPhone and desktop apps open them and enroll; Android keeps them under a Keystore key and the iPhone in the Keychain, across restarts (docs/SECRETS-AT-REST.md). Missing: a real institution enrolling customers |
| Institution toolkit and API, Sender Pass issuer | 75 | Per-system keys limited to their routes, per-key rate limits, hash-chained audit log with tamper check, unenroll, Python and JavaScript client libraries tested against the real service (docs/BEACON-SERVICE.md). HTTP API for enroll, contacts and passes with bearer authentication (docs/BEACON-SERVICE.md). Missing: client libraries for dialer and mail platforms, hosting |
| Privacy relay | 65 | Beacon downloads and the signed registry now go through the service and the oblivious relay (the institution sees one request with no device headers; test in relay.rs); desktop and Android use it. docs/OBLIVIOUS-RELAY.md: Oblivious HTTP (RFC 9458) gateway in the service and a separate relay binary; desktop sends every service request through it when set; scam-store reports keep one-network-counts-once through a relay-signed network tag; tested end to end over HTTP. Missing: phones and beacon downloads through it, an independent operator |
| App changes (automatic check at ring time, Verify caller) | 80 | Beacon downloads through the oblivious relay on desktop and Android. Android checks the beacon automatically during call screening; Verify caller on desktop, Android and iPhone (docs/VERIFY-CALLER.md). Missing: beacon downloads through an oblivious gateway, the pilot institution check |
| Revocation honored offline | 80 | Registry revocation refuses revoked keys for passes and beacons; serial rollback refused |
| Pilot institution security package | 50 | `docs/pilot-package/`: architecture and data-flow diagrams with the data inventory and cryptography; security questionnaire answers drawn from the code; a one-command test environment (institution beacon service, Sentinel service, oblivious relay, two devices through `sentinel verify-call`) in which the institution's real call shows CONFIRMED, a spoofed call from the same number shows NOT CONFIRMED, and the institution sees one download for both devices with nothing naming a device or customer (11 of 11, in CI). Missing: K6 Labs' policy answers (incident response, continuity, certifications, subprocessors), hosting so the institution can reach it, the institution's own questionnaire |

## Milestone 4: iOS app

| Item | Score | Evidence or what is missing |
|---|---|---|
| Engine on iOS (SentinelKit Swift package) | 70 | XCFramework for iOS, Simulator and macOS; Swift tests pass on macOS and in the iOS Simulator in CI. Not yet on a phone |
| Messages filter extension (texts from unknown senders) | 45 | `apple/App/MessageFilter`: impersonation to Junk, proven senders to Transactions; category logic tested in the Simulator; app and extension build in CI (unsigned). Not run on a phone; no signing or App Group yet |
| Call Directory extension (caller labels) | 40 | `apple/App/CallDirectory`: labels registry numbers "Name? Check in Sentinel", never "verified", sorted as iOS requires (tested). Not run on a phone; blocking list not built |
| Link protection (Safari extension, encrypted DNS) | 30 | Safari Link Guard extension (`apple/App/SafariExtension`): the same extension as Chrome and Firefox, verdicts from SentinelKit in the app extension handler (verdict logic tested in the Simulator; builds in CI). Not run in Safari on a phone; encrypted DNS not built |
| Mail client | 40 | docs/MAIL.md: Inbox Check in the iPhone app through the shared `sentinel-mail` crate (read-only IMAP over TLS, sender, date and verdict only, password in the Keychain); tested in CI against a real IMAP server (five verdicts, nothing marked read). Missing: a full mail reading app, OAuth sign-in (Gmail, Outlook), new-mail notifications, a phone run |
| Verify caller | 50 | docs/VERIFY-CALLER.md: in the iPhone app (and desktop, Android); CONFIRMED / NOT CONFIRMED from the institution beacon, or why not, with the real number; worked example V1 to V6 and a test against the institution service. Missing: the sign-off check against a pilot institution test environment, a phone run |
| App Store submission | 0 | Needs an Apple developer account |

## Milestone 5: Guardian, threshold intel, VoIP voice

| Item | Score | Evidence or what is missing |
|---|---|---|
| Guardian mode (S9) | 70 | docs/GUARDIAN.md: in-person pairing with a six-digit comparison code; signed, sealed, fixed-size alerts that cannot carry content, numbers or names (no text field); relay service; desktop app, Android and iPhone in both roles (QR or link pairing), tested on the Android emulator and in Swift tests through a real oblivious relay; worked-example check that the guardian receives the 2:14 alert and sees no content; desktop end-to-end over HTTP. Missing: Android and iOS screens and push, zero-knowledge proofs of counts, keys in the OS key store, hosted relay |
| Threshold intel (S10) | 60 | Reported scam numbers: same reports and threshold as stores, indistinguishable to the relay; a text or call from a reported number is flagged (worked example N1), Android report button and on-device test. Threat advisories (docs/ADVISORIES.md): the watchtower turns public breach news into signed advisories every six hours behind an accuracy gate. Built for scam stores (docs/SHOP-CHECK.md): signed reports of keyed site fingerprints from registered reporter keys (proof of work), counted only once a key is a day old and once per network, published at 3; reports can go through the oblivious relay; lookalike watch list from newly registered domains. Missing: device attestation (needs Google and Apple developer accounts), intel for phone numbers and senders |
| Voice detection | 40 | docs/VOICE.md: model on ASVspoof 2019 (commercial-use licence), desktop call voice check inside the erasure gate. Model v3 (small CNN, replaces v1; v2 tried and dropped). Held-out (unseen attacks): 49.9% caught at 0.2% false alarms clean, 47.0% phone band, 48.2% Opus; Rust port matches PyTorch and runs inside the gate. Below the proposed target (80% at 2%); target not yet signed |
| Fortress mode and voice challenge | 75 | Voice challenge: random repeat-back phrase scored by the voice check, family code word kept as a slow salted hash in the OS key store (desktop). Fortress mode built and tested; voice challenge not started |

## Milestone 6: Audit, pilot and launch

All items 0.
