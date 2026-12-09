# Milestone status

Groundwork percentage per milestone, from the item scores below. Method: average of item scores, rounded to 5. A milestone is done only when its sign-off checklist in the milestone plan is met and signed; the percentage measures groundwork, not acceptance. Items that need devices, store review or an outside party stay low until that happens. No fees in this file.

| # | Milestone | Groundwork | Sign-off items met |
|---|---|---|---|
| 1 | Design lock and feasibility tests | 30% | 0 of 4 |
| 2 | Shared core, Android and desktop | 30% | 0 of 6 |
| 3 | Contact beacon and institution toolkit | 45% | 0 of 4 |
| 4 | iOS app | 0% | 0 of 4 |
| 5 | Guardian, threshold intel, VoIP voice | 15% | 0 of 3 |
| 6 | Audit, pilot and launch | 0% | 0 of 3 |

Overall, weighting each milestone by its share of the fixed price: about 19% of milestones 1 to 5.

Last updated with the Android app, bindings and beacon service.

## Milestone 1: Design lock and feasibility tests

| Item | Score | Evidence or what is missing |
|---|---|---|
| Platform tests on real devices (iOS extension data sharing, DNS proxy rules, Live Caller ID Lookup, Android call screening time limit, Play default SMS and dialer path) | 0 | Needs test devices |
| ARM64 erasure test on a phone and an Apple Silicon Mac | 60 | ARM64 zero, flush and register clear with read-back (`sentinel-erasure/src/cpu.rs`) run in CI on Apple Silicon (macOS 26 arm64 runner): `mlock ok`, 29 of 29 demo checks, both injected faults refused by read-back. Compiles for `aarch64-linux-android` and `aarch64-apple-ios`. Not yet run on a phone |
| Data formats with version numbers | 80 | Registry, Sender Pass, beacon and receipt each carry `format: 1` and a domain-separated signature; a written format specification is not done |
| Sentinel threat model | 0 | Not written |
| Scope confirmed in writing for milestones 2 to 5 | 0 | Waits on the device tests |

## Milestone 2: Shared core, Android and desktop

| Item | Score | Evidence or what is missing |
|---|---|---|
| Shared core S1 to S4, S6 to S8 | 80 | `sentinel-core`, `sentinel-erasure`; worked example and controls pass (`sentinel demo`, 29 checks). Missing: on-device claim model (word lists only), parsing DKIM and STIR results from real platform data |
| Bindings (UniFFI) for Kotlin, Swift and desktop | 60 | `crates/sentinel-ffi`: engine, enrollment, beacons, worked example; Kotlin bindings generated and used by the Android app, with on-device tests in CI (x86_64 emulator). Swift and desktop bindings not generated yet |
| Android app | 35 | `android/`: call screening (block, silence, warn), text warnings, share-to-check, enrollment deep links, beacon fetch, worked example on the device; APK built in CI. Missing: default SMS role (hiding texts), local VPN link checks, signed registry download, Keystore storage, run on a real phone |
| Desktop app (Tauri), mail client, browser extension | 0 | |
| Share-to-check | 50 | Android share sheet for text and links, plus `sentinel check`; iOS and desktop not built |
| Starter registry of real US institutions | 10 | Format, signing and rollback protection built; sample data is fictional |
| Scam test library with miss and false-alarm rates | 15 | Worked example and control cases only |
| Google Play submission | 0 | |

## Milestone 3: Contact beacon and institution toolkit

| Item | Score | Evidence or what is missing |
|---|---|---|
| Beacon publisher | 80 | `crates/sentinel-beacon-svc`: HTTP service, per-minute signed beacon, tested end to end with the device engine. Missing: hosting, HSM key |
| Enrollment (pairing device and institution) | 60 | Service issues `sentinel://enroll` links; Android app opens them and enrolls. Missing: QR scanner, Keystore persistence, unenroll |
| Institution toolkit and API, Sender Pass issuer | 50 | HTTP API for enroll, contacts and passes with bearer authentication (docs/BEACON-SERVICE.md). Missing: client libraries for dialer and mail platforms, per-system keys, rate limits, audit log |
| Privacy relay | 0 | |
| App changes (automatic check at ring time, Verify caller) | 50 | Android checks the beacon automatically during call screening and refreshes beacons every minute. Missing: Verify caller button, desktop and iOS |
| Revocation honored offline | 80 | Registry revocation refuses revoked keys for passes and beacons; serial rollback refused |
| Pilot institution security package | 0 | |

## Milestone 4: iOS app

All items 0. The shared core already compiles for `aarch64-apple-ios`.

## Milestone 5: Guardian, threshold intel, VoIP voice

| Item | Score | Evidence or what is missing |
|---|---|---|
| Guardian mode (S9) | 10 | Engine raises a tier-only `guardian_alert` flag; no pairing, delivery or proofs |
| Threshold intel (S10) | 0 | |
| Voice detection | 0 | |
| Fortress mode and voice challenge | 50 | Fortress mode built and tested; voice challenge not started |

## Milestone 6: Audit, pilot and launch

All items 0.
