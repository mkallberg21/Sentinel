# Attack surface

Every way something outside the app can reach Sentinel's code, what it can send, and why each part is there. Written for vendor-risk and security reviews; checked against the code at the commit that adds it. Sentinel is a member-side app: an app the member installs on their own phone or computer, plus services the institution and Project ROBZ run.

## 1. Apps

### Android (`android/app/src/main/AndroidManifest.xml`)

| Component | Reachable by | What it accepts | Why it exists | Guard |
|---|---|---|---|---|
| `MainActivity` (exported, launcher) | Any app, links | `sentinel://enroll?...` and `sentinel-guardian:` links | Enrollment and guardian pairing from a QR code or the institution's app | Links are parsed by `parse_enrollment_uri` and `GuardianLink::from_uri`, both fuzzed; enrollment asks the member to confirm |
| `ShareActivity` (exported) | Any app's share sheet | Plain text | Share-to-check | Checked inside the erasure gate like any message; too-large items refused |
| `LinkCheckActivity` (exported) | Any app opening an http or https link | One URL | "Open with Sentinel" | Same as above |
| `SentinelCallScreeningService` (exported) | Android only (`BIND_SCREENING_SERVICE`) | The incoming call's number and the carrier's verification status | Checks calls at ring time | Only the system can bind it |
| `SmsReceiver` (exported) | Android only (`BROADCAST_SMS`) | Incoming texts | Checks texts | Only the system can send `SMS_RECEIVED` with that permission |
| `ChatNotificationListener` (exported) | Android only (`BIND_NOTIFICATION_LISTENER_SERVICE`), after the member grants it | Notifications of listed chat apps | Checks chat messages | Off until the member turns it on after a disclosure; reads only listed chat apps |
| `DnsGuardService` (not exported) | The app itself (`BIND_VPN_SERVICE`) | DNS names the phone looks up | Link Guard | On-device only; no traffic leaves through it; off until the member turns it on after a disclosure |
| `GuardianJob` (not exported) | The system job scheduler | Nothing from outside | Delivers Family Guardian alerts when the network returns | No background loop; the job runs when the system decides |

Permissions: texts (`RECEIVE_SMS`), notifications, `RECEIVE_BOOT_COMPLETED` (only to keep the guardian job scheduled after a restart), internet and network state, screen-recording detection (Android 15), and a named list of remote-access apps instead of "see all apps". Backups are off (`allowBackup="false"`), release builds allow only https (`network_security_config.xml`). No accessibility service, no device admin, no root.

### Desktop (Windows, macOS, Linux; `desktop/`)

| Part | Reachable by | Guard |
|---|---|---|
| App window (Tauri 2) | The member | The window may call only the app's own commands (`capabilities/default.json`: `core:default`); content security policy allows scripts only from the app itself |
| App commands (40) | The app's own window only | Not reachable from web pages or other programs |
| Native messaging host | The browser, only for the listed Sentinel extension IDs | Standard input and output, no network port; 64 KB per message, URLs up to 8 KB, `http` or `https` only; two request types (`check-link`, `ping`) |
| Network listeners | None | The app opens no listening port (the only listener in the desktop code is a test's fake relay) |

### Browser extension (`browser-extension/manifest.json`)

Permissions: `webNavigation`, `nativeMessaging`, `tabs`, `storage`; a content script on http and https pages that shows the warning. It sends addresses only to the local desktop app, never to a server. No remote code: Manifest V3 forbids it.

### iPhone (`apple/App`)

Message filter, call directory, Safari extension and share extension. iOS gives each only what the platform allows (no call audio, no other apps' messages). Not yet run on a phone.

## 2. Services

| Service | Listens | Who calls it | Guard |
|---|---|---|---|
| Beacon service (institution) | One HTTP port | The institution's systems (keyed routes) and anyone (`GET /v1/beacon`, `POST /v1/ask`) | Per-system keys limited to routes, rate limits, audit log, body limits, kill switch, member limits (docs/BEACON-SERVICE.md, docs/BREACH-CONTAINMENT.md) |
| Relay service (Sentinel) | One HTTP port | Phones through the oblivious relay | Proof-of-work reporter keys, body limits, no member data stored |
| Oblivious relay | One HTTP port | Phones | Forwards encrypted requests only; keeps no logs |

TLS is terminated by the host's proxy (`deploy/Caddyfile`).

## 3. Unsafe code

`unsafe` appears only where Sentinel must touch memory directly to erase it: 58 places, almost all in `sentinel-erasure` (locked arena allocator, non-temporal zeroing, cache flushing, register clearing, the locked key store), plus `Export` marker impls in `sentinel-core` (types allowed to leave the gate, which must own their data) and one platform call each in `sentinel-shield` and the desktop screen-text reader. Each is exercised by the erasure tests and the fault-injection build (`sentinel faults`: both injected faults must be refused). A Windows register-clearing defect was found and fixed this way (FINDINGS F-8). Every other crate has no unsafe code.

## 4. Update channels

| Channel | Signed by | What a device refuses |
|---|---|---|
| App updates | Google Play, the App Store, and the desktop installer signature | Whatever the store or OS refuses. Desktop code signing certificates are not yet obtained (GAP) |
| Registry releases | Registry root (P-256 and ML-DSA-65, both required) | Bad signature, older serial, not yet valid; expired releases give no proof (docs/RESILIENCE.md) |
| Threat advisories, device-safety additions, stop notices | Keys the registry lists | Unlisted or revoked keys, older serials, malformed content; they can only add warnings or remove trust |
| Beacons | The institution's listed key | Unlisted or revoked key, oversized or over-long filters |

No channel can run new code on a device. Data updates can only make Sentinel stricter, except a registry release, which is why its signing is being moved to 2 of 3 independent signers (docs/spec/verified-contact.md, section 9).

## 5. Parsers and fuzzing

Every parser that takes outside input is mutation-fuzzed in `crates/sentinel-core/tests/fuzz.rs`: messages, calls, chat and links through the engine; store pages, actions and voice audio; registry releases, beacons, Sender Passes, stop notices and advisories; enrollment and guardian links, safe codes and alert kinds. Invariants: no panic, the erasure gate keeps working with clean receipts, and no altered signed object is accepted. Not yet covered: mail parsing (`sentinel-mail`), the desktop native host's framing and the QR image decoder; coverage-guided fuzzing (libFuzzer) on Linux CI.
