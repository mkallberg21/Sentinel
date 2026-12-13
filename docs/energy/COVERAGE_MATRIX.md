# Coverage matrix: breach types, where each is caught, and blind spots

13 December 2026. Basis: the repository at commit `b9b6388`, plus branch `energy-event-driven` (draft PR #2) where noted.

**Read this first.** Sentinel today is a standalone app (Android, iOS, desktop) plus an institution beacon service and relay. It is not yet an SDK embedded in a banking app. It has no feed of the institution's logins, transactions or account changes, it has no push channel, and it makes no device integrity checks. So most rows below are **GAP**: the design layer they belong in is stated, but nothing is built. A GAP row's "battery cost" is "not measured": nothing was built, so nothing could be measured, and no figure is estimated here.

**Layers** (from the brief): **S** server (always on, no phone battery), **E** on-device event-driven, **P** on-device push-triggered, **B** on-device OS-scheduled background.

**Status:** **Built** (in the code and tested), **Partial**, **GAP** (not built).

## What exists on the device today, by layer

| Layer | Android | iOS |
|---|---|---|
| E (event) | Incoming call (call screening role), incoming text (`RECEIVE_SMS`), chat app notifications (notification access), shared item, link opened, Verify Caller, app open | Messages filter extension (unknown senders only), share extension, Safari extension, Verify Caller, app open |
| P (push) | **None.** No FCM | **None.** No APNs |
| B (background) | `GuardianJob`: JobScheduler, 15 minutes, network required, **only while a Family Guardian pairing exists**. On `main` only, also a 60-second beacon loop while the process is alive; branch `energy-event-driven` removes it (BASELINE.md) | **None.** No background modes declared. The Call Directory extension runs only when the app asks iOS to reload it |
| Persistent | Link Guard (`VpnService`), only when the user turns it on | None |

## Matrix

| # | Breach type | Layer(s) | Trigger | Detection latency | Battery cost | Blind spot | Compensating control | Status |
|---|---|---|---|---|---|---|---|---|
| 1 | **Impersonation call** (caller claims to be the institution) | E, S | Incoming call (Android call screening); Verify Caller (both) | At ring time on Android; on demand on iOS | Measured: engine check on the main thread (`main`) or a background thread (branch), plus at most one beacon fetch per 2 minutes when calls arrive. See BASELINE.md | **iOS cannot check a call as it rings** (Call Directory gives static labels only; Live Caller ID Lookup needs Apple approval and an account). Beacon fetch at ring time can miss its 2.5 s deadline on a poor network (branch); the call is then neither confirmed nor denied | Verify Caller on iOS; institution records its real calls in the beacon service; customer education | Built (Android), Partial (iOS) |
| 2 | **Impersonation text or chat message** | E | Text arrives (Android); unknown-sender text (iOS filter); chat notification (Android) | At arrival | Measured per check (BASELINE.md) | iOS filters only unknown senders and never iMessage from contacts; RCS on Android is not delivered to `RECEIVE_SMS`; Android SMS access depends on a Play exception (PLATFORM_COMPLIANCE.md) | Share-to-check on both; institution sends from registered numbers so genuine texts are proven | Built, with platform limits |
| 3 | **Phishing link / lookalike site** | E | Link opened (Android Link Guard, Safari extension, browser extension); shared link | At the lookup | Link Guard is a persistent VPN while on: **not measured yet** | Only while Link Guard is on (Android) or in Safari (iOS); other browsers on iOS not covered | Server-side takedown feeds (not built) | Built (opt-in) |
| 4 | **Root / jailbreak** | E (+S verifies) | App open, login, payment, payee change | At the event | Not measured (not built) | Device compromised between sessions is not seen until the next event; attestation APIs can be fooled on some rooted devices | Server requires a fresh, server-verified verdict for high-risk actions; step-up or block | **GAP** (review SR-09). Needs Play Integrity (Android) and App Attest/DeviceCheck (iOS), verdicts checked on the server |
| 5 | **Emulator** | E (+S) | Same as 4 | At the event | Not measured (not built) | Same as 4 | Same as 4 | **GAP** |
| 6 | **Hooking / instrumentation** (Frida, Xposed) | E (+S) | Same as 4 | At the event | Not measured (not built) | In-process hook detection is unreliable by nature; a determined attacker can hide | Attestation (app integrity verdict), server-side risk scoring | **GAP** |
| 7 | **Tampered or repackaged host app / SDK** | E (+S) | Same as 4 | At the event | Not measured (not built) | None if verdicts are checked on the server, except devices where attestation is unavailable | Play Integrity `appIntegrity`; App Attest key per install; receipts signed with an attested key (review SR-02) | **GAP** |
| 8 | **Credential stuffing** | S | Login attempts at the institution | Real time, on the institution's side | 0 on the phone | Sentinel sees no logins | The institution's identity provider: rate limits, bot defence, breached-password checks | **GAP** for Sentinel; institution's existing control |
| 9 | **Session hijacking** | S (+E) | Each API call; SDK can bind the session to a device key | Per request | Not measured (not built) | A stolen token works until expiry unless bound to the device | Device-bound session keys (attested), short token lifetimes | **GAP** |
| 10 | **New-device login** | S, P | Login from an unseen device | Seconds (push to the customer's enrolled device: "Was this you?") | Not measured (not built) | Customer's phone offline or push disabled | Step-up on the new device; email notice | **GAP** (no push) |
| 11 | **Impossible travel** | S | Login or payment location (IP) | Real time | 0 on the phone (no location on the device, by design) | IP geolocation is coarse; VPNs | Institution fraud system | **GAP** for Sentinel |
| 12 | **SIM swap / number port-out** | S | Before sending an OTP by SMS, and on high-risk actions: query the carrier's SIM-swap status | Real time when queried | 0 on the phone | **Cannot be detected on the victim's phone**: it loses service. iOS gives no SIM change signal; Android's needs `READ_PHONE_STATE` | Carrier SIM-swap API at the institution; do not use SMS one-time codes for high-risk actions; device-bound keys | **GAP** |
| 13 | **Overlay attack** (Android) | E | Payment, payee change, login screens | At the event | Not measured (not built) | Host app screens only | `setHideOverlayWindows(true)` (API 31+, normal permission) on sensitive screens; touch filtering for obscured windows | **GAP** (host-app integration in the SDK) |
| 14 | **Accessibility-service abuse** (Android) | E (+S) | Login, payment | At the event | Not measured (not built) | Malware enabled after the check; legitimate assistive apps must not be blocked | Report enabled non-allowlisted services as a risk signal to the server; step-up rather than block | **GAP** |
| 15 | **SMS / notification interception** (OTP theft) | S (+E) | OTP issuance | n/a | 0 on the phone | Not reliably detectable on the device (other apps' notification access is not visible to an app) | Stop sending OTPs by SMS for high-risk actions; device-bound approval in the app | **GAP** (design rule for the institution) |
| 16 | **Screen sharing / remote access during a session** | E | Payment, payee change | At the event | Not measured (not built) | Remote-access apps that do not use screen capture APIs | iOS `UIScreen.isCaptured`; Android 15 screen-recording callback, `MediaProjection` state, declared package queries for known remote-access apps; send as risk signal | **GAP** |
| 17 | **Call in progress during a transfer** (coached scam) | E (+S) | Payment, payee change | At the event | Not measured (not built) | Calls on a second phone | iOS `CXCallObserver` (no permission); Android `AudioManager.mode` in call (no permission). Combine with row 1: a recent unconfirmed "institution" call is a strong signal | **GAP** for the link to payments; row 1 is Built |
| 18 | **Authorized push payment fraud** | S (+E) | Payment | At the payment | Not measured (not built) | Customer insists after warnings | Server risk model using 1, 16, 17 and payee novelty; friction and cooling-off | **GAP** |
| 19 | **ACH / wire diversion, payee changes, unusual amount or velocity** | S | Payment or payee change at the institution | Real time | 0 on the phone | Sentinel has no transaction feed | The institution's payment fraud system; SDK supplies device risk signals at the event | **GAP** for Sentinel |
| 20 | **MITM, rogue certificate, hostile Wi-Fi** | E | Every Sentinel network call | Per call | Included in measured network cost | No certificate pinning (system trust store); a user-installed CA is not trusted for Android apps by default (API 24+) | **Built for Sentinel's own data**: registry and beacons are signed (Ed25519) and verified on the device; service calls go through Oblivious HTTP (HPKE to the gateway key). Cleartext refused (`network_security_config.xml`). Host app's own API traffic is the institution's responsibility | Partial (no pinning; GAP for the host app) |
| 21 | **Customer credentials or PII in breach data** | S | Breach intelligence feed matched at the institution | Hours to days (feed dependent) | 0 on the phone | Sentinel holds no credentials or identifiers to match | Institution subscribes to breached-credential checks (for example k-anonymity password checks) and forces resets | **GAP** |
| 22 | **Breach at the institution or a vendor (including K6)** | S | Organizational | Per incident response plan | 0 | n/a | Incident response plan (workstream 2, document 04: draft, roles GAP) | **GAP** (plan drafted, not adopted) |
| 23 | **Account-detail changes** (email, phone, address, recovery) | S, P | Change recorded at the institution | Seconds once push exists | Not measured (not built) | Phone offline; attacker controls the email or phone being changed | Push "Was this you?" to the enrolled device plus notice to the old contact; cooling-off before payments to new payees | **GAP** (no push; no institution change feed) |

## Coverage while the host app is closed

| On the phone, app closed | Android | iOS |
|---|---|---|
| Calls checked as they ring | Yes (call screening role starts the process) | **No** (platform). Compensating: Verify Caller, Call Directory labels |
| Texts checked as they arrive | Yes (`RECEIVE_SMS`, if Play grants it) | Unknown senders only, via the Messages filter |
| Chat messages | Yes (notification access) | **No** |
| Device integrity, ATO, SIM swap, payments, account changes | **No** (not built, and most of these belong on the server in any case) | **No** |

Everything in rows 8 to 23 that is marked S must run on the institution's systems (or a K6 server fed by them). None of that exists today. Without it, "constant watch" while the app is closed covers only impersonation calls, texts and chats on Android.

## What closing these gaps needs (in order of protection per unit of battery)

1. **Push channel** (FCM and APNs via the host app's existing push token, payload handed to the SDK): enables rows 10 and 23, and a server-triggered beacon refresh before an institution calls. Zero cost while idle; a few seconds of work per push. Needs the institution's server integration.
2. **Attestation at events** (rows 4 to 7): one Play Integrity or App Attest call at app open or before a high-risk action, verified on the server.
3. **Payment-time device signals** (rows 13, 14, 16, 17): cheap reads, no new permissions, only at the payment event.
4. **Institution-side detection** (rows 8, 11, 12, 18, 19, 21): needs a contract and data feed per institution; no phone cost.

None of these can be measured until they are built; each gets a row in BASELINE.md when it is.
