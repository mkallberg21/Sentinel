# Device safety (Sentinel Shield)

Sentinel's scam engine proves who a call, text or email is really from. Device safety adds the other half of what people buy antivirus for: is this phone or computer itself safe, and is someone using it against me right now? It is built for the scams that empty bank accounts today, not for file viruses: the remote-access app a fake bank or tech-support caller asks you to install, banking malware that reads your screen and one-time codes, and the device settings those attacks depend on.

**Warnings at the moment of the scam, with no background polling:** on Android, when an incoming call rings while a remote-access tool has control of the phone (its accessibility service is on), Sentinel posts a high-priority warning before the call is answered (`SentinelCallScreeningService`, one system call, inside the screening deadline). On desktop, when the call voice check is turned on, Sentinel checks once for running remote-access tools and shows a full-width warning if one is running (`shield-alert`). On iPhone, the scan reports screen sharing during a call as a scam in progress.

Status: **built and tested** in the shared core (`crates/sentinel-shield`), the desktop app (Windows, macOS, Linux), the Android app and the service. On iPhone, the scan covers what iOS exposes to apps: screen recorded or shared, call in progress (CallKit), passcode, jailbreak signs (`DeviceSafety.swift`; tested in CI on macOS and the iOS Simulator; not yet run on a phone).

## What it checks

| Finding | Severity | Platforms | How it is detected |
|---|---|---|---|
| Remote-access tool running **while a call is in progress** | Critical (scam in progress) | Android, desktop (while the call voice check is on) | Catalogue of 17 tools (AnyDesk, TeamViewer, RustDesk, Quick Assist, ScreenConnect and others); Android counts the tool as active when its accessibility service is on; desktop reads running programs |
| Screen recorded or shared **while a call is in progress** | Critical (scam in progress) | Android 15+, iPhone | Android: `WindowManager.addScreenRecordingCallback` for the app's own screen. iPhone: `UIScreen.isCaptured` and `CXCallObserver` |
| Remote-access tool running / installed | High / Medium | Android, desktop | As above |
| App from outside an app store that can read the screen **and** texts, notifications or draw over other apps | Critical | Android | Enabled accessibility services, notification listeners, SMS receivers, device administrators, overlay app-op, installer of each app |
| Weaker combinations of those powers from outside a store | High or Medium | Android | As above |
| Rooted or jailbroken | High | Android | `su` binaries, Magisk folder, test-keys build |
| No screen lock | High | Android | `KeyguardManager.isDeviceSecure` |
| Security updates over 3 months / over a year old | Medium / High | Android, Windows | Android security patch date; Windows last installed update (`Get-HotFix`) |
| USB debugging on, developer options on | Medium, Low | Android | System settings |
| Open Wi-Fi | Low | rule built; no platform reports it yet | |
| Real-time malware protection off | High | Windows, macOS | Microsoft Defender status; Gatekeeper on macOS |
| Firewall off | Medium | Windows, macOS | Windows firewall profiles; macOS application firewall |
| Disk not encrypted | Medium | Windows, macOS | BitLocker protection state; FileVault |

Every finding says what it is, why it matters and what to do, in plain words. Facts a platform cannot see are listed as "could not check", never reported as safe.

**Password breach check.** The password is hashed on the device and only the first 5 of 40 hex characters are sent (k-anonymity), to `GET /v1/breach/range/{prefix}` on the Sentinel service, which fetches the Pwned Passwords range with padding on and caches it for an hour. Through the oblivious relay the breach service sees only the Sentinel service, and the Sentinel service never sees which device asked. The match is made on the device.

## Adding a remote-access tool without an app release

A registry release can add tools to the built-in list (`remote_access` in the source file; docs/REGISTRY-RELEASES.md):

```json
"remote_access": [{"name": "NewDesk", "android": ["com.newdesk.host"], "desktop": ["newdesk-agent"]}]
```

The tools are covered by the registry root's signature, so nobody else can add or change one, and devices refuse a release that is older than the one they have. Each device checks the shape before using it: a plain name, at least one id, lower-case package and program names with no `.exe`, at most 300 tools (`remote_access_tools_are_signed_shape_checked_and_optional`). A release can only add tools; the built-in list cannot be removed this way. Older releases without the field sign and verify exactly as before.

Android limit: Android shows an app only the apps its manifest asks about. An added tool is therefore seen once it holds an accessibility service (the manifest asks to see those), which is when it can control the phone, but not while it is merely installed; the next app release adds it to the manifest.

Tests: `registry_release_adds_remote_access_tools` (crates/sentinel-ffi: a tool added by a signed release raises the scam alarm on desktop and is listed for Android; a release from another key changes nothing), `tools_added_by_a_registry_release_are_caught` (crates/sentinel-shield), and the CLI release test (signs a source with a tool, refuses a badly formed one).

## Account security check

A checklist the member answers about their bank, email and carrier settings (two-step sign-in, recovery details, alerts, unique passwords, carrier PIN, the institution's real number saved), with why each matters and what to do. Nothing is read from those accounts and nothing is sent; answers stay on the device. Rules in `crates/sentinel-shield/src/accounts.rs`, shown on Android, iPhone and desktop. Change order 4; status in docs/CHANGE-ORDERS.md.

## Privacy

- The scan reads facts about the device (settings, which apps hold which powers, running program names), never messages, files, contacts or browsing. The snapshot format refuses unknown fields, so no field can carry content (`json_surface_refuses_unknown_fields`).
- Nothing from the scan leaves the device. App names appear only on the device's own screen.
- Android needs no "see all apps" permission: the manifest lists the catalogued apps and the four kinds of powerful service in `<queries>`, and a test keeps that list in step with the catalogue (`android_manifest_queries_every_catalogued_app`).

## Patent guardrails

Read from the claims on Google Patents on 13 December 2026. This is an engineering screen for a patent attorney, not legal advice.

| Patent | What every independent claim requires | Why device safety is outside it | Rule to keep |
|---|---|---|---|
| Hiya US20260222486A1 (pending), real-time fraud and AI voice detection | Monitoring an in-progress call; a filtering model on the calling number or the call audio; then a fraud machine learning model given data about the calling number **and the content of the call**; an alert on the called device above a threshold | The scan never looks at the calling number, the call audio or what is said. "Call in progress" is a yes or no from the system. The rules are fixed conditions, not a model fed call content | Never feed call audio, a transcript or the calling number into a model during a call. The desktop voice check stays a single check on the audio with no number data and no second model; recheck when this application grants |
| Hiya US10122851B2 (active to 2037), out-of-band call verification | The caller registers a **scheduled future** call; the server identifies the **called device** and sends it the set of verification messages for that device | Sentinel's beacon records contacts as they happen, one public beacon for everyone, checked on the device; the server never identifies the device | Never pre-register future calls; never add a per-device verification endpoint |
| Hiya US10080112B2 (active), unwanted caller database for restricted devices | A **personalized** database of unwanted callers, built from the user's preferences, stored as a separate address book read by the default caller ID | The iPhone Call Directory lists real institutions' numbers from one signed registry, the same for everyone | Keep the registry the same for all users and about real institutions |
| Hiya US10135973B2 (active), CNAM injection | Answering a carrier's caller-name query with reputation while delaying the call | No carrier integration | Recheck before any carrier deal |
| Gen Digital US10455085B1, real-time scam protection | Analyzing the text of a call's contents for a payment request during the call | No transcription of calls | Do not transcribe calls |

**Not yet screened:** patents on detecting remote access or an active call during a banking session (fraud-platform vendors such as BioCatch hold patents in this area). The attorney's search should cover them before launch.

## Where this beats the alternatives

- **Consumer antivirus** scans files and web links. It does not connect "a remote-access tool is running" with "you are on a call", which is the moment the money goes.
- **Hiya and Truecaller** judge the call by its number and audio. Device safety catches the scam even when the number is spoofed perfectly and the voice is a flawless clone, because what it watches is the device being taken over, not the caller.
- **Bank fraud platforms** can see remote access inside the bank's own app session. Sentinel sees it across the whole phone or computer, before the banking app is opened.

## Measured

- `cargo test -p sentinel-shield`: 10 tests (scam in progress and its controls, banking malware pattern and its control from the store, hygiene order and score, unknown facts not judged, JSON surface, catalogue, manifest sync, breach check known answer).
- `cargo test -p sentinel-relay-svc --test relay breach`: breach range through the oblivious gateway, one upstream request per prefix, padding requested, no device header reaching the breach service, bad prefixes refused.
- Android: `DeviceScanOnDeviceTest` (scan on the device under 2 seconds, required facts present, the scam pattern through the real bindings, breach known answer).
- Desktop, real run on a Windows 11 development PC (`sentinel-desktop --device-scan`, 13 December 2026; about 11 seconds, almost all in Windows's own status commands, run off the main thread). The PC has RustDesk installed as a service, so the scan reported it, correctly, as a running remote-access tool. Facts collected (running program names omitted here, 358 of them were checked):

```json
{"disk_encrypted": true, "firewall": true, "platform": "windows", "realtime_protection": true, "security_patch_age_days": 1}
```

Report:

```json
{
 "findings": [
  {
   "fix": "If you did not start it yourself for someone you know, close it and remove it.",
   "id": "remote_access_running",
   "severity": "high",
   "title": "RustDesk is running: someone may be able to see or control this device",
   "why": "Scammers posing as your bank, a delivery firm or tech support ask you to install these so they can watch your codes arrive and move your money themselves."
  }
 ],
 "level": "at_risk",
 "not_checked": [
  "screen sharing",
  "screen lock"
 ],
 "scam_in_progress": false,
 "score": 75
}
```

## Not built yet

| Gap | What closing it needs |
|---|---|
| Android warning while a call is already in progress (not only when it rings) | Android gives no call-state event to an app without the phone-state permission; decide whether the extra permission is worth it |
| Desktop warning for calls without the call voice check on | A signal that a softphone or meeting app is in a call |
| iPhone on a real phone | Needs the Apple Developer account. iOS does not let an app list other apps or processes, so remote-access tools cannot be named there; screen sharing during a call is the signal instead |
| Hardware-backed device integrity | Play Integrity and App Attest (review finding SR-09), which need the Google Play and Apple accounts |
| Open Wi-Fi detection | Android needs location permission to read the network's security type on some versions; decide whether it is worth the prompt |
| Known-malware app list | A licensed feed of malicious app ids, or a partner (the scan already flags the behaviour) |
