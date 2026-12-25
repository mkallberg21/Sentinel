# iPhone SDK: SentinelKit

**For institutions that want to embed Sentinel in their own iOS app.**

SentinelKit is the Swift package that the Sentinel app itself uses. An institution's iOS app can embed it to offer the same on-device scam checks directly inside their banking app, without routing anything through Sentinel's servers.

Status: **available as a Swift package**; not yet published to a package registry or as an XCFramework download. Contact K6 Labs for access.

Docs reference: [docs/SDK.md](SDK.md) (Android version; this page covers iPhone).

---

## What the SDK provides

| Capability | API |
|---|---|
| Check a text message for impersonation | `SentinelEngine.receive(itemJson:now:)` |
| Check a link (URL) | `SentinelEngine.checkAction(actionJson:now:)` |
| Check an online store page | `SentinelEngine.checkShop(pageJson:)` |
| Verify an incoming call against the institution's beacon | `SentinelService.verifyCaller(number:claimed:enrolled:)` |
| Enroll a member with the institution | `SentinelService.enroll(uri:)` |
| Check a 6-digit safe code | `SentinelService.checkSafeCode(code:institutionId:)` |
| Submit a Sentinel Signal (scam-pressure level for fraud engine) | `SentinelService.submitSignal(level:category:institutionId:)` |
| Scan a QR code for enrollment or link checking | `QRScannerView` (see the main app for usage) |
| Device safety scan | `DeviceSafety.scan(engine:)` |

The SDK does **not** run any background work. All calls are synchronous or async on the caller's thread.

---

## Embedding SentinelKit

### Swift Package Manager (recommended)

```swift
// Package.swift
.package(url: "https://github.com/mkallberg21/Sentinel", from: "1.0.0"),
// In your target:
.product(name: "SentinelKit", package: "Sentinel"),
```

The package contains a binary target (`SentinelFFI.xcframework`) that must be built first on a Mac with the Rust toolchain:

```bash
bash scripts/build-apple.sh   # from the Sentinel repo root
```

This produces `apple/SentinelFFI.xcframework`. The XCFramework is not committed to the repo (it is a build artifact); a pre-built version for distribution will be published to a separate release channel.

### XCFramework (direct embed)

For institutions that do not want the full Sentinel source:
- Download `SentinelFFI.xcframework` from the K6 Labs release channel (available on request).
- Copy `apple/Sources/SentinelKit/*.swift` and `apple/Sources/SentinelKit/PrivacyInfo.xcprivacy` into your project.
- Embed `SentinelFFI.xcframework` in your app target.

---

## Initialising the engine

```swift
import SentinelKit

// One engine per app process, on the bundled registry.
// `now` is Unix epoch seconds (UInt64); use Sentinel.now() for the current time.
let engine = try SentinelEngine.sample(modeName: "balanced", now: Sentinel.now())
```

The bundled registry covers the most-impersonated US financial institutions. For a live registry with your institution's own numbers, enroll the user and call `SentinelService.refreshShopLists()`.

---

## Checking a message

```swift
let itemJson = Sentinel.message(channel: "sms", from: senderNumber, body: messageBody)
let outcomeJson = try engine.receive(itemJson: itemJson, now: Sentinel.now())
let verdict = try Sentinel.Verdict(json: outcomeJson)

switch verdict.decision {
case "quarantine", "block":
    // Impersonation detected. Show a warning.
    // verdict.institution is the institution being impersonated (never nil when quarantined).
    // verdict.safePhone is the institution's verified contact number.
    showScamWarning(institution: verdict.institution, safePhone: verdict.safePhone)
case "warn":
    showCautionBanner(headline: Sentinel.headline(verdict))
case "deliver-verified":
    markAsVerified()
default:
    break
}

// verdict.erased is true when the erasure receipt is verified.
// Always check this before showing any result.
guard verdict.erased else { /* erasure gate failed, do not show result */ }
```

---

## Checking a link (Link Guard)

```swift
let result = Sentinel.linkOrShopVerdict(engine: engine, url: url)
// result["level"]: "danger" | "caution" | "ok" | "verified"
// result["headline"]: one line for the user (never includes the URL)
// result["institution"]: name of the institution being spoofed, if any
// result["erased"]: Bool, erasure receipt verified
```

---

## Submitting a Sentinel Signal

The institution's fraud engine can query whether a member is under scam pressure right now. The signal is submitted automatically by `SentinelService.afterOutcome` after every warn or block result. To submit one manually:

```swift
let service = SentinelService(engine: engine)
service.relay = "https://relay.sentinel.yourbank.example"
await service.submitSignal(level: "elevated", category: "text", institutionId: "your-bank-id")
// Levels: "none" | "elevated" | "high"
// Categories: "phone" | "text" | "link" | "store"
// A missing or refused signal reads "unknown" on the institution's side, never "none".
```

---

## Privacy requirements

The institution's app must:
1. Include `SentinelKit/PrivacyInfo.xcprivacy` as a package resource (the Swift package already does this).
2. Declare in the App Store Connect privacy label that it collects no data for the SDK's use (the SDK does not collect, store or transmit any user data; all processing is on-device).
3. Not pass user-identifiable data (name, email, account number) to any SentinelKit API.

---

## Size and battery (not yet measured)

Measurements will be published once the first signed build is profiled on a real iPhone. The SDK adds no background processes; it uses CPU only while a check is in progress (expected < 50 ms per check).

---

## Availability

| Feature | Available |
|---|---|
| Message check, link check, shop check | ✓ |
| Enrollment, verify caller, safe code | ✓ |
| Sentinel Signal | ✓ |
| Device safety scan | ✓ |
| Family Guardian (read-only: alert listener) | In progress |
| Push notification hooks | In progress (requires APN) |
| Sample app | Planned |
| Developer portal / package registry | Planned |
| Size and battery measurements | Planned |

## Ask before sending money (change order 13)

`TransferCheck.ask(engine:payee:)` answers `{"caution": Bool, "signals": [...]}` from the same fixed list as Android (docs/SDK.md): `payee-flagged`, `call-in-progress` (CallKit) and `remote-control-active` (screen shared or recorded during a call). Nothing else is returned. Verified only on CI (paused until 1 January 2027).
