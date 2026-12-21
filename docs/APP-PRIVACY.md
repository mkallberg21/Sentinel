# Sentinel — App Store Connect App Privacy Form Answer Sheet

**Bundle ID:** `com.projectrobz.sentinel`  
**Developer:** Matt Kallberg / K6 Labs LLC  
**Last updated:** December 2026

---

## Overview

This document is a step-by-step guide for completing the **App Privacy** section in App Store Connect. Work through it top-to-bottom before submitting for review.

Navigate to: **App Store Connect → Apps → Sentinel → App Privacy**

---

## Step 1 — Does your app collect data?

> "Does this app collect data from users, their devices, or apps they interact with?"

**Answer: No**

Select **"No, we do not collect data from this app"** and click **Save**.

This answer is accurate because:

- All scam-analysis computation runs entirely on-device (Core ML, first-party Rust WebAssembly).
- No check results, messages, links, or QR scan content are transmitted to any server.
- The only outbound network calls are:
  1. **Oblivious relay queries** — the relay receives only the site name/domain fragment, never device identifiers, IP address, or user identity.
  2. **Threshold-intel keyed fingerprints through the relay** — keyed with a device-local ephemeral key; the relay cannot link two requests.
  3. **StoreKit 2 in-app purchase transactions** — handled entirely by Apple's App Store framework; Sentinel never sees or stores payment details.
- No analytics SDK, no crash reporter, no ad network, no third-party tracking library is included in the binary.

---

## Step 2 — Data Categories (all No)

If Apple's form requires you to review categories even after selecting "No data collected," here are the explicit answers for every category.

| Category | Collected? | Reason |
|---|---|---|
| Name | No | App has no account or profile system |
| Email address | No | No registration, no contact form in-app |
| Phone number | No | No SMS verification or account creation |
| Physical address | No | No location-based features |
| Payment info | No | Payments handled entirely by Apple StoreKit 2 |
| Credit info | No | Not collected or processed |
| Health & Fitness | No | Unrelated to app domain |
| Financial info | No | Not collected or processed |
| Precise location | No | Location services entitlement not requested |
| Coarse location | No | Same — no location access at all |
| Sensitive info | No | App does not access demographic or sensitive data |
| Contacts | No | Contacts entitlement not requested |
| User content (messages/files) | No | Text and URLs entered into the checker are processed entirely on-device and never leave the device |
| Browsing history | No | Link-safety checks do not transmit URLs off-device |
| Search history | No | No in-app search history is stored or transmitted |
| Identifiers (user/device ID) | No | No IDFA, IDFV, or device fingerprint collected |
| Usage data | No | No analytics events, session data, or feature usage telemetry leaves the device |
| Diagnostics (crash logs) | No | No third-party crash reporter; no crash data transmitted |
| Other data | No | None |

---

## Step 3 — Tracking

> "Does this app use data to track users?"

**Answer: No**

- Sentinel does not use data from the app to track users across other apps or websites.
- App Tracking Transparency (ATT) prompt is **not presented** and not required.
- No advertising networks, analytics partners, or data brokers receive any data.

---

## Step 4 — Third-Party SDKs

**None.**

All cryptographic operations (threshold keys, relay queries) and machine-learning inference (on-device scam classification) are implemented in first-party Rust code compiled to WebAssembly/XCFramework. No third-party SDK, pod, or Swift Package with data-collection behavior is linked into the binary.

You can verify this in Xcode: **File → Packages** will show no third-party network or analytics dependencies.

---

## Step 5 — Privacy Nutrition Label (What to enter in App Store Connect)

When App Store Connect generates the nutrition label, your answers should produce:

```
Data Not Collected
This app does not collect any data.

Tracking
This app does not track you.
```

If the UI shows a summary before you save, confirm it reads:
- **Data Linked to You:** (empty)
- **Data Used to Track You:** (empty)
- **Data Not Linked to You:** (empty)

Click **Publish** to push the label live alongside your app version.

---

## Step 6 — Privacy Manifest (PrivacyInfo.xcprivacy)

Your Xcode project should include a `PrivacyInfo.xcprivacy` file in the app target. The correct contents are:

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN"
  "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <!-- No data types are collected -->
    <key>NSPrivacyCollectedDataTypes</key>
    <array/>

    <!-- No tracking -->
    <key>NSPrivacyTracking</key>
    <false/>

    <!-- No tracking domains -->
    <key>NSPrivacyTrackingDomains</key>
    <array/>

    <!-- Only API access that requires a declared reason:
         NSUserDefaults is used for App Group shared state between
         the main app and the Message Filter / Call Directory extensions.
         Reason code CA92: Communicate between app and extension. -->
    <key>NSPrivacyAccessedAPITypes</key>
    <array>
        <dict>
            <key>NSPrivacyAccessedAPIType</key>
            <string>NSPrivacyAccessedAPICategoryUserDefaults</string>
            <key>NSPrivacyAccessedAPITypeReasons</key>
            <array>
                <string>CA92.1</string>
            </array>
        </dict>
    </array>
</dict>
</plist>
```

**Key points:**
- `NSPrivacyCollectedDataTypes` is intentionally empty — no data is collected.
- `NSPrivacyAccessedAPITypes` lists only `NSUserDefaults` with reason `CA92.1` (app-to-extension communication via App Group `group.com.projectrobz.sentinel`).
- Camera access (QR scanner) and FaceID (optional biometric lock) are declared in `Info.plist` via `NSCameraUsageDescription` and `NSFaceIDUsageDescription` respectively — these are usage description strings, not privacy manifest entries, because they describe user-facing permission prompts rather than required-reason API access.

---

## Step 7 — Usage Description Strings (Info.plist)

These are **not** App Store Connect form fields — they are `Info.plist` keys in your Xcode project. Confirm they are present before archiving:

| Key | Required for | Suggested string |
|---|---|---|
| `NSCameraUsageDescription` | QR code scanner | `"Sentinel uses the camera to scan QR codes and check them for scams."` |
| `NSFaceIDUsageDescription` | Optional biometric lock | `"Sentinel can use Face ID to protect access to your scan history."` |

No other permission usage descriptions are needed. Location, Contacts, Microphone, and Bluetooth are not used.

---

## Step 8 — Privacy Policy URL

Enter in **App Store Connect → App Information → Privacy Policy URL**:

```
https://sentinel.projectrobz.com/privacy
```

Ensure `docs/privacy-policy.html` is live at that URL **before** you submit for review. Apple reviewers will check it.

---

## Checklist Before Submitting

- [ ] App Privacy form set to "No data collected" and saved
- [ ] Privacy nutrition label preview shows "Data Not Collected"
- [ ] `PrivacyInfo.xcprivacy` present in Xcode target with correct contents
- [ ] `NSCameraUsageDescription` in `Info.plist`
- [ ] `NSFaceIDUsageDescription` in `Info.plist`
- [ ] Privacy policy live at `https://sentinel.projectrobz.com/privacy`
- [ ] No ATT prompt in code (`AppTrackingTransparency` framework not linked)
