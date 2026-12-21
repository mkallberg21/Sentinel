# App Review notes — Sentinel

For the reviewer at Apple. Bundle ID: `com.projectrobz.sentinel`.

---

## What the app does

Sentinel checks incoming texts, calls, links and email against the institutions they claim to be — not by guessing from the words, but by asking the institution's own record. Everything runs on the device; nothing is sent to a cloud service to be scored.

---

## Demo account / test credentials

Sentinel has no user account. There is no login screen. The app works immediately after install.

**To test the core features without an enrolled institution:**

1. **Check a message:** tap "Check a message or link", paste this text and tap Check:
   > `Harbor Financial: unusual activity on your account. Verify now: https://harbor-secure-login.example/verify`
   
   Expected result: **Blocked** — the sender number does not match Harbor Financial's registry entry and the link is not their domain.

2. **Check a link in Safari:** in Safari, navigate to `https://harbor-secure-login.example/verify`. The Link Guard extension should replace the page with a warning.
   *(Requires the extension to be enabled: Settings > Apps > Safari > Extensions > Sentinel Link Guard, allow on all websites.)*

3. **Message filter:** in the Messages app, texts from unknown senders are filtered automatically. The filter runs locally with no network call. The app's probe button (home screen > "Extension data-sharing probe") can verify the extension is reading the shared container correctly.

4. **Call directory:** Settings > Apps > Phone > Call Blocking and Identification shows Sentinel Caller ID. The home screen probe also labels +1 202 555 0100 as "Sentinel probe [word]" to confirm the extension is active.

5. **Device safety:** tap "Scan this iPhone" in the Device safety section. It checks for screen capture, passcode, and jailbreak signs. All findings are displayed; nothing leaves the phone.

6. **QR scan:** tap the QR icon in "Check a message or link" to scan a QR code. The result is passed to the same check as a pasted link.

7. **Worked example:** at the bottom of the app, "Run the worked example" runs 29+ checks against the fictional Harbor Financial registry and reports how many passed. All should pass.

---

## Features that require an enrolled institution

The following features require the app to be enrolled with a real institution (enrollment happens through the institution's own app or online banking by scanning a QR code or following a deep link):

- **Verify Caller** — asks the institution's beacon whether it really contacted the user
- **Safe code** — checks whether a 6-digit code the agent read is genuine
- **Panic help** — shows the institution's verified phone number for calling back
- **Fraud team alerts** ("I think this might be a scam" / "I think I've been scammed")
- **Caller Verification** — member approves agent's code with Face ID/PIN

For review purposes, these screens show the enrolled institution list (empty without enrollment), and explain that enrollment is required. They are not hidden or inaccessible.

---

## Features that require a Sentinel service

The following features require the app to have the Sentinel relay address configured (Settings > Sentinel service on the home screen):

- Verify Caller (live beacon query)
- Shop list refresh (reported scam stores)
- Scam number list refresh
- Family Guardian alerts (network delivery)
- Weekly report auto-send

These features degrade gracefully: the app shows a clear message ("Set the relay address first") rather than crashing.

---

## Privacy

- No account, no sign-in, no tracking.
- Everything that checks a message or link runs inside a protected memory area erased before the result is shown. A signed erasure receipt is included in every result.
- The camera is used only for QR code scanning; no image is stored or transmitted.
- Face ID is used only for the Caller Verification approval; no biometric data leaves the Secure Enclave.
- The two privacy manifests (`PrivacyInfo.xcprivacy` in both the package and app target) declare no tracking and are confirmed by Xcode's privacy report.

---

## Encryption

The app uses only standard encryption: TLS 1.3 for all network calls, AES-256-GCM for locally stored secrets, and Ed25519/ECDH for cryptographic proofs. `ITSAppUsesNonExemptEncryption` is set to `false` in the app's Info.plist.

---

## What the app does NOT do

- Does not upload messages, calls, links or any content to a scoring service.
- Does not use advertising, analytics or crash-reporting SDKs.
- Does not track the user across apps or websites.
- Does not access contacts, location, health data or photos.
- Does not display any in-app advertising.
