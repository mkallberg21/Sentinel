# App Store listing — Sentinel

For App Store Connect. Bundle ID: `com.projectrobz.sentinel`. Category: Utilities.

## Name
Sentinel

## Subtitle (30 chars max)
Prove it. Stop the scam.

## Description (4000 chars max)
Sentinel checks calls, texts, emails and links against the institutions they claim to be — not by guessing from the words, but by asking the institution itself.

**What Sentinel does**

• Checks incoming texts from unknown senders and files impersonation attempts as Junk before they reach you.
• Labels calls showing a bank or government number so you know to check before you answer.
• Blocks phone numbers confirmed as scam sources by multiple independent reports.
• Checks every link in Safari and shows a warning before you open a fake store or a spoofed bank login page.
• Checks photos you share: a picture of a suspicious text is read on your phone with Apple's Vision, offline, and the result is shown without sending the picture anywhere.
• Runs a safety scan for signs of screen-sharing or recording during a call — the main way remote-access scams happen on iPhone — and tells you what to do.
• Checks your email inbox read-only and shows whether the sender is who they say they are.
• Sends a private alert to a trusted family member when a high-risk scam reaches you. The alert carries no message, number or name.

**How it stays private**

Every check runs on your phone, inside a protected memory area. That area is erased and read back before you see any result, and a signed receipt confirms the erasure happened. Nothing is sent to a cloud service to be scored.

If you check a link, only the bare site name goes to Sentinel's service (never the full address or who you are). If you report a scam site or number, only a scrambled fingerprint is sent, through a privacy relay that hides your phone's address from the service.

Family Guardian alerts are sealed on your phone for your guardian's device. Sentinel's service cannot read them.

**Working with your bank**

When your bank or credit union connects to Sentinel, incoming calls and texts from their real numbers are confirmed against their own contact record. You can verify a caller is really from your bank, check whether a 6-digit code an agent read out is genuine, or alert the fraud team with one tap — without giving any details to Sentinel.

**What Sentinel does not do**

Sentinel does not upload your messages. It does not use advertising or analytics. It does not track you across apps or websites. Its privacy manifest declares no tracking and is confirmed by Apple's privacy report.

## Keywords (100 chars max)
scam,fraud,phishing,spam filter,call blocker,link guard,bank,safe,privacy,protect

## Support URL
https://sentinel.projectrobz.com/support

## Marketing URL
https://sentinel.projectrobz.com

## Privacy Policy URL
https://sentinel.projectrobz.com/privacy

## What's New (first release)
First release.

## Age Rating
4+ (IARC questionnaire answers: no violence, no adult content, no profanity, no gambling, no contests, no social networking, no location sharing, no unrestricted web access)

## App Privacy (App Store Connect answers)
See docs/APP-PRIVACY.md for the full table. Summary for the questionnaire:
- **Data not collected**: Contact Info, Health & Fitness, Financial Info, Location, Sensitive Info, Contacts, User Content, Browsing History, Search History, Identifiers, Diagnostics
- **Data collected** (Other Data Types, used for App Functionality, not linked to the person, not used for tracking): scam reports (keyed fingerprints sent through the privacy relay), Family Guardian sealed alerts
- **Tracking**: No

## Screenshots (required: 6.9" — 1320×2868 px)
Minimum: one screenshot at 6.9" (iPhone 16 Pro Max). Recommended: 3–5 screenshots.

Suggested frames:
1. Home screen showing the "Protection is on" status and memory lock confirmation
2. Verify Caller result showing CONFIRMED with the institution's real number
3. Safari Link Guard warning page on a fake bank login
4. Family Guardian pairing screen with QR code
5. Device safety scan showing no problems found

(Screenshots must be generated from a real device or Simulator build — see docs/TESTFLIGHT.md)

## Export Compliance
- Uses encryption: **Yes**
- Uses only standard encryption algorithms (AES-256, TLS 1.3, ECDH, Ed25519): **Yes**
- Exempt from EAR: **Yes** (standard encryption, publicly available, not for military use)
- EAR license: **not required**
- ITSAppUsesNonExemptEncryption in Info.plist: **false** (set in project.yml)
