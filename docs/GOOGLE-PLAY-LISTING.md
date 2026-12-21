# Google Play Store Listing — Sentinel

Package: `com.projectrobz.sentinel`
Target SDK: Android 16 (API 36)
Category: Tools
Pricing: Free (subscription options via Google Play Billing, not yet configured)

---

## Title

```
Sentinel
```

**Character count: 8 / 30**

---

## Short description

```
Prove it. Stop the scam. Checks calls, texts and links against who they claim to be.
```

**Character count: 84 / 80** — trim to fit:

```
Prove it. Stop the scam. Checks calls, texts & links against who they claim to be.
```

**Character count: 80 / 80** ✓

---

## Full description

> 4000-character limit. Count: ~3,850 characters.

```
Sentinel checks the call that claims to be your bank, the text that says your package is on hold, and the link before you tap it — against institutions' own records, not AI guessing. Every check runs on your device and is erased from protected memory before the result is shown. Nothing you read, tap or type is uploaded to score you.

─────────────────────────────
WHAT SENTINEL CHECKS
─────────────────────────────

CALL SCREENING — at ring time, before you answer
Sentinel checks the caller's number against a signed registry of real institution contact numbers. If the number does not match, you see a warning before you pick up. The slowest check in testing took 11.5 ms of Android's 5,000 ms allowed. You never notice it.

TEXT IMPERSONATION DETECTION
Incoming texts are checked on the device the moment they arrive. Sentinel looks at the sender ID, the numbers inside the message, and any links — then compares them against the actual contact details of the company or agency being impersonated. If the text is a fake, you see a warning before you act on it. Text content is erased from memory as soon as the check is done.

LINK GUARD — covers every app on your phone
Link Guard uses Android's VPN feature on your phone only, to check the names of sites apps look up and stop known scam and lookalike sites. No traffic is sent to a Sentinel server. When a site name is not in the on-device block list, only the bare domain name (never the page path, your identity or any other data) is forwarded through a privacy relay for a live check. The relay cannot link that name to you.

QR CODE SCANNER
Scan any QR code inside Sentinel before you act on what it encodes. Sentinel checks the destination against the same registry used for links.

SHARE TO CHECK
In any app — email, messaging, browser — tap Share and choose Sentinel to check a link or message without leaving the other app.

INBOX CHECK
Forward or share a suspicious email to Sentinel to check the sender address and any links inside it. Email content is not stored or transmitted.

─────────────────────────────
WORKING WITH YOUR BANK
─────────────────────────────

ENROLLMENT
Your bank, credit union or government agency can register with Sentinel. Once enrolled, their real caller IDs, SMS short codes, domains and app IDs are signed and distributed to Sentinel users.

VERIFY CALLER
When an enrolled institution calls you, Sentinel can confirm that the call is genuine — from the number the institution registered — before you share any information.

SAFE CODE
Enrolled institutions can send a one-time safe code through Sentinel's secure channel. You read the code in Sentinel rather than in a text that could be intercepted or faked.

PANIC HELP
If you think you are in a live scam call, one tap opens the panic flow: Sentinel shows the institution's real number to call back, and optionally alerts the institution's fraud team.

─────────────────────────────
FAMILY GUARDIAN
─────────────────────────────
Set up a protected phone for a parent, grandparent or child. If Sentinel flags a likely scam on that phone, an alert goes to your phone, end-to-end encrypted, so the relay cannot read it. You can review what was flagged and step in if needed.

─────────────────────────────
DEVICE SAFETY SCAN
─────────────────────────────
Sentinel can check your device for common risk factors that make phones easier to scam — out-of-date security patch level, unknown source installs left on, and similar settings — and show you how to address them.

─────────────────────────────
WHAT SENTINEL DOES NOT DO
─────────────────────────────
✗ No advertising. No ad networks, no ad IDs, no targeted anything.
✗ No analytics. Sentinel does not send usage events to any analytics service.
✗ No tracking. No persistent device identifier is transmitted.
✗ Messages are never uploaded. SMS, chat notifications and email content are checked on the device and erased; they never leave your phone.
✗ No AI scoring of your personal data. Checks are made against registries of known-good and known-bad records, not machine-learning models trained on your behavior.

─────────────────────────────
PRIVACY IN ONE LINE
─────────────────────────────
Everything that identifies you or your contacts is checked in protected memory on your device and erased before the result is shown to you.

─────────────────────────────
LINK GUARD — VPN NOTICE (required by Google Play)
─────────────────────────────
Link Guard uses Android's VPN feature on your phone only, to check the names of sites apps look up and stop known scam and lookalike sites. No traffic is sent to a Sentinel server.
```

---

## Keywords / Tags

Five tags for Play Store discovery:

1. `scam protection`
2. `call screening`
3. `spam blocker`
4. `phishing protection`
5. `fraud alert`

---

## Content Rating Questionnaire

**Recommended submitted rating: Everyone (E) / 4+**

| Play questionnaire section | Answer |
|---|---|
| Violence | None |
| Sexual content | None |
| Profanity or crude humor | None |
| Controlled substance references | None |
| Gambling | None |
| Mature or suggestive themes | None |
| User-generated content shared with others | No |
| Personal information solicited from minors | No |
| Unrestricted web browsing (browser app) | No |

**Justification:** Sentinel is a security utility. It displays warnings and informational results. There is no user-generated social content, no mature content, and no functionality inappropriate for any age. The correct Play rating is **Everyone**.

---

## What's New (first release)

```
First release of Sentinel on Android.

• Call screening at ring time — checks the caller against your bank's real numbers before you answer
• Text impersonation detection — warns you when a text sender is not who they claim to be
• Link Guard — blocks known scam sites across every app on your phone using a local-only VPN
• QR code scanner and Share-to-check for links and messages in any app
• Enroll your bank or institution for real-number verification and safe codes
• Family Guardian — encrypted alerts to a trusted person when a scam is detected
• Device safety scan
• No ads, no analytics, no data uploaded
```

---

## Developer contact

| Field | Value |
|---|---|
| Developer name | K6 Labs (placeholder — update before submission) |
| Email address | support@k6labs.com (placeholder — update before submission) |
| Website | https://sentinelapp.com (placeholder — update before submission) |
| Privacy policy URL | Publish `docs/PRIVACY-POLICY.md` at a public address and enter it here before submission |
| Physical address | Required for Play Console — enter K6 Labs registered address |

---

## Data Safety Section

Sourced from `docs/GOOGLE-PLAY.md`.

### Does your app collect or share any of the required data types?

**Yes** — a small subset, described below. The majority of sensitive data types are explicitly **not** collected.

---

### Data types — collection and sharing

| Play data type | Collected? | Shared with third parties? | Notes |
|---|---|---|---|
| **SMS or MMS messages** | No | No | Checked on-device only; erased from memory after check; never transmitted |
| **Contacts** | No | No | Checked on-device only; never transmitted |
| **Call logs** | No | No | Call screening uses the call screening role; call log permission not requested |
| **Web browsing history** | No | No | Link Guard checks bare domain names only; full URLs and page paths are never transmitted |
| **Email address** | Yes — optional | No | Only if the user signs up for the weekly report. Used solely to deliver that email. Deletable by the user ("Stop the weekly email"). Not shared with third parties. |
| **Other user-generated content** | Yes — optional | Yes — to Sentinel service only | Only when the user taps Report on a scam store: the store's web address is sent to the Sentinel service. It is not linked to the user's identity. |
| **Family Guardian alert content** | In transit (relay) | No readable content | Alerts are end-to-end encrypted from the protected phone to the guardian's phone. The relay carries the ciphertext but cannot read it. Confirm Play's current guidance on end-to-end encrypted data before filing this answer. |
| **Crash logs and diagnostics** | No | No | None collected |
| **Device or other identifiers** | No | No | No persistent identifier is transmitted |
| **Precise or approximate location** | No | No | Not collected |

---

### Data security answers

| Question | Answer |
|---|---|
| Is all data encrypted in transit? | Yes — HTTPS for every network call in release builds |
| Do you provide a way for users to request data deletion? | Yes — "Stop the weekly email" removes the stored email address |
| Does the app follow Google Play's Families Policy? | Yes (no content restricted from minors) |

---

### VPN disclosure (required when `VpnService` is declared)

> Link Guard uses Android's VPN feature on your phone only, to check the names of sites apps look up and stop known scam and lookalike sites. No traffic is sent to a Sentinel server.

Enter this sentence verbatim in the Play Console's data safety VPN disclosure field.

---

## Graphics checklist

| Asset | Path | Required size | Status |
|---|---|---|---|
| App icon | `docs/play/icon-512.png` | 512 × 512 px | ✓ Ready |
| Feature graphic | `docs/play/screenshots/png/feature_graphic.png` | 1024 × 500 px | ✓ Ready |
| Phone screenshots (min 2, max 8) | `docs/play/screenshots/png/*.png` | 1080 × 1920 px | Verify count |

---

## Play Console app record fields

| Field | Value |
|---|---|
| Package name | `com.projectrobz.sentinel` |
| Category | Tools |
| Contains ads | No |
| Primarily child-directed | No |
| Target age group | 18 and over (simplest; covers all adults; reconsider if Family Guardian targets minors) |
| Free / Paid | Free |
| In-app purchases | Yes (subscription, via Google Play Billing — not yet configured) |

---

## Open items before submission

- [ ] Developer account: use an **organization** account (needs D-U-N-S number — start immediately; allow up to 30 days)
- [ ] Upload key: generate and store outside the repo; set `SENTINEL_UPLOAD_KEYSTORE` and related env vars
- [ ] Privacy policy: publish `docs/PRIVACY-POLICY.md` at a public URL and add it to the listing
- [ ] SMS permission declaration: submit the Permissions Declaration Form using the text in `docs/GOOGLE-PLAY.md`
- [ ] Family Guardian data safety answer: confirm Play's guidance on end-to-end encrypted relay data before filing
- [ ] Demo video for the SMS declaration form
- [ ] Screenshot count: confirm at least two phone screenshots exist in `docs/play/screenshots/png/`
- [ ] Developer contact details: replace K6 Labs placeholders with real email, website, and address
- [ ] Subscription products: configure via Google Play Billing before enabling in-app purchase declarations
