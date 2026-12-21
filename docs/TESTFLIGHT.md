# Sentinel — TestFlight Internal Beta Guide

**App:** Sentinel  
**Developer:** Matt Kallberg / K6 Labs LLC  
**Bug reports:** https://github.com/mkallberg21/Sentinel/issues  
**Beta channel:** Internal (TestFlight)

---

## Build Numbering Convention

Builds follow **major.minor.patch, build N** format:

| Field | Meaning | Example |
|---|---|---|
| Major | Breaking milestone (0 = pre-release, 1 = first App Store release) | `0` |
| Minor | Feature-complete increment | `9` |
| Patch | Bug-fix increment within a minor | `1` |
| Build | Monotonically increasing integer, never reset | `1` |

**Example:** Version `0.9.1 (1)` means: pre-release, feature milestone 9, first patch, first build ever uploaded.

In Xcode, `CFBundleShortVersionString` = `0.9.1` and `CFBundleVersion` = `1`. The build number **must increase** with every TestFlight upload — Apple rejects duplicate build numbers.

---

## Installing the Beta

1. Install **TestFlight** from the App Store on your test iPhone.
2. Accept the TestFlight invitation email from `no_reply@email.apple.com`.
3. Open TestFlight → tap **Sentinel** → tap **Install**.
4. The first install may take 1–3 minutes. When complete, Sentinel appears on your home screen.

> **iOS version requirement:** Sentinel requires iOS 16.0 or later. Verify your device is updated before testing.

---

## Day 1 Testing Checklist

Work through every item in order. File a GitHub Issue for anything that behaves unexpectedly.

### Section A — Core Checker (no setup required)

**A1 — Launch and home screen**
- [ ] App launches without crash
- [ ] Home screen shows the "Check a message or link" input field
- [ ] "K6 Labs LLC" appears in the footer or About screen
- [ ] No debug alerts or placeholder text visible

**A2 — Message checker**
- [ ] Tap the "Check a message or link" field
- [ ] Paste the following test string: `Congratulations! You've been selected for a $500 gift card. Claim now: http://amaz0n-giftz.ru/claim`
- [ ] Tap **Check**
- [ ] Expected result: threat report appears with HIGH risk rating, flagged categories should include Phishing and Suspicious URL
- [ ] Threat report shows an explanation paragraph (not just a score)

**A3 — Link checker**
- [ ] Clear the input field
- [ ] Paste `https://google.com`
- [ ] Tap **Check**
- [ ] Expected: LOW risk / No threats detected

**A4 — QR scanner**
- [ ] Tap the QR icon (camera icon in toolbar)
- [ ] Grant camera permission when prompted (first launch only)
- [ ] Permission prompt copy should read: "Sentinel uses the camera to scan QR codes and check them for scams."
- [ ] Point the camera at any QR code (a printed one, or the QR on another device's screen)
- [ ] Expected: QR decoded, URL extracted, threat check runs automatically, result displayed

**A5 — Verify Caller**
- [ ] Tap **Verify Caller** tab or button
- [ ] Enter `+18005551234` (a known-safe toll-free number format)
- [ ] Tap **Verify**
- [ ] Expected: result appears without crash; risk level shown

**A6 — Worked example**
- [ ] Navigate to the Sentinel service section (may be under Settings or a dedicated tab — confirm location in this build)
- [ ] Tap **"Run worked example"**
- [ ] Expected: animated progress indicator while the pipeline runs, then a full threat report appears
- [ ] The report should include: input text/URL, risk score, category tags, explanation, and an erasure gate receipt or timestamp
- [ ] **App Group probe confirmation:** the worked example should display a line indicating the App Group container was read/written successfully. If it shows "App Group: OK" or similar, the shared container is working. If it shows "App Group: FAILED", file a P0 bug immediately.

---

### Section B — Message Filter Extension

**B1 — Enable the extension**
1. Open the iOS **Settings** app.
2. Scroll to **Messages** → tap **Unknown & Spam**.
3. Under "SMS Filtering," enable **Sentinel**.
4. A system dialog may appear: "Sentinel will be able to read incoming messages from unknown senders." → tap **Allow**.
- [ ] Extension toggles on without error

**B2 — Test filtering**
> This requires a second phone or a friend to send a test SMS from a number NOT in your contacts.
1. Have the other phone send: `Your account has been suspended. Verify immediately: http://paypa1-secure.xyz`
2. Wait up to 30 seconds.
3. Check the Messages app — the SMS should appear in the **Unknown & Spam** folder (not in the main inbox).
- [ ] Message routed to Junk/Unknown folder
- [ ] Message was NOT silently deleted (Sentinel only filters, never deletes)

> **Known limitation (beta):** The filter database is seeded with a static default blocklist at build time. Live threat intelligence sync is not active in this beta build. Some new scam patterns may not be caught.

**B3 — Disable and re-enable (regression check)**
- [ ] Go back to Settings → Messages → Unknown & Spam → disable Sentinel → re-enable
- [ ] No crash, extension still functions after toggle

---

### Section C — Call Directory Extension

**C1 — Enable the extension**
1. Open **Settings** → **Phone** → **Call Blocking & Identification**.
2. Enable **Sentinel**.
- [ ] Sentinel appears in the list and toggles on

**C2 — Test caller label**
> This requires calling your test device from a number in Sentinel's known-scam database.
- [ ] If a labeled call cannot be generated in this session, confirm the extension loaded by verifying the toggle stays enabled after a device restart.
- [ ] File a note in the GitHub Issue tracker if the directory appears to load 0 numbers (look for a "0 entries" indicator if one exists in the UI).

> **Known limitation (beta):** Call Directory labels require the iOS system to reload the extension's database. This can take up to 15 minutes after first enable. If labels don't appear immediately, wait and retry.

---

### Section D — Biometric Lock (Face ID)

**D1 — Enable Face ID lock**
- [ ] Open Sentinel Settings (gear icon or Settings tab within the app)
- [ ] Find "Face ID / Biometric Lock" toggle → enable it
- [ ] System Face ID permission prompt should appear: "Sentinel can use Face ID to protect access to your scan history." → tap **OK**
- [ ] Background the app, wait 5 seconds, return
- [ ] Expected: Face ID prompt appears before app content is shown

**D2 — Disable and bypass**
- [ ] Disable the Face ID lock in settings
- [ ] Background and return — app should open without Face ID prompt

---

### Section E — In-App Purchase (Sandbox)

**E1 — Set up a Sandbox account**
1. On your test device, go to **Settings → App Store** → scroll to **Sandbox Account** → sign in with the sandbox tester Apple ID provided in App Store Connect.

**E2 — Subscribe monthly**
- [ ] In Sentinel, navigate to the upgrade/paywall screen (tap a Sentinel+ feature, e.g., Family Guardian)
- [ ] Tap **Sentinel+ Monthly — $3.99/month**
- [ ] Sandbox purchase sheet appears with "Environment: Sandbox" label
- [ ] Complete the sandbox purchase
- [ ] Expected: Sentinel+ features unlock immediately
- [ ] No real charge is made in sandbox

**E3 — Restore purchases**
- [ ] Delete and reinstall Sentinel via TestFlight
- [ ] Open app → go to paywall → tap **Restore Purchases**
- [ ] Expected: subscription restored without charge

---

### Section F — Share Extension

**F1 — Share a link from Safari**
1. Open **Safari** → navigate to any website.
2. Tap the Share button (box with arrow) → scroll the share sheet → tap **Sentinel**.
- [ ] Sentinel share extension opens (a compact UI, not the full app)
- [ ] URL is pre-populated in the checker field
- [ ] Tap Check → result appears within the extension sheet

---

## Known Limitations at Beta Stage

| # | Limitation | Expected fix |
|---|---|---|
| 1 | OAuth client IDs for Gmail and Outlook (Inbox Check) are placeholder values | Will be replaced with production client IDs before App Store submission; register at console.cloud.google.com and portal.azure.com |
| 2 | No live institution beacon | Institution enrollment flow can be exercised with a local test beacon; live beacon requires partner integration |
| 3 | Call Directory label latency | iOS reloads the Call Directory database on its own schedule; labels may take up to 15 minutes to appear after first enable |
| 4 | Message Filter static blocklist only | Live threat intelligence sync (oblivious relay queries) is implemented but not activated in this build pending APN certificate |
| 5 | Family Guardian pairing requires two active Sentinel+ accounts | Cannot be fully tested solo; needs two devices both on the beta |
| 6 | Worked example uses a canned scenario | Does not reflect real-time threat data; intended as a pipeline smoke test |
| 7 | App Store receipt validation in sandbox may show edge-case failures | Use Restore Purchases to work around; production receipt validation is unaffected |

---

## How to Report Bugs

**Repository:** https://github.com/mkallberg21/Sentinel/issues

### Minimum information for every bug report

1. **Title:** Short description — e.g., "QR scanner crashes on iPhone 13 running iOS 17.2"
2. **Build:** Version + build number (visible in Sentinel → Settings → About, e.g., `0.9.1 (1)`)
3. **Device:** Model and iOS version (e.g., iPhone 15 Pro, iOS 17.3)
4. **Steps to reproduce:** Numbered, specific steps starting from app launch
5. **Expected result:** What should happen
6. **Actual result:** What actually happened
7. **Screenshot or screen recording:** Attach if the bug is visual
8. **Crash log:** If the app crashed, go to **Settings → Privacy & Security → Analytics & Improvements → Analytics Data** → find `Sentinel-*.ips` → copy and paste into the issue

### Severity labels to use

| Label | When to use |
|---|---|
| `P0-critical` | App crashes on launch, data loss, IAP billing error |
| `P1-high` | Core feature broken (checker returns no results, extension won't enable) |
| `P2-medium` | Feature partially broken, workaround exists |
| `P3-low` | Visual glitch, typo, minor UX issue |
| `beta-feedback` | General feedback, not a bug |

---

## TestFlight Feedback (In-App)

TestFlight has a built-in feedback mechanism: **take a screenshot** while using Sentinel in TestFlight → a feedback prompt appears → add a comment and submit. This routes to App Store Connect → TestFlight → Feedback.

Use GitHub Issues for bugs that need tracking. Use TestFlight feedback for quick impressions.

---

## What to Do After Testing

1. File all bugs found in this session on GitHub before closing the app.
2. If everything in Sections A–F passes, comment on the milestone tracking issue: "Day 1 beta PASS — build 0.9.1 (1)."
3. Enable notifications from the GitHub repo to get alerted when bugs are triaged.
