# Day-1 execution plan — Apple Developer account approved

You receive the approval email. Here is what to do in order, with expected time per step.

---

## Step 1 — Set up App Store Connect API key (10 min)

1. Go to [App Store Connect](https://appstoreconnect.apple.com) → Users and Access → Integrations → App Store Connect API → Team Keys → `+`
2. Name: `Sentinel CI`, Access: **Admin** (needed to register bundle IDs and App Groups automatically)
3. Download the `.p8` file (one-time only — keep it in your password manager, not in the repo)
4. Note the **Key ID** and **Issuer ID** shown above the key list

Add three GitHub secrets (repo Settings → Secrets and variables → Actions):
- `APPLE_TEAM_ID` — from developer.apple.com → Account → Membership details (10-character ID)
- `ASC_KEY_ID` — the Key ID from step 3
- `ASC_ISSUER_ID` — the Issuer ID
- `ASC_KEY_P8` — the full contents of the `.p8` file

---

## Step 2 — Create the app record (5 min, one-time manual step)

The API cannot create the app record. Do this by hand:

1. App Store Connect → Apps → `+` → New App
2. Platform: **iOS**
3. Name: **Sentinel** (check availability — if taken, use "Sentinel by K6 Labs")
4. Bundle ID: `com.projectrobz.sentinel` (it appears in the list after the first signed build registers it, or register it manually under developer.apple.com → Identifiers)
5. SKU: `sentinel`

---

## Step 3 — First TestFlight build (15–30 min)

1. GitHub → Actions → `testflight` → Run workflow → Run
2. The workflow builds, signs (automatic signing), and uploads to TestFlight
3. First upload: answer the export compliance question in App Store Connect → TestFlight → (the new build) → Manage Compliance:
   - Uses encryption: **Yes**
   - Uses only standard algorithms (AES, TLS): **Yes**
   - Exempt from EAR: **Yes**
4. Build processing takes 5–30 minutes. When it shows in TestFlight: install on a test iPhone.

---

## Step 4 — Device tests (1–2 hours)

Run each test on the test iPhone and record the result. The full test script is in `docs/APP-REVIEW.md`.

| Test | Expected |
|---|---|
| Paste scam text → Check | "Blocked: not Harbor Financial" |
| Safari: visit harbor-secure-login.example/verify | Link Guard warning page appears |
| Messages app: text from unknown sender with scam body | Lands in Junk (requires filter enabled in Settings) |
| Phone: incoming call from +1 800 555 0142 | Labelled "Harbor Financial? Check in Sentinel" |
| Home screen → Scan this iPhone | Safety score shown, no crash |
| Home screen → Scan QR (point at a QR on paper) | Link check result shown |
| Run the worked example | 29+ of 29 checks passed |
| Extension data-sharing probe | Probe word appears in filter and call directory |

---

## Step 5 — Apply for Live Caller ID Lookup entitlement (optional for first submission)

This is not required to submit; submit without it and apply in parallel.

1. developer.apple.com → Live Caller ID Lookup request form
2. Answers are in `docs/STORE-ACCOUNTS.md` §2 — fill in the final names and K6 Labs contact

---

## Step 6 — Fill in App Store Connect metadata (30 min)

Copy from `docs/APP-STORE-LISTING.md`:
- Name, Subtitle, Description, Keywords, Support URL, Marketing URL, Privacy Policy URL
- Age rating (4+): complete the IARC questionnaire (all No, except standard encryption)
- App Privacy: answer to match `docs/APP-PRIVACY.md` table (two VERIFY rows need owner sign-off)
- Screenshots: upload the 5 PNGs from `docs/screenshots/png/` (all 1320×2868, 6.9")

---

## Step 7 — Register Google/Microsoft for OAuth mail sign-in (30 min)

The `OAuthMailHelper.swift` code is already written; it just needs real client IDs.

**Gmail (Google Cloud Console):**
1. console.cloud.google.com → New project → Sentinel
2. APIs & Services → Credentials → Create → OAuth 2.0 Client ID → iOS
3. Bundle ID: `com.projectrobz.sentinel`
4. Copy the client ID → replace `PLACEHOLDER_GOOGLE_CLIENT_ID` in `OAuthMailHelper.swift`

**Outlook (Microsoft Entra):**
1. portal.azure.com → App registrations → New registration
2. Name: Sentinel, Redirect URI: `msauth.com.projectrobz.sentinel://auth`
3. Copy the Application (client) ID → replace `PLACEHOLDER_MICROSOFT_CLIENT_ID`
4. Enable iOS MSAL redirect (under Authentication → iOS/macOS)

Commit the two IDs, trigger a new TestFlight build.

---

## Step 8 — Host the privacy policy and support page (30 min)

The HTML is in `docs/privacy-policy.html`. Host it at `https://sentinel.projectrobz.com/privacy`.

The support page can be a simple page at `https://sentinel.projectrobz.com/support` with a contact email.

---

## Step 9 — Submit for App Review

1. App Store Connect → the app → Pricing and Availability → Free (or choose pricing)
2. App Review Information → Demo account: "No account required. See Notes." → paste `docs/APP-REVIEW.md` section "What the app does" into the Notes field
3. App Review Information → Notes: include the full content of `docs/APP-REVIEW.md`
4. Submit for Review

Expected review time: 1–3 days. If rejected, the most likely reasons and fixes are:

| Likely rejection | Fix |
|---|---|
| Privacy policy URL not live | Host `docs/privacy-policy.html` |
| Guideline 5.1.1(v) account deletion | Show reviewer the "Delete all my data" section (at the bottom of the main screen) |
| Guideline 2.1 app completeness | The app is fully functional without enrollment; enrolled features degrade gracefully |
| Missing camera permission string | Already in `project.yml` as `NSCameraUsageDescription` |
| Missing Face ID permission string | Already in `project.yml` as `NSFaceIDUsageDescription` |

---

## Checklist

- [ ] GitHub secrets: `APPLE_TEAM_ID`, `ASC_KEY_ID`, `ASC_ISSUER_ID`, `ASC_KEY_P8`
- [ ] App record created in App Store Connect
- [ ] TestFlight build uploaded and processed
- [ ] Export compliance answered (standard encryption)
- [ ] Device tests all pass on a real iPhone
- [ ] App Store Connect metadata filled in (from `docs/APP-STORE-LISTING.md`)
- [ ] Screenshots uploaded (5 × 1320×2868 from `docs/screenshots/png/`)
- [ ] Privacy policy live at `sentinel.projectrobz.com/privacy`
- [ ] Support page live
- [ ] App Review notes pasted (from `docs/APP-REVIEW.md`)
- [ ] Submitted for review
- [ ] (Optional) Live Caller ID Lookup entitlement applied for
- [ ] (Optional) Gmail + Outlook client IDs registered and committed
