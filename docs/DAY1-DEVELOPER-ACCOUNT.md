# Sentinel — Day 1 Apple Developer Account Checklist

**Developer:** Matt Kallberg / K6 Labs LLC  
**Apple Enrollment ID:** RKR74YPHC4  
**Bundle ID:** `com.projectrobz.sentinel`  
**App Group:** `group.com.projectrobz.sentinel`

---

## Before You Start

You will need:
- Mac with Xcode 15+ installed and your Apple ID signed in under **Xcode → Settings → Accounts**
- Your Apple Developer account approval email (arrives from `no_reply@email.apple.com`)
- Keychain Access open (Applications → Utilities → Keychain Access)
- A browser session already signed in to `developer.apple.com` and `appstoreconnect.apple.com`

Estimated total time: **2–3 hours** for all steps below.

---

## Part 1 — Confirm Membership

**URL:** https://developer.apple.com/account

1. Sign in with the Apple ID associated with enrollment ID **RKR74YPHC4**.
2. Click **Account** in the top navigation bar.
3. Under **Membership Details**, confirm:
   - **Program:** Apple Developer Program
   - **Entity name:** K6 Labs LLC
   - **Membership expiration:** one year from approval date
   - **Team ID:** note this down — you will need it in Xcode signing settings
4. If the entity shows your personal name instead of K6 Labs LLC, contact Apple Developer Support at https://developer.apple.com/contact/ before proceeding — it affects the name displayed on the App Store.

---

## Part 2 — Create the App Group Identifier

Do this **first**, before creating App IDs, so you can assign the group immediately.

**URL:** https://developer.apple.com/account/resources/identifiers/list/applicationGroup

1. Click the **+** button (top right, next to "Identifiers").
2. Select **App Groups** → Continue.
3. **Description:** `Sentinel Shared App Group`
4. **Identifier:** `group.com.projectrobz.sentinel`
5. Click **Continue** → **Register**.

✅ Confirm it now appears in the App Groups list.

---

## Part 3 — Create the Main App ID

**URL:** https://developer.apple.com/account/resources/identifiers/list

1. Click **+**.
2. Select **App IDs** → Continue.
3. Select **App** (not App Clip) → Continue.
4. Fill in:
   - **Description:** `Sentinel`
   - **Bundle ID:** Select **Explicit** → type `com.projectrobz.sentinel`
5. Scroll down to **Capabilities**. Enable the following (click each checkbox):
   - ✅ **App Groups** — click Edit, add `group.com.projectrobz.sentinel`, Save
   - ✅ **In-App Purchase** (enabled by default for new IDs — confirm it is checked)
   - ✅ **Push Notifications**
   - ✅ **Sign In with Apple** (set to "Enable as a primary App ID" — optional but recommended)
   - ☐ **iCloud** — leave **unchecked** (not needed)
   - ☐ **Personal VPN** — leave **unchecked** (not needed)
6. Click **Continue** → **Register**.

---

## Part 4 — Create Extension App IDs

Repeat the following steps **three times**, once for each extension. Each is Explicit. Each gets the same App Group assigned.

### 4a — Message Filter Extension

1. **+** → App IDs → App → Continue
2. **Description:** `Sentinel Message Filter`
3. **Bundle ID (Explicit):** `com.projectrobz.sentinel.messagefilter`
4. Capabilities to enable:
   - ✅ **App Groups** → Edit → add `group.com.projectrobz.sentinel` → Save
5. Continue → Register.

### 4b — Call Directory Extension

1. **+** → App IDs → App → Continue
2. **Description:** `Sentinel Call Directory`
3. **Bundle ID (Explicit):** `com.projectrobz.sentinel.calldirectory`
4. Capabilities:
   - ✅ **App Groups** → Edit → add `group.com.projectrobz.sentinel` → Save
5. Continue → Register.

### 4c — Share Extension

1. **+** → App IDs → App → Continue
2. **Description:** `Sentinel Share Extension`
3. **Bundle ID (Explicit):** `com.projectrobz.sentinel.shareextension`
4. Capabilities:
   - ✅ **App Groups** → Edit → add `group.com.projectrobz.sentinel` → Save
5. Continue → Register.

✅ You should now have **4 App IDs** total in the Identifiers list.

---

## Part 5 — Create a Development Certificate

**URL:** https://developer.apple.com/account/resources/certificates/list

### 5a — Generate a CSR on your Mac

1. Open **Keychain Access** (Applications → Utilities → Keychain Access).
2. Menu bar: **Keychain Access → Certificate Assistant → Request a Certificate from a Certificate Authority…**
3. Fill in:
   - **User Email Address:** `mkallberg@k6-labs.com`
   - **Common Name:** `Matt Kallberg Dev`
   - **CA Email Address:** leave blank
   - Select **Saved to disk**
4. Click **Continue** → save as `CertificateSigningRequest.certSigningRequest` to your Desktop.

### 5b — Upload the CSR and download the certificate

1. In the Certificates list, click **+**.
2. Under **Software**, select **Apple Development** → Continue.
3. Upload `CertificateSigningRequest.certSigningRequest` from your Desktop.
4. Click **Continue** → **Download** → save `development.cer` to your Desktop.
5. Double-click `development.cer` to install it into Keychain Access.

✅ You should now see `Apple Development: Matt Kallberg (XXXXXXXXXX)` in Keychain Access → My Certificates.

---

## Part 6 — Create Development Provisioning Profiles

Create one profile per App ID (4 total).

**URL:** https://developer.apple.com/account/resources/profiles/list

For **each** of the four App IDs, do the following:

1. Click **+**.
2. Under **Development**, select **iOS App Development** → Continue.
3. **App ID:** select the bundle ID for this profile from the dropdown.
4. **Certificates:** check the `Apple Development: Matt Kallberg` certificate you just created.
5. **Devices:** select your registered test iPhone (you must have registered it first — see below).
6. **Provisioning Profile Name:**
   - Main app: `Sentinel Development`
   - Message Filter: `Sentinel MessageFilter Development`
   - Call Directory: `Sentinel CallDirectory Development`
   - Share Extension: `Sentinel ShareExtension Development`
7. Click **Generate** → **Download** → double-click to install in Xcode.

> **To register your test device:** Devices list at https://developer.apple.com/account/resources/devices/list → + → Enter your iPhone's UDID (find it in Finder: plug in iPhone, click its name, click the model line to toggle to UDID) → name it "Matt iPhone Dev" → Register.

---

## Part 7 — Create the App in App Store Connect

**URL:** https://appstoreconnect.apple.com

1. Sign in → click **My Apps** → click the **+** button → **New App**.
2. Fill in the form:
   - **Platforms:** iOS
   - **Name:** `Sentinel`
   - **Primary Language:** English (U.S.)
   - **Bundle ID:** select `com.projectrobz.sentinel` from the dropdown (it populates from your registered App ID)
   - **SKU:** `sentinel-001`
   - **User Access:** Full Access
3. Click **Create**.

### 7a — App Information tab

Navigate to **App Store Connect → Sentinel → App Information**:

- **Category:** Primary → **Utilities**; Secondary → **Reference**
- **Content Rights:** "This app does not contain, show, or access third-party content"
- **Age Rating:** click **Edit** and answer the questionnaire (all No for violence, adult content, etc. — Sentinel qualifies for 4+)
- **Privacy Policy URL:** `https://sentinel.projectrobz.com/privacy`

### 7b — Pricing and Availability tab

- **Price:** Free (the app is free; revenue is from IAP subscriptions)
- **Availability:** All territories (or restrict as needed)

---

## Part 8 — Set Up In-App Purchases

**URL:** App Store Connect → Sentinel → **Features** → In-App Purchases

### 8a — Create Subscription Group first

1. Click **In-App Purchases** → scroll to **Subscription Groups** section → click **Create Subscription Group**.
2. **Reference Name:** `Sentinel+`
3. Click **Create**.

### 8b — Monthly subscription

1. Click the **+** inside the "Sentinel+" subscription group.
2. **Type:** Auto-Renewable Subscription
3. Fill in:
   - **Reference Name:** `Sentinel+ Monthly`
   - **Product ID:** `com.projectrobz.sentinel.monthly`
4. Click **Create**.
5. On the subscription detail page:
   - **Subscription Duration:** 1 Month
   - **Price:** $3.99 USD — click **Add Pricing** → Base Country: United States → $3.99
   - **Display Name (Localization → English):** `Sentinel+`
   - **Description:** `Full access to Sentinel+: Family Guardian, advanced threat reports, and priority updates.`
   - **Review Screenshot:** upload a screenshot showing the paywall/subscription UI
6. Click **Save**.

### 8c — Yearly subscription

1. Click **+** inside the "Sentinel+" subscription group again.
2. **Type:** Auto-Renewable Subscription
3. Fill in:
   - **Reference Name:** `Sentinel+ Annual`
   - **Product ID:** `com.projectrobz.sentinel.yearly`
4. Click **Create**.
5. On the detail page:
   - **Subscription Duration:** 1 Year
   - **Price:** $29.99 USD
   - **Display Name (Localization → English):** `Sentinel+ Annual`
   - **Description:** `Full year of Sentinel+: Family Guardian, advanced threat reports, and priority updates. Save 37% vs monthly.`
6. Click **Save**.

> **Subscription Group Localization:** In the "Sentinel+" group, click **Localization → Add Localization → English (U.S.)** → set the subscription group display name to `Sentinel+` and a short marketing pitch.

---

## Part 9 — Upload Screenshots

Screenshots must be uploaded in App Store Connect → Sentinel → (version) → **iOS App** section.

### Required sizes (minimum to pass review)

| Slot | Dimensions | Device label |
|---|---|---|
| 6.9" iPhone (required) | 1320 × 2868 px | iPhone 16 Pro Max |
| 6.1" iPhone (required) | 1290 × 2796 px | iPhone 16 Pro |

You already have **1320 × 2868** screenshots in `docs/screenshots/png/`.

### Creating 6.1" (1290 × 2796) screenshots

1. Open the HTML screenshot templates used to generate the existing screenshots.
2. Set the viewport to **1290 × 2796** (you can use Safari Responsive Design Mode or regenerate via the same tooling).
3. Export as PNG and save to `docs/screenshots/png/1290x2796/`.
4. Upload both sets in App Store Connect. Drag-and-drop is supported; order them so the most compelling screen is first.

> **Tip:** App Store Connect will accept only the 6.9" slot if you check "Use 6.9" screenshots for all larger display sizes" — but submitting both is best practice and required for some territories.

---

## Part 10 — Configure Push Notifications (APN Certificate)

**URL:** https://developer.apple.com/account/resources/certificates/list

1. Click **+**.
2. Under **Services**, select **Apple Push Notification service SSL (Sandbox & Production)** → Continue.
3. **App ID:** select `com.projectrobz.sentinel` → Continue.
4. Upload `CertificateSigningRequest.certSigningRequest` again (or generate a new CSR) → Continue.
5. Click **Download** → save `aps.cer`.
6. Double-click `aps.cer` to install in Keychain Access.
7. In Keychain Access, find **Apple Push Services: com.projectrobz.sentinel**, right-click → **Export** → save as `sentinel-push.p12` with a strong passphrase.

> This `.p12` file is what your server-side push sender (or APNs HTTP/2 provider) will use. Store it securely — do **not** commit it to the git repository.

---

## Part 11 — Enable TestFlight

**URL:** https://appstoreconnect.apple.com → Sentinel → **TestFlight** tab

### 11a — Create an internal testing group

1. Under **Internal Testing**, click **+** next to "Testers".
2. Add yourself: `mkallberg@k6-labs.com` → Add.
3. TestFlight will invite you via email once a build is uploaded.

### 11b — Upload your first build

This requires Xcode with signing configured (see Part 12 below). Once a build is uploaded, it appears under TestFlight → Builds → iOS. Click the build → scroll to **Test Information** → add release notes → click **Save** → the build becomes testable.

---

## Part 12 — Xcode Signing Setup

Do this in Xcode **before** archiving:

1. Open `Sentinel.xcodeproj` or `Sentinel.xcworkspace`.
2. Select the **Sentinel** target → **Signing & Capabilities** tab.
3. Set **Team** to `K6 Labs LLC` (your team appears after you sign in under Xcode → Settings → Accounts → add your Apple ID).
4. Set **Signing** to **Automatic** (Xcode will manage profiles).
5. Confirm the **Bundle Identifier** shows `com.projectrobz.sentinel`.
6. Repeat for each extension target:
   - `SentinelMessageFilter` → `com.projectrobz.sentinel.messagefilter`
   - `SentinelCallDirectory` → `com.projectrobz.sentinel.calldirectory`
   - `SentinelShareExtension` → `com.projectrobz.sentinel.shareextension`
7. Each extension target must have **App Groups** capability added with `group.com.projectrobz.sentinel`.

---

## Part 13 — First Archive & Upload

1. In Xcode, select **Any iOS Device (arm64)** as the destination (not a simulator).
2. Menu bar: **Product → Archive**.
3. Wait for the archive to complete (~5–10 minutes). The **Organizer** window opens automatically.
4. Select the archive → click **Distribute App**.
5. Select **App Store Connect** → **Upload** (not Export) → Next.
6. Options screen: leave defaults (include bitcode: No — Apple deprecated it; include symbols: Yes).
7. Click **Upload**. Processing and notarization takes **20–30 minutes**.
8. Once processing completes, the build appears in App Store Connect → TestFlight.

---

## Part 14 — Privacy Policy and Support URLs

Before submitting for review, `docs/privacy-policy.html` must be live at:

```
https://sentinel.projectrobz.com/privacy
```

Enter this URL in:
- App Store Connect → App Information → **Privacy Policy URL**
- Each subscription's localization page (each subscription has its own privacy policy URL field — use the same URL)

**Support URL** to enter in App Store Connect → App Information:

```
https://sentinel.projectrobz.com/support
```

---

## End-of-Day 1 Checklist

- [ ] Developer account membership confirmed, Team ID noted
- [ ] App Group `group.com.projectrobz.sentinel` created
- [ ] Main App ID `com.projectrobz.sentinel` created with Push Notifications, App Groups, In-App Purchase
- [ ] Extension App IDs created: messagefilter, calldirectory, shareextension — all with App Group
- [ ] Development certificate created and installed in Keychain
- [ ] Test device registered; development provisioning profiles created and installed
- [ ] App created in App Store Connect: Name=Sentinel, SKU=sentinel-001, Category=Utilities/Reference
- [ ] Subscription group "Sentinel+" created
- [ ] Monthly IAP `com.projectrobz.sentinel.monthly` at $3.99 created
- [ ] Yearly IAP `com.projectrobz.sentinel.yearly` at $29.99 created
- [ ] APN certificate downloaded and exported as .p12
- [ ] Internal TestFlight group created with mkallberg@k6-labs.com
- [ ] Xcode signing set to Automatic / K6 Labs LLC for all 4 targets
- [ ] First archive uploaded (or scheduled)
- [ ] Privacy policy URL and support URL entered in App Store Connect
