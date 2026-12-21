# App Store Connect: 15-minute setup guide

Do this once when your developer account is approved, before running `scripts/submit.sh`.

---

## 1. Create the App ID (5 minutes)

1. Go to [developer.apple.com](https://developer.apple.com) and sign in.
2. Click **Certificates, IDs & Profiles** in the sidebar.
3. Click **Identifiers**, then **+**.
4. Choose **App IDs**, then **App**, click Continue.
5. Description: `Sentinel`
6. Bundle ID: **Explicit** — `com.projectrobz.sentinel`
7. Scroll down to Capabilities. Enable:
   - **App Groups** (you will add `group.com.projectrobz.sentinel` next)
   - **Push Notifications**
   - **In-App Purchase** (auto-enabled)
8. Click Continue, then Register.

Repeat for each extension (same steps, different bundle ID, same App Group):
- `com.projectrobz.sentinel.messagefilter`
- `com.projectrobz.sentinel.calldirectory`
- `com.projectrobz.sentinel.shareextension`

## 2. Create the App Group (2 minutes)

1. Still in Identifiers, click **+**, choose **App Groups**, Continue.
2. Description: `Sentinel group`
3. Identifier: `group.com.projectrobz.sentinel`
4. Click Continue, Register.
5. Go back to each of the 4 App IDs above. Click Edit, scroll to App Groups,
   click Configure, check `group.com.projectrobz.sentinel`, Save.

## 3. Create the app record in App Store Connect (3 minutes)

1. Go to [appstoreconnect.apple.com](https://appstoreconnect.apple.com).
2. Click **My Apps**, then **+**, then **New App**.
3. Platform: **iOS**
4. Name: `Sentinel`
5. Primary language: **English (U.S.)**
6. Bundle ID: select `com.projectrobz.sentinel` from the dropdown
   (it appears once the App ID is created above)
7. SKU: `sentinel-001`
8. User Access: Full Access
9. Click Create.

## 4. Fill in metadata (copy-paste ready)

In the app record, go to **App Store** > **1.0 Prepare for Submission**:

| Field | Value |
|---|---|
| Name | `Sentinel` |
| Subtitle | `Prove it. Stop the scam.` |
| Privacy Policy URL | `https://mkallberg21.github.io/Sentinel/privacy-policy.html` |
| Support URL | `https://mkallberg21.github.io/Sentinel/support.html` |
| Marketing URL | *(leave blank for now)* |
| Category | Utilities (Primary), Reference (Secondary) |
| Age Rating | 4+ |

For the description and keywords: copy from `docs/APP-STORE-LISTING.md`.

## 5. Upload screenshots (2 minutes)

Under **App Previews and Screenshots**:
- **6.9-inch Display (iPhone 16 Pro Max)**: upload all 5 PNGs from `docs/screenshots/png/`
- **6.1-inch Display (iPhone 16 Pro)**: upload all 5 PNGs from `docs/screenshots/png-61/`

Drag and drop them in this order: 01_home, 02_verify_caller, 03_link_guard, 04_guardian, 05_device_safety.

## 6. Set up In-App Purchases (3 minutes)

Go to **Features** > **In-App Purchases** > **+**:

**Subscription 1:**
- Type: Auto-Renewable Subscription
- Reference Name: `Sentinel+ Monthly`
- Product ID: `com.projectrobz.sentinel.monthly`
- Price: $3.99 / month
- Display Name: `Sentinel+`
- Description: `Family Guardian, advanced reports, priority updates.`

**Subscription 2:**
- Type: Auto-Renewable Subscription
- Reference Name: `Sentinel+ Annual`
- Product ID: `com.projectrobz.sentinel.yearly`
- Price: $29.99 / year
- Display Name: `Sentinel+ Annual`
- Description: `Sentinel+ at a discount — two months free.`

Create a **Subscription Group**: name it `Sentinel+`, add both products to it.

## 7. App Review information (1 minute)

Under **App Review Information**:
- Sign-In Required: **No**
- Notes: copy from `docs/APP-REVIEW.md` (the reviewer notes block)
- Contact: Matt Kallberg, mkallberg@k6-labs.com

## 8. App Privacy (2 minutes)

Click **App Privacy** in the sidebar:
- Do you collect data from this app? Answer the questions following `docs/APP-PRIVACY.md`.
- Short answer: select **Data Not Collected** for all categories except
  **Other Data Types** (scam report fingerprints and sealed guardian alerts,
  for App Functionality, not linked to the person, not used for tracking).

---

## After running submit.sh

1. Wait ~10 minutes for Apple to process the build.
2. In App Store Connect: **TestFlight** > your build should appear.
3. To submit for review: **App Store** > **1.0 Prepare for Submission** >
   select the build > **Submit for Review**.

Total time from approved account to "Submit for Review" clicked: **~30 minutes**.
