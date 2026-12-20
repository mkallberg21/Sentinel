# Store accounts and permission filings (milestone 1, sign-off item 7)

Milestone 1 sign-off item 7: "Developer accounts and signing certificates are in place, and the Apple entitlement and Google Play permission requests are filed, with receipts in the shared folder."

**Status: GAP.** Everything Sentinel files is written and in the repo; the accounts do not exist yet. Project ROBZ opens them (they are in the company's name and paid by card), then the steps below take about a day, most of it waiting for Apple's and Google's checks.

## 1. Open the accounts (Project ROBZ)

| Account | Cost | What it needs | Where |
|---|---|---|---|
| Apple Developer Program, as an organization | $99 a year | A D-U-N-S number for Project ROBZ (free from Dun & Bradstreet; can take days, VERIFY current wait), a company website on the company's domain, and the legal authority to sign for the company | developer.apple.com/programs/enroll |
| Google Play Console, organization account | $25 once | A D-U-N-S number as well, a payments profile, and identity verification of the account owner (VERIFY current requirements) | play.google.com/console/signup |

Add K6 Labs as a user on each account (Apple: Admin or App Manager; Play: Admin for this app), so the company keeps ownership.

Save as receipts for the shared folder: the enrollment confirmation emails and payment receipts.

## 2. Apple: app IDs, certificates and capabilities

Most of what Sentinel needs on iPhone is a capability, granted with the App ID, not a separate request. Bundle IDs come from `apple/App/project.yml`.

| Target | Bundle ID | Capability | Request to Apple? |
|---|---|---|---|
| App | `com.projectrobz.sentinel` | App Groups `group.com.projectrobz.sentinel` | No |
| Message filter (texts from unknown senders) | `com.projectrobz.sentinel.messagefilter` | App Groups; extension point `com.apple.identitylookup.message-filter` | No |
| Call directory (caller labels) | `com.projectrobz.sentinel.calldirectory` | App Groups; extension point `com.apple.callkit.call-directory` | No |
| Safari Link Guard | `com.projectrobz.sentinel.safari` | Safari web extension | No |
| Share to check | `com.projectrobz.sentinel.share` | Share extension | No |
| Live Caller ID Lookup (optional, docs/M1-SCOPE-CONFIRMATION.md) | app's extension, to be added | Live Caller ID Lookup entitlement | **Yes**: Apple's request form, plus endpoint validation of our PIR server |
| DNS proxy | not used | Supervised devices only (docs/M1-FEASIBILITY-REPORT.md, V2) | Not filed; moved out of scope in the signed scope confirmation |

Steps (on a Mac with Xcode, signed in with the Apple account):

1. Certificates, Identifiers and Profiles: register the App Group, then the five App IDs above with App Groups ticked.
2. Create an Apple Distribution certificate (the private key stays in the Mac's keychain; export a password-protected backup to the company's password manager, never the repo).
3. In `apple/App`, generate the project and build once with automatic signing and the team set: Xcode creates the provisioning profiles.
4. App Store Connect: create the app record (docs/TESTFLIGHT.md step 3) and upload the first build to TestFlight (docs/TESTFLIGHT.md).
5. Live Caller ID Lookup: file Apple's request with the answers below. Record the submission confirmation.

Answers for the Live Caller ID Lookup request (fill in names on the day):

- **What the extension does:** labels incoming calls from the published numbers of financial institutions in Sentinel's signed registry ("Name? Check in Sentinel", never "verified") and from numbers reported as scams by at least k independent users. It does not block calls and never claims a call is genuine.
- **Server:** run by K6 Labs for Project ROBZ, implementing Apple's PIR protocol (`/config`, `/key`, `/queries`), reached only through Apple's relays. The server holds the registry numbers and reported scam numbers only; it never learns the number looked up.
- **Data:** no account, no user identifiers, no logs of lookups.

## 3. Google Play: app, signing and permission declarations

The full package is in docs/GOOGLE-PLAY.md (store listing text, data safety answers, each declaration with the policy line it relies on). Steps:

1. Create the app (`com.projectrobz.sentinel`, free, app). Turn on Play App Signing; the upload key is made on our build machine and backed up in the company's password manager.
2. Upload the release build to the closed testing track.
3. App content: data safety form, SMS declaration (spam detection exception), VPN declaration (device security, Link Guard), target audience 18 and over, content rating (docs/GOOGLE-PLAY.md section "Steps for Project ROBZ in Play Console").
4. Submit for review. Record the submission confirmation and, when it arrives, the decision email.

## 4. Receipts for the shared folder

| Receipt | From |
|---|---|
| Apple enrollment confirmation and payment receipt | Apple email |
| Google Play registration confirmation and payment receipt | Google email |
| Screenshot of the App IDs with capabilities, and of the distribution certificate (not the key) | Apple developer site |
| Live Caller ID Lookup request confirmation | Apple |
| Play declarations submitted (screenshot of App content showing each as submitted) and the review submission | Play Console |
