# Google Play submission (milestone 2)

Milestone 2 sign-off: "The Android app is submitted to Google Play; this item is met when approval arrives (closed testing track at minimum)." This file is the submission package: what Play requires, what is ready in the app, and what Project ROBZ has to do in Play Console. Policy quotes were read from Google's help pages on 2026-12-11 (answers 10208820, 9888170, 11926878, 14151465).

## Ready in the app

| Play requirement | Where it stands |
|---|---|
| New apps must target Android 16 (API level 36) | `targetSdk = 36`, `compileSdk = 36`, Android Gradle Plugin 8.9.1 |
| Edge-to-edge on Android 15 and later | Every screen pads for the status and navigation bars (`safeDrawingPadding`); before this, the top line sat under the clock on Android 15+ phones |
| Prominent disclosure before sensitive access (User Data policy) | `Disclosure.kt`: Sentinel's own screen, before Android's prompt, for texts, chat-app notifications and Link Guard. It says what is read, why, and that none of it leaves the phone. Only "Agree" goes on; "Not now" or dismissing does nothing. `DisclosureOnDeviceTest` checks both in CI |
| Only declared, implemented uses of permissions | Permissions: `RECEIVE_SMS`, `POST_NOTIFICATIONS`, `INTERNET`, `ACCESS_NETWORK_STATE`. Calls use the call screening role (no call log permission). Chat apps use notification access. Link Guard uses `VpnService` |
| Available on tablets | Telephony is declared optional, so Play does not hide the app from devices without a phone radio; "Screen my calls" does nothing where the role does not exist |
| App icon | Adaptive launcher icon (`res/mipmap-anydpi-v26`), 512 px store icon in `docs/play/icon-512.png` (from `docs/play/icon.svg`) |
| Android lint | Runs in CI with errors failing the build (`app/lint.xml` ignores one false alarm in generated bindings, which check for the newer API at run time) |
| No data used beyond the declared feature (Spyware policy) | Message text, numbers and contacts never leave the phone; checked by the network capture item in milestone 2 and by the weekly report's own test |

## Permission declarations to file in Play Console

### SMS (`RECEIVE_SMS`)

Play allows SMS permissions for the default SMS app, or by exception. Sentinel is not a texting app. The exception that fits, from the Play table of permitted exceptions:

> Caller ID, spam detection, and/or spam blocking: READ_SMS, RECEIVE_MMS, RECEIVE_SMS, RECEIVE_WAP_PUSH, SEND_SMS, READ_CALL_LOG, PROCESS_OUTGOING_CALLS

Sentinel asks only for `RECEIVE_SMS`. The other listed use, "Anti-SMS phishing (smishing)", requires "a track record of significant protection for users, as reflected in analyst reports, benchmark test results, industry publications". Sentinel has no such record yet, so the declaration uses the spam detection category.

Declaration text (Permissions Declaration Form, core functionality):

> Sentinel detects texts that impersonate banks, government agencies and companies (spam and scam detection). Each incoming text is checked on the device against a signed registry of those institutions and their real contact numbers and sites, and the user is warned before acting on it. The text is erased from memory once it is checked; message content, numbers and contacts never leave the device. Sentinel reads only incoming texts (RECEIVE_SMS); it does not read the inbox, send texts or write to the SMS store. A prominent disclosure is shown in the app before the permission is requested.

Video for the form: the disclosure screen, "Agree", Android's permission prompt, then a scam text arriving and the warning shown. Record it on the emulator or a phone with a test text.

**Risk, stated plainly.** Exceptions are "temporary", "subject to Google Play review and approval" and granted only "when there's currently no alternative method to provide the core functionality". A reviewer may answer that SMS spam filtering belongs to the default texting app. If refused, the fallback already exists: texts can be shared to Sentinel (Share, then Sentinel), and chat-app checks use notification access, which covers Google Messages notifications too. The milestone item is met by closed-track approval of the app; it does not require the SMS exception to be granted, but losing automatic text checks would be reported as a finding.

### VPN (`VpnService`, Link Guard)

Play permits `VpnService` for "Device security apps (for example, anti-virus, mobile device management, firewall)" and requires apps to "document use of the VpnService in the Google Play listing" and to "encrypt the data from the device to VPN tunnel end point".

- Category: device security.
- Tunnel endpoint: the app itself, on the phone. No traffic goes to a Sentinel server. Site-name lookups that are not stopped go to the phone's usual lookup service, unchanged.
- Store listing sentence (required): "Link Guard uses Android's VPN feature on your phone only, to check the names of sites apps look up and stop known scam and lookalike sites. No traffic is sent to a Sentinel server."
- Risk: reviewers sometimes question local-only VPN apps against the "encrypt to the tunnel endpoint" line. The answer is that the endpoint is on the device, so nothing travels unencrypted to a remote endpoint.

### Notification access (chat apps)

Notification listener access is granted by the user in Android settings, not through a runtime permission, and has no Play declaration form; the prominent disclosure covers it. Sentinel reads only the chat apps it lists and never cancels or replies to notifications.

### Call screening

Uses the call screening role (`ROLE_CALL_SCREENING`), which needs no restricted permission.

## Data safety form

| Data type (Play's names) | Collected? | Why |
|---|---|---|
| SMS or MMS, contacts, call logs, web browsing history | No | Checked on the device only, never transmitted |
| Email address | Yes, optional | Only if the user signs up for the weekly report. Used to send it. Not shared. Deletable: "Stop the weekly email" removes it |
| Other user-generated content | Yes, optional | Only when the user taps Report on a scam store: the store's web address goes to the Sentinel service. Not linked to the user |
| Family Guardian alerts | To confirm | End-to-end encrypted from the protected phone to the guardian's phone; the relay cannot read them. Check Play's current guidance on end-to-end encrypted data before answering |
| Crash logs, diagnostics, identifiers, location | No | None collected |

Data is encrypted in transit (HTTPS) for every network call in release builds.

## Steps for Project ROBZ in Play Console

1. **Developer account.** $25 one time (agreement: "Developer accounts"). Choose an **organization** account in the company's name. Personal accounts created after November 13, 2023 "must run a closed test for their app with a minimum of 12 testers who have been opted in continuously for at least 14 days" before production access. That rule applies to production, not to the closed track the milestone needs, but an organization account avoids it for milestone 6 and is expected for a security app. An organization account needs a D-U-N-S number (free from Dun and Bradstreet; allow up to 30 days) and identity verification. **Start this now: it is the longest lead item before February 3.**
2. **App record.** Package name `com.projectrobz.sentinel` (fixed once the first upload is made). Category: Tools. Contains ads: no.
3. **App signing.** Enrol in Play App Signing. Generate an upload key on your computer (never in the repo); release builds read it from environment variables (`SENTINEL_UPLOAD_KEYSTORE`, `SENTINEL_UPLOAD_KEYSTORE_PASSWORD`, `SENTINEL_UPLOAD_KEY_ALIAS`, `SENTINEL_UPLOAD_KEY_PASSWORD`) and `./gradlew bundleRelease` produces the `.aab` to upload.
4. **Privacy policy.** Publish `docs/PRIVACY-POLICY.md` at a public address (after review) and enter it in the listing and the app content section.
5. **App content.** Data safety (table above), permission declarations (SMS, VPN), target audience (18 and over is simplest), content rating questionnaire.
6. **Closed testing track.** Create a track, add testers by email list, upload the bundle, submit for review. Approval of this track meets the milestone 2 item.

## Not yet done

- Upload key and release signing: needs Project ROBZ to create the key. Rehearsed on 21 December 2026 with a throwaway key made and deleted on this PC (`bundleRelease`, signature verified with `jarsigner -verify`, native libraries for arm64-v8a and x86_64 in the bundle). `jarsigner -strict` reports the certificate as self-signed, which every upload key is. Give the real key a validity of at least 25 years (Google Play requires it to run past 22 October 2033); keep it and its passwords out of the repo.
- Store listing graphics: feature graphic (1024 x 500) and at least two phone screenshots. The icon is done.
- Privacy policy review by counsel and a public address.
- The demo video for the SMS declaration.
