# App privacy: iPhone privacy manifests and App Store answers

What the iPhone app declares to Apple, and what each declaration rests on. Apple requires a
privacy manifest (`PrivacyInfo.xcprivacy`) for apps that use certain "required reason" APIs,
and the App Store privacy label must match what the app actually sends. Status: **written, not
yet built into a signed app**; Xcode's privacy report and an App Store Connect upload are
needed to confirm it (CI, from 1 January 2027).

## The two manifests

| File | Covers | Declares |
|---|---|---|
| `apple/Sources/SentinelKit/PrivacyInfo.xcprivacy` (package resource) | SentinelKit, linked into the app and all four extensions (message filter, call directory, Safari Link Guard, share sheet) | No tracking. Required-reason APIs: `UserDefaults` (CA92.1 the app's own settings; 1C8F.1 the App Group store shared with its extensions) and system boot time (35F9.1 elapsed time inside the app) |
| `apple/App/PrivacyManifest/PrivacyInfo.xcprivacy` (app target resource) | The Sentinel app | No tracking, no tracking domains. Collected: Other Data Types, not linked to the person, not used for tracking, for App Functionality |

## Required-reason APIs, checked against the code

| Category | Where | Reason |
|---|---|---|
| User defaults | `SentinelService` settings (service address, privacy relay, mailbox host and user, guardian alert list and outbox); `SharedState` App Group store (registry, reported-number list, feasibility probe) | CA92.1, 1C8F.1 |
| System boot time | The Rust engine times each check with a monotonic clock (`std::time::Instant`: erasure gate, guardian). Rust uses the system's uptime clock for this on Apple platforms | 35F9.1. VERIFY with Xcode's privacy report whether Apple counts this clock as a boot time API; declaring a true reason is harmless if not |
| File timestamps, disk space, active keyboards | Not used. `DeviceSafety` only checks whether files exist, which is not a required-reason API | None |

Secrets (enrollment links, guardian keys, report key, mailbox password, code word hash) are in
the Keychain, not in `UserDefaults`; `scan.py storage` fails if a value under a secret-named key (secret, token, password, key) is
written to `UserDefaults`.

## What leaves the phone (for the App Store privacy label)

| Request | Kept by the service? | Linked to the person? | Label |
|---|---|---|---|
| Scam report: keyed fingerprint of a reported store or number, signed with a report-only key; the key's one-time registration (proof of work) | Yes, counted toward the reporting threshold | No: the report key is used for nothing else; through the privacy relay the service does not see the phone's address | **Other Data Types**, App Functionality |
| Family Guardian alert or daily summary, sealed for the guardian's device (AES-256-GCM) | Yes, until the guardian's device collects it | No account; the mailbox id is random per pairing | Declared under the same entry. VERIFY: whether Apple treats data the service cannot read as collected |
| Domain age lookup for a link the person checks | The domain and its public registration date are cached for a week, with nothing about who asked | No | Not collected (public registration data, kept per domain, not per request). VERIFY with the owner |
| Downloads: registry, advisories, reported-store lists, contact beacons | Nothing is stored about the request | No | Not collected |
| Inbox Check | Mail goes from the person's own mail server to the phone; nothing reaches the Sentinel service | n/a | Not collected |
| Caller verification answer (enrolled members only, Android today) | Not in the iPhone app yet | | Revisit when it is |

The service's own request logs are a hosting decision that is not made yet (pilot hosting is
open). If the hosted service keeps IP addresses, the label must say so: GAP until hosting is
chosen.

No advertising, analytics, crash-reporting or third-party SDKs are in the app.

## Before submission

1. Build with Xcode, open the archive's privacy report, and confirm the two manifests are
   merged and nothing is reported as missing.
2. Answer the App Store Connect privacy questions to match the table above; the owner confirms
   the two VERIFY rows.
3. Re-check this page whenever a new request is added to `SentinelService`.
