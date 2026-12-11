# Milestone 1: feasibility test report

Sign-off item 1 of the Milestone Agreement: "A written test report covers every (verify) item, each marked works, works with limits, or blocked, with a screen recording or log as proof."

Each item below gives the question, the answer, the result, the proof so far and what is still needed. **Evidence level** says how far the proof goes:

- **Device**: run on a real phone or computer, with a log or recording in `docs/evidence/m1/`.
- **Emulator or CI**: run by our tests on an emulator, simulator or GitHub-hosted machine, with a log.
- **Platform rule**: taken from Apple's or Google's own documentation or policy, quoted with its address. These are binding on every app, but the agreement asks for device proof too.

Items still marked **Device test pending** need hardware we do not yet have (an Android phone, an iPhone, an Apple Developer account). Each has a ready procedure, so the test takes minutes once the device is in hand.

## Summary

| # | Item | Result | Evidence level | Device test |
|---|---|---|---|---|
| V1 | iOS: message filter and call directory extensions share data with the app | **Works with limits**: one way only (app to extension) | Platform rule; probe built | Pending (iPhone + developer account) |
| V2 | iOS: does a DNS proxy need a managed device? | **Blocked** for consumer phones (supervised devices only); two working alternatives | Platform rule | Not needed for the answer; alternative pending |
| V3 | iOS: Live Caller ID Lookup behavior | **Works with limits**: automatic caller labels at ring time, but no per-customer CONFIRMED, and Apple must approve our server | Platform rule | Pending (iPhone + Apple approval) |
| V4 | Android: call screening time limit with a beacon check | **Works** | Device: three real phones (Firebase Test Lab); emulator; platform rule | Done (docs/evidence/m1/android-real-phones.log) |
| V5 | Android: default SMS and dialer approval path in Google Play | **Works with limits**: default SMS role needed for text access; dialer role not needed | Platform rule; code ready | Approval itself is only proven by submitting (Play account) |
| S6 | iOS: can texts and calls feed the cross-channel chain? (the design's other (verify) item) | **Blocked** on iOS; works on Android and desktop | Platform rule (follows from V1) | Covered by the V1 probe |
| E1 | Erasure with read-back on Apple Silicon | **Works** | CI on Apple Silicon (log) | Mac done; this is the sign-off machine class |
| E2 | Erasure with read-back on an ARM64 phone, and memory locking limits on phones | **Works with limits**: locked memory varies by phone (56 KB on a Pixel 9, 4 MB on a Galaxy S24 and a moto g(30)) | Device: three real ARM64 phones (Firebase Test Lab); emulator | Android done; iPhone pending |

## V1. iOS: can the message filter and call directory extensions share data with the app?

**Answer.** Only from the app to the extensions.

- **Message filter** (`ILMessageFilterExtension`). Apple: "For privacy reasons, the system handles all communication with your associated server; your Message Filter app extension can't access the network directly. Your app extension also can't write data to containers shared with the containing app." (developer.apple.com/documentation/identitylookup/sms-and-mms-message-filtering). So the filter can read what the app puts in the shared App Group container (registry, reported-number list), but nothing it sees can reach the app. It also sees only texts from senders not in the user's contacts, and no iMessages.
- **Call directory** (`CXCallDirectoryProvider`). Apple: "Because the system calls this method only when it launches the app extension and not for each individual call, you need to specify call identification information all at once. For example, you can't make a request to a web service to find information about an incoming call." (developer.apple.com/documentation/callkit/identifying-and-blocking-calls). It reads a list ahead of time; it learns nothing about individual calls.

**Result: works with limits.** The extensions can use the registry and the reported-number list. They cannot report back what they saw.

**Effect on scope.** On iOS, texts and calls cannot feed the cross-channel chain (S6). Email (Sentinel's own mail client), links (Safari extension, share sheet) and Verify caller can. This matches the design's "Limited" entry for iOS and is now confirmed as a platform rule.

**Proof so far.** Platform documentation above. The app and both extensions now share the App Group `group.com.projectrobz.sentinel` (`apple/App/project.yml`), and a probe is built in:

**Device procedure (5 minutes, needs an iPhone and a developer account to install):**
1. Install the build; enable Sentinel under Settings > Apps > Messages > Unknown and Spam, and under Settings > Apps > Phone > Call Blocking & Identification.
2. In Sentinel, tap "Extension data-sharing probe". It shows a word, for example `3f9c21ab`.
3. From another phone (not in contacts), text `SENTINEL-PROBE 3f9c21ab`. It must land in the Junk folder: the filter read the App Group.
4. Toggle Sentinel Caller ID off and on, then call from +1 202 555 0100 (or check the label in the extension's entries): it shows "Sentinel probe 3f9c21ab".
5. Screen-record steps 2 to 4 into `docs/evidence/m1/`.

## V2. iOS: does a DNS proxy need a managed device?

**Answer.** Yes. Apple's deployment table for a DNS proxy provider on iOS: "app extension, iOS 11.0, supervised devices only"; "app extension, iOS 16.0, per-app on managed devices" (Apple Technical Note TN3134, developer.apple.com/documentation/technotes/tn3134-network-extension-provider-deployment). Consumer phones are not supervised.

**Result: blocked** as designed. Two alternatives work on consumer phones:

| Option | What it does | Limits |
|---|---|---|
| **A. DNS-only packet tunnel** (`NEPacketTunnelProvider`, allowed on consumer iOS 9 and later; "per-app mode requires managed device" only applies to per-app use) | The same design as Android's Link Guard VPN, which is built and tested (`DnsGuardService`): only DNS goes through it, each site name is checked on the phone, scam sites are answered "no such site" | Occupies the phone's single VPN slot, so it cannot run alongside a user's own VPN; apps using their own encrypted DNS are not seen |
| **B. Encrypted DNS settings** (`NEDNSSettingsManager`) | The phone sends DNS to a Sentinel resolver over DNS-over-HTTPS; the resolver refuses scam sites | The user must switch it on in Settings; every site name leaves the phone to our resolver, which weakens the privacy story |
| C. URL filter (`NEURLFilterManager`, iOS 26) | The system checks full addresses against an on-device Bloom filter and our private-information-retrieval server | Needs iOS 26, Apple registration and a PIR server; worth adding later |

**Recommendation:** option A for milestone 4, with the Safari extension (built) for full addresses in Safari.

## V3. iOS: Live Caller ID Lookup

**Answer, from Apple's documentation** (developer.apple.com/documentation/identitylookup/getting-up-to-date-calling-and-blocking-information-for-your-app and .../understanding-how-live-caller-id-lookup-preserves-privacy):

- When a call arrives, iOS itself asks the app's server about the number and shows the answer (a name or a block) on the incoming call screen and in Recents. This is the only way to get an automatic, ring-time result on iOS.
- Privacy: requests go through Apple's Oblivious HTTP relays, users are authenticated anonymously with Privacy Pass, and the number is hidden from the server with private information retrieval (PIR). This fits Sentinel's design.
- Requirements: "requires you to use Apple relay servers ... This requires endpoint validation from Apple." The server must run Apple's PIR protocol (`/config`, `/key`, `/queries` endpoints). Answers are cached per number.

**Result: works with limits.**

- **Can do:** label a call from a registry institution's published number ("Harbor Financial? Check in Sentinel"), and block or label numbers on the reported-scam list, automatically while the phone rings.
- **Cannot do:** the per-customer contact beacon check (CONFIRMED that this bank called *you*). The lookup carries only the number, and the per-customer secret K must never reach our server, so the server cannot answer for one customer. On iOS, CONFIRMED stays a Verify caller tap.
- **Depends on Apple:** endpoint approval, which is a request to Apple with no fixed timeline.

**Device procedure (after approval):** register the endpoint, run the PIR server with the reported-number list, enable the extension in Settings, call from a listed number, screen-record the label.

## V4. Android: call screening time limit with a beacon check

**Answer.** Android's documentation: "A CallScreeningService must respond to a call within 5 seconds." (developer.android.com/reference/android/telecom/CallScreeningService).

Sentinel never fetches anything while a phone rings. Beacons for enrolled institutions are downloaded every minute in the background (`BeaconFetcher`); at ring time the engine checks the caller against the registry, STIR/SHAKEN status and the beacon already in memory.

**Measured** (`CallScreeningTimingOnDeviceTest`, 400 calls after warm-up, with an enrolled institution so the beacon check runs): see the result line below, copied from the CI log.

> ring-time check on Google sdk_gphone64_x86_64 (x86_64, Android 14): 400 calls, **median 1.10 ms, 99th percentile 9.11 ms, worst 13.96 ms; limit 5000 ms**

(`docs/evidence/m1/android-emulator.log`, CI commit 762f233. All 21 on-device tests passed in that run, including the Link Guard VPN stopping a scam store for every app.)

**Result: works.** The check finishes far inside the limit. On an engine error the call rings (`SentinelCallScreeningService`), so a fault can never block an emergency call.

**Real phones** (Firebase Test Lab, physical devices, run 48805236482, `docs/evidence/m1/android-real-phones.log`; all on-device tests passed on each phone):

| Phone | Android | Median | 99th percentile | Worst | Limit |
|---|---|---|---|---|---|
| Google Pixel 9 | 16 | 0.45 ms | 0.84 ms | 1.19 ms | 5000 ms |
| Samsung Galaxy S24 | 14 | 1.04 ms | 1.79 ms | 5.72 ms | 5000 ms |
| Motorola moto g(30) (low-cost, 2021) | 12 | 5.48 ms | 9.31 ms | 11.50 ms | 5000 ms |

Even the slowest call on the cheapest phone used less than 0.25% of Android's limit.

## V5. Android: default SMS and dialer approval in Google Play

**Answer, from Google Play policy** (support.google.com/googleplay/android-developer/answer/10208820): "For apps requesting access to the SMS or Call Log permissions, the intended and permitted uses include default SMS handling, default Phone handling, or Assistant handling capability." "Apps must be actively registered as the default SMS, Phone, or Assistant handler before prompting users to accept any of SMS or Call Log permissions." Apps declare this on the Permissions Declaration Form; "Google Play will review your request and grant exceptions on a case-by-case basis."

**Result: works with limits.**

| Need | Path | Status |
|---|---|---|
| Screen calls | Call screening role (`ROLE_CALL_SCREENING`): no SMS or Call Log permission, so outside this policy | Built and tested |
| Read incoming texts | Only as the default SMS app. Our current `RECEIVE_SMS` receiver is for development and sideloaded pilots and must not be in the Play build unless Sentinel is the default SMS app | Default SMS app option is milestone 2 work, not yet built |
| Default dialer | Not needed: call screening covers calls | Dropped from scope |
| Without default SMS | Share-to-check, Link Guard and QR scanning still work; texts are checked only when shared | Built |

**Still needed:** submitting to Google Play is the only proof of approval (Play developer account). The declaration text is drafted in the scope confirmation (docs/M1-SCOPE-CONFIRMATION.md).

## E1. Erasure with read-back on Apple Silicon

**Result: works.** `docs/evidence/m1/apple-silicon-erasure.log`, from GitHub's `macos-26-arm64` machines (Apple Silicon), CI run 48676721548 at commit 10019e6:

- `erasure: arch "aarch64" locked true ("mmap 4194304 B; mlock ok ...")`: the 4 MB arena is locked in RAM.
- The worked example passes 62 of 62 checks, including "erasure verified before settling" for every item and "every receipt signed and verified, zero residue".
- Injected faults are refused: "SkipZero: refused, 99992 residue bytes found by read-back", "PartialZero: refused, 36512 residue bytes found by read-back". The read-back catches a failed erasure.
- The iOS engine tests also pass in the iOS Simulator on the same Apple Silicon machines (apple job).

## E2. Erasure on an ARM64 phone, and memory locking limits on phones

**Emulator result** (Android 14, x86_64, from CI): `locked_in_ram: true`, arena `mmap 57344 B; mlock ok`. Android lets an app lock only 64 KB, so the engine uses a 56 KB arena on phones (4 MB on computers). The engine and the worked example pass on the emulator (13 to 19 device tests per run).

**What the limit means:** an item too big for the arena is held and never checked outside locked memory (threat model T-17). The largest text that is still checked and erased with read-back, measured on the device:

> locked memory on sdk_gphone64_x86_64: mmap 57344 B; mlock ok; locked=true; **largest item checked: 4437 bytes** (a 4357-character text used 36928 of 57344 locked bytes, erased with read-back); a longer text is held and the gate stays usable

(CI run for commit dcea3ac, after the F-9 memory work; all 21 on-device tests passed. Before that work the limit was 1664 bytes.)

The first run of this test found that a 2 KB text overflowed the arena and switched protection off until the app restarted. That is now fixed (finding F-9): oversized items are held before inspection and the user is told.

Texts and call details are far smaller than this. Long emails do not run on Android in the current scope (the mail client is on desktop and iPhone).

**Real ARM64 phones** (Firebase Test Lab, run 48805236482, `docs/evidence/m1/android-real-phones.log`). On each phone the engine reported `arch: aarch64`, 32 vector registers of 128 bits cleared, memory locked in RAM, and the largest text checked and erased with read-back:

| Phone | Android | Locked arena | Largest item checked and erased with read-back |
|---|---|---|---|
| Google Pixel 9 | 16 | 56 KB (the 4 MB lock was refused, as on the emulator) | 4,437 bytes |
| Samsung Galaxy S24 | 14 | 4 MB | 349,184 bytes |
| Motorola moto g(30) | 12 | 4 MB | 349,184 bytes |

So the lock limit is set by the phone maker, not by Android itself: Samsung and Motorola let the app lock the full 4 MB, Google's own Pixel holds it to 64 KB. The engine picks the larger arena when the phone allows it and the smaller one otherwise, and in both cases every item is erased with read-back or held. All three report the same engine measurement (`28c518db...`), so the same code ran on each.

**Result: works with limits** (56 KB arena on Pixel phones and the emulator, so texts up to about 4.4 KB are checked there). **Still needed:** an iPhone, where Apple does not publish a lock limit; it must be measured (Apple Developer account pending).
