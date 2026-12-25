# Android app

`android/` is a Kotlin app (Jetpack Compose) that calls the Rust engine through UniFFI bindings (`crates/sentinel-ffi`). Status is tracked in `docs/MILESTONE-STATUS.md`.

## Build

```
# once: JDK 17, Android SDK platform 35, NDK r27, cargo-ndk
scripts/setup-android-tools.sh                 # Windows, no admin; installs under %LOCALAPPDATA%\sentinel-tools
cargo install cargo-ndk
rustup target add aarch64-linux-android x86_64-linux-android

ANDROID_NDK_HOME=<ndk path> scripts/build-android.sh release   # Rust .so for arm64-v8a and x86_64, Kotlin bindings
cd android && ./gradlew assembleDebug                            # app/build/outputs/apk/debug/app-debug.apk
./gradlew connectedDebugAndroidTest                              # on a device or emulator
```

CI builds the APK (artifact `sentinel-debug-apk`) and runs the on-device tests on an x86_64 emulator. The emulator runs the x86-64 erasure code; the ARM64 code runs only on a real phone.

## What the app does in this build

| Feature | How | Limits |
|---|---|---|
| Call screening | `CallScreeningService` (role requested from the home screen): caller number, STIR/SHAKEN status (Android 11 and later: `VERIFICATION_STATUS_PASSED` is treated as level A, `VERIFICATION_STATUS_FAILED` is passed on as `stir_failed`, the carrier saying the caller ID was spoofed), contact beacon check. Block, silence, or ring with a notification | Android gives about 5 seconds; the engine takes milliseconds. On an engine error the call rings, with no notice, rather than risk blocking an emergency |
| Text warnings | `SMS_RECEIVED` receiver; notification on quarantine or warn | Cannot hide a text unless Sentinel is the default SMS app. **Google Play allows `RECEIVE_SMS` only for the default SMS app or an approved exception**, so this receiver is for development and sideloaded pilots; the Play build needs the default SMS role (milestone 2) |
| Share-to-check | `ACTION_SEND` for text and links from any app | Shared links are checked as "about to open" |
| Link Guard in every app | `DnsGuardService`, a local VPN that carries only DNS (switch on the home screen; Android asks once). Each site name looked up by any app is checked on the phone with the Shop Check and lookalike rules and the reported list; a scam site is answered "no such site" and a notification names it and why; every other lookup goes to the network's own DNS server unchanged | Apps using their own encrypted DNS, and sites reached by IP address, are not seen; only the site name is checked, not the page. Tested on the emulator in CI (`DnsGuardOnDeviceTest`) |
| QR scanner | "Scan a QR code": enrollment and guardian pairing links go to their screens; web links go through Link check first (fake parking and parcel QR codes), and open in the browser only if safe | Camera permission asked on first use |
| Check on the home screen | Paste a message or a link | |
| Enrollment | Opens `sentinel://enroll?v=2&...` links (QR code or deep link) signed by the institution and still current (FINDINGS F-19) and stores the pairwise secret; the link is kept sealed by a Keystore key (docs/SECRETS-AT-REST.md). Unenroll from the home screen removes both | |
| Contact beacon | Every minute, downloads the beacon of each enrolled institution and verifies it against the registry. With a service set, through it and the oblivious relay (`/v1/beacon/{id}`), so the institution never sees the phone | Without a service set, fetched directly (development) |
| Reported numbers | "Report this number as a scam" on Verify caller; texts and calls from numbers reported by enough independent users are flagged | Same threshold and sybil limits as scam stores (docs/SHOP-CHECK.md) |
| Reported senders | "Report a scam sender" card: a text short code or sender ID, or an email address (exact address, never a domain); texts and email from senders reported by enough independent users are flagged, never a proven sender | Same threshold and sybil limits (docs/SHOP-CHECK.md); on-device test `scamSenderReportThroughTheObliviousRelay` |
| Worked example on the device | "Run the worked example" runs all checks through the bindings | |
| History | Headline per item, held in memory only | No numbers, text or links are kept; nothing is backed up (`allowBackup=false`, data-extraction rules exclude everything) |

## Privacy notes

- The app builds the item JSON as late as possible and passes it straight to Rust. The Rust copy is zeroized after it is copied into locked memory. The Kotlin string itself is managed by the Android runtime and is not erased; that limit is recorded here rather than hidden.
- Notifications never quote the message: headline, reason and the institution's real number only.
- The registry is the fictional sample registry. Signed releases and the update channel (`/v1/registry`) are built (docs/REGISTRY-RELEASES.md); the production root key is not made yet.
