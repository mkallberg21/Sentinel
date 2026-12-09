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
| Call screening | `CallScreeningService` (role requested from the home screen): caller number, STIR/SHAKEN status (`VERIFICATION_STATUS_PASSED` is treated as level A), contact beacon check. Block, silence, or ring with a notification | Android gives about 5 seconds; the engine takes milliseconds. On an engine error the call rings, with no notice, rather than risk blocking an emergency |
| Text warnings | `SMS_RECEIVED` receiver; notification on quarantine or warn | Cannot hide a text unless Sentinel is the default SMS app. **Google Play allows `RECEIVE_SMS` only for the default SMS app or an approved exception**, so this receiver is for development and sideloaded pilots; the Play build needs the default SMS role (milestone 2) |
| Share-to-check | `ACTION_SEND` for text and links from any app | Shared links are checked as "about to open"; there is no automatic link interception yet (local VPN is milestone 2) |
| Check on the home screen | Paste a message or a link | |
| Enrollment | Opens `sentinel://enroll?v=1&i=...&k=...` links (QR code or deep link from the institution) and stores the pairwise secret in the engine | Kept in memory only: lost on restart until it is stored in the Android Keystore (milestone 3) |
| Contact beacon | Every minute, downloads the beacon of each enrolled institution and verifies it against the registry | **Fetched directly, not through the oblivious relay**, so the institution sees the phone's IP address. Development only |
| Worked example on the device | "Run the worked example" runs all checks through the bindings | |
| History | Headline per item, held in memory only | No numbers, text or links are kept; nothing is backed up (`allowBackup=false`, data-extraction rules exclude everything) |

## Privacy notes

- The app builds the item JSON as late as possible and passes it straight to Rust. The Rust copy is zeroized after it is copied into locked memory. The Kotlin string itself is managed by the Android runtime and is not erased; that limit is recorded here rather than hidden.
- Notifications never quote the message: headline, reason and the institution's real number only.
- The registry is the fictional sample registry. The signed production registry, pinned root and update channel are milestone 2 work.
