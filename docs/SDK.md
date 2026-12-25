# Sentinel SDK for institutions' own apps

Status: Android library module `android/sentinel-sdk` built from the same shared core and generated bindings as the Sentinel app (`scripts/build-android.sh` copies them in), with a small Kotlin API (`SentinelSdk`, `CallerVerification`). Compiled and linted by the local Android build; not yet run on a phone or emulator. Not built yet: the iPhone Swift package, a sample banking app, the developer portal, size and battery measurements, and moving the Sentinel app itself onto the SDK (it still builds the core in directly).

## What it gives an institution's app

| Method | What it does | Network |
|---|---|---|
| `SentinelSdk.start(context, Config)` | Starts the engine on the registry release the host app bundles, resuming saved rollback and replay state | None |
| `check(itemJson)` | Checks a message, email or call the host app shows; returns decision, tier, institution and safe route | None |
| `checkLink(url)` | Link Guard: holds or warns about a link that continues a scam seen on the phone | None |
| `enroll(uri)` | Enrolls the member with the institution from its enrollment link | None |
| `checkSafeCode(code)` | Two-way safe code (docs/SAFE-CODE.md) | None |
| `panicRoutes()` | Hang up and call the verified number | None |
| `updateRegistry(json)` | A newer signed release; older ones are refused | None (the host fetches it) |
| `callerVerification.register()` | Registers the device key for caller verification (docs/CALLER-VERIFICATION.md) | One request |
| `callerVerification.answer(activity, code, decision, done)` | Answers the code an agent read out, after the biometric or PIN for "approve" | One request |

The host app shows every result in its own design; the wording rules of the Sentinel app (never quote content, numbers, names or links in a notification) apply to it too and belong in the integration agreement.

## Permissions and privacy

| Declared by the SDK | Why |
|---|---|
| `INTERNET` | Caller verification requests; the host's own registry and beacon downloads |
| `USE_BIOMETRIC` | The member unlocks the caller-verification key |

The SDK declares nothing else: it reads no texts, call logs, notifications or other apps. Everything it checks is passed in by the host app, checked inside the erasure gate and not stored. What leaves the phone: the caller-verification key registration and answers (a per-minute tag, a public key, the code and the decision, signed), to the institution, through the Sentinel service when `Config.service` is set. Nothing runs in the background: no services, timers, wake locks or open sockets.

## Integration (Android)

1. `scripts/build-android.sh release`, then `./gradlew :sentinel-sdk:assembleRelease` gives `android/sentinel-sdk/build/outputs/aar/sentinel-sdk-release.aar`.
2. Add the AAR and JNA (`net.java.dev.jna:jna:5.15.0@aar`) to the host app.
3. `val sentinel = SentinelSdk.start(context, SentinelSdk.Config(institution = "harbor-financial", rootJson = ..., registryJson = ...))`.
4. After the member enrolls, call `sentinel.callerVerification.register()` off the main thread.

## Measurements

Not measured yet. Size will be reported per ABI as built, stripped and gzip of the release library and the AAR; battery and CPU per scenario on real phones with the existing energy test in Test Lab. No figure will be published before it is measured.

## Ask before sending money (change order 13)

Before the institution's app sends a payment, it asks Sentinel on the phone: is there a reason for caution? The answer is a yes or no plus signal names from a fixed list, and nothing else: no message, number, name, time or payee leaves the check.

| Signal | Meaning | Source |
|---|---|---|
| `payee-flagged` | the payee appeared in a recent message or call Sentinel warned about or held, or itself poses as an institution (a lookalike link) | the SDK's own engine on this phone |
| `call-in-progress` | the member is on a call right now | the platform's yes or no (Android audio mode, iPhone CallKit) |
| `remote-control-active` | a remote-access or screen-sharing tool is in control during the call | the device safety scan (Android: when the host app passes a snapshot; iPhone: screen shared or recorded) |

```kotlin
val answer = JSONObject(sdk.transferCheck(payee))   // {"caution": true, "signals": ["call-in-progress"]}
if (answer.getBoolean("caution")) showPauseScreen() // the institution decides what to do
```

```swift
let answer = try TransferCheck.ask(engine: engine, payee: payee)
if answer["caution"] as? Bool == true { showPauseScreen() }
```

What the institution does with a caution is its own decision (a pause screen, a call from the fraud team, a hold). Sentinel never blocks the payment itself and never tells the institution why beyond the signal names. Tested in `transfer_check_answers_yes_or_no_with_fixed_signals` (the whole answer is compared byte for byte, so nothing else can be in it) and `TransferCheckTests` on iPhone.

Sample banking app: `android/sample-bank` (Gradle module `:sample-bank`) shows the check in a pretend transfer screen with the bank's own pause screen; it runs on the fictional sample registry through `SentinelSdk.sample(context)`, which is for development only. Not built yet: the iPhone sample, and a pilot institution's own app (change order 13 sign-off).
