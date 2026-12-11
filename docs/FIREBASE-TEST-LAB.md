# Firebase Test Lab: Sentinel on real phones

`.github/workflows/firebase-test-lab.yml` runs the Android instrumented tests on real ARM64 phones in Firebase Test Lab, and (optionally, once an Apple Developer account exists) the SentinelKit tests on a real iPhone. The emulator job in `ci.yml` stays as it is; this adds the real-device evidence the milestones ask for:

| Evidence | Test | Milestone item |
|---|---|---|
| Locked memory and erasure with read-back on a phone's ARM64 CPU, per phone maker | `EngineOnDeviceTest.erasureStatusReportsTheDevice`, `CallScreeningTimingOnDeviceTest.lockedMemoryLimitOnThePhone` | M1 "ARM64 erasure test on a phone" (the emulator locks only 56 KB, finding F-9) |
| Ring-time check against Android's 5-second call screening limit | `CallScreeningTimingOnDeviceTest.ringTimeCheckIsFarInsideFiveSeconds` | M1 platform tests; M2 Android app |
| The app and engine run on real phones | all instrumented tests | M2 "Android app ... run on a real phone" |

## When it runs

Nightly at 07:30 UTC and by hand (Actions, firebase-test-lab, Run workflow). Never on pushes, pull requests or other branches: on the free plan only one three-phone run fits per day. Only one run at a time. Without the secrets below, the jobs are skipped with a warning, so the workflow is safe to merge before the account exists.

Each run builds the APKs the same way as the `android` job in `ci.yml` (engine for arm64-v8a and x86_64, Kotlin bindings, `assembleDebug assembleDebugAndroidTest`) and uploads them as the artifact `sentinel-test-lab-apks`.

## One-time setup

1. **Firebase project.** At console.firebase.google.com, create a project (or add Firebase to an existing Google Cloud project). Note the project ID.
2. **Plan.** Spark (free) is enough to start; see costs below. Blaze (pay as you go) is needed for more than the Spark daily allowance.
3. **APIs.** In the Google Cloud console for the project, enable the Cloud Testing API and the Cloud Tool Results API.
4. **Service account.** In IAM and Admin, Service Accounts, create one (for example `sentinel-ci-testlab`) and give it these roles:
   - Firebase Test Lab Admin
   - Storage Object Admin (to upload the two APKs to the results bucket and read the device logs back; Storage Object Viewer alone fails with "does not have storage.objects.create access")

   If the first run reports a permission error, the message names the missing permission; add the role that holds it. Then create a JSON key for the account and download it. Do not commit it.
5. **GitHub secrets** (repository Settings, Secrets and variables, Actions):

   | Secret | Required | Value |
   |---|---|---|
   | `GCP_SA_KEY` | yes | the whole service account JSON key |
   | `FIREBASE_PROJECT_ID` | yes | the project ID |
   | `TEST_RELAY_URL`, `TEST_OBLIVIOUS_URL` | no | https addresses of a test Sentinel service and oblivious relay. Without them `ServiceOnDeviceTest` skips itself, as it does anywhere without a service. They must be https: the debug build allows cleartext only to the emulator's host |
   | `APPLE_TEAM_ID` | for iOS only | Apple Developer team ID; the iOS job runs only when this is set |
   | `IOS_SIGNING_CERT_P12_BASE64`, `IOS_SIGNING_CERT_PASSWORD` | for iOS only | an Apple Development certificate exported as .p12, base64-encoded, and its password |
   | `IOS_PROVISIONING_PROFILE_BASE64` | for iOS only | a development provisioning profile for the test bundle, base64-encoded |

6. **Pick the phones.** Model IDs change as Google adds and retires devices, so they are not written into the workflow. List the physical ones with:

   ```
   gcloud firebase test android models list --filter=form=PHYSICAL --project YOUR_PROJECT_ID
   gcloud firebase test ios models list --filter=form=PHYSICAL --project YOUR_PROJECT_ID
   ```

   Choose three Android phones: a recent Pixel, a Samsung Galaxy, and an older phone on API 29 to 31 (the app's minSdk is 29). Then set repository **variables** (Settings, Secrets and variables, Actions, Variables):

   | Variable | Example format |
   |---|---|
   | `TEST_LAB_ANDROID_DEVICES` | `model=MODEL_ID,version=API_LEVEL; model=MODEL_ID,version=API_LEVEL; model=MODEL_ID,version=API_LEVEL` (separate with `;` or new lines) |
   | `TEST_LAB_IOS_DEVICE` | `model=MODEL_ID,version=IOS_VERSION` |

   Until these are set the jobs stop at their first step with an error that names the command above. A manual run can override them with the workflow's inputs.

## What a run produces

- The job log shows, per phone, every logcat line tagged `SentinelTest` or `SentinelTiming`.
- The artifact **`sentinel-device-evidence`** holds those lines per phone (`<device>-sentinel.txt`) and the full gcloud output (`testlab.log`, which links to the Test Lab console with videos and full logs). Full logcats are not kept in the artifact because they contain other apps' logs.
- The job fails if any test fails or Test Lab reports an error. Tests that skip themselves (`assumeTrue`, for example the service tests without a service, or the Link Guard test where the phone does not allow the VPN permission to be granted from the test shell) are not failures; check the evidence for which ran.

## Cost

Prices as Google publishes them at the time of writing; check firebase.google.com/pricing before relying on them.

| Plan | Physical devices | Notes |
|---|---|---|
| Spark (free) | 5 test runs per day | Each phone in a run counts as one test run, so one Sentinel run (3 phones) uses 3 of the 5. So the workflow runs nightly only (plus manual runs); a manual run on a day that also has the nightly run goes over. On Blaze, a push trigger can be added back |
| Blaze (pay as you go) | 30 free device-minutes per day, then about $5 per device-hour | A Sentinel run is roughly 5 to 10 minutes per phone, so most days stay inside the free minutes |

Budget alerts on a Google Cloud billing account send an email; they **do not cap spending**. The `--timeout 15m` per phone and the one-run-at-a-time rule are the only limits this workflow sets.

## What Test Lab cannot prove

These still need our own phones (milestone 1 sign-off item 1 and the milestone 2 and 4 device items):

- **Real incoming calls within the 5-second limit.** Test Lab phones do not receive calls; the timing test measures the same check the call screening service runs, not a live call from the network.
- **Receiving SMS.** No real texts arrive on Test Lab phones, so the SMS receiver is not exercised end to end.
- **The default SMS app and dialer roles.** Taking a role needs the user to accept a system dialog.
- **The iOS Message Filter, Call Directory and Safari extensions.** They have to be enabled by the user in Settings and are driven by the system, not by tests.
- **The VPN consent dialog.** The Link Guard test grants the permission from the test shell (`appops`) and skips itself where that is not allowed; the dialog a real user sees is not tested.

## Confidentiality

Each run uploads the debug app and test APK (and, for iOS, the test build) to Google's Test Lab devices and stores results, videos and logs in the project's Cloud Storage bucket. Test Lab resets devices between runs. The repository is confidential, so confirm this is acceptable before adding the secrets.

## iOS status

The `ios-devices` job is written but has not run: it needs the Apple Developer account and signing secrets above. It builds the SentinelKit package tests with `xcodebuild build-for-testing -sdk iphoneos`, zips the `.xctestrun` file with `Debug-iphoneos`, and runs `gcloud firebase test ios run` on one iPhone, using a throwaway keychain that is deleted at the end of the job. Expect to adjust the signing settings on its first run.

## Current setup (2026-12-11)

- Project `sentinel-339f7`; service account `github-test-lab` (Firebase Test Lab Admin, Storage Object Admin); secrets `FIREBASE_PROJECT_ID` and `GCP_SA_KEY` set.
- `TEST_LAB_ANDROID_DEVICES` = `model=tokay,version=36; model=e1q,version=34; model=caprip,version=31`: Google Pixel 9 (Android 16), Samsung Galaxy S24 (Android 14), Motorola moto g(30) (Android 12, the older phone). All three are physical ARM64 phones in the live Test Lab catalog read on that date; three makers, three Android versions.

## Results bucket

On the free Spark plan Test Lab writes to a default bucket owned by Google, which only accepts uploads from project editors, and even with the Editor role the service account was refused (403 on `storage.objects.create`). On the Blaze plan the project has its own bucket, `sentinel-339f7-test-lab` (US, uniform access, public access blocked, files deleted after 30 days), set in the repository variable `TEST_LAB_RESULTS_BUCKET`; the service account then needs only Firebase Test Lab Admin and Storage Object Admin, and the Editor role can be removed.
