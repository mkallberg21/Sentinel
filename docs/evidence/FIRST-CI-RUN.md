# First CI run after 1 January 2027

GitHub Actions is paused until 2027-01-01 (a scheduled job turns it back on at 00:05 Central).
iPhone code merged or written while it was paused has never been compiled. This is the list
of what that first run must show, and the evidence to collect from it. Nothing here counts
toward a milestone until the run passes; until then it is written, not compiled.

## What to collect

| Evidence | Where it comes from | Sign-off item it is for |
|---|---|---|
| iOS recording of the shared core: the scam-library text scam-sms-imp-01 blocked with Harbor Financial's real number, then the worked example on the device | `apple` job, step "Record the shared core called from the iOS app", artifact `m1-ios-core-recording` (`m1-ios-core.mp4`, `core-recording-ios.log`) | Milestone 1 item 6 (Android and desktop already recorded) |
| Verify caller against the K6-hosted test institution: the real call CONFIRMED, a spoofed call from the same number NOT CONFIRMED, the institution sees no phone or customer | `apple` job: `PilotInstitutionTests` in `swift test` (macOS, Apple Silicon) and in the iPhone Simulator; CI fails if it was skipped | Milestone 3 item 1 on iPhone code; milestone 4A (Verify caller) |
| iOS app, extensions and SentinelKit build and test in the Simulator | `apple` job, every step | Milestone 1 item 5 (CI on every change), milestone 4A |
| The iPhone screens of PR #103 (report a scam sender, support details) build | `apple` job on PR #103 | Milestone 5 (threshold intel), milestone 6 |
| The macOS desktop app builds with the screenshot reader, and `screentext::tests` reads the drawn text on macOS | `desktop` job (macOS) on PR #115 | Milestone 2 (share-to-check) |

## Steps

1. Confirm Actions is on: `gh api repos/mkallberg21/Sentinel/actions/permissions -q .enabled` is `true`.
2. Push an empty commit to a branch or re-run the latest main run, and read every job's log
   (`gh api repos/mkallberg21/Sentinel/actions/jobs/<id>/logs`). Report each job's result; read
   the Simulator test log for `skipped` lines, not only the summary.
3. Download the artifact (`gh run download <run> -n m1-ios-core-recording`), watch the video,
   and check each transcript line against what is on screen.
4. Copy the video and transcript into `docs/evidence/m1/` (`m1-ios-core.mp4`, the iOS part of
   `core-recordings.log`) and the pilot lines into `docs/evidence/m3/ios-pilot-signoff.log`,
   then re-score the items in `docs/MILESTONE-STATUS.md` in the same pull request.
5. Fix what fails on a branch, one pull request per fix. Expect some: none of this has run yet.

## Known risks (VERIFY on the first run)

- The UI test target (`SentinelUITests` in `apple/App/project.yml`) is new. Declaring shared
  schemes stops xcodebuild creating one per target, so `Sentinel` is now declared too; the
  unsigned app build and the TestFlight workflow use it.
- The recording step runs the UI test with `CODE_SIGNING_ALLOWED=NO` in the Simulator. If the
  test runner will not start unsigned, use ad-hoc signing (`CODE_SIGN_IDENTITY=-`).
- The Simulator reaches the test institution on 127.0.0.1 over plain HTTP; App Transport
  Security is expected to allow IP addresses, but this has not been checked on this runner.
- What a Simulator run proves: the iOS code and the shared core work together. It is not a
  run on an iPhone (milestone 4B).
