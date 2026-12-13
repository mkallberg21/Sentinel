# Energy and coverage work: summary

13 December 2026.

## Battery impact, before vs after (Android, three real phones)

- **Before:** the Android app fetched institution beacons every 60 seconds while its process was alive: 10 fetches in 10 idle minutes on every phone, using 313 to 383 ms of CPU.
- **After** (branch `energy-event-driven`, draft PR #2): **0 fetches and 161 to 203 ms of CPU** in the same 10 minutes (46% to 58% less). Fetches happen only when an event needs them.
- **In absolute terms both are small.** Projected to a whole day with the process kept alive, Android attributes under 0.05% of the battery to Sentinel before or after, far below the 1% budget. Two caveats: this is a projection from 10-minute measurements, and **the cellular radio cost of the old loop could not be measured** (Test Lab is Wi-Fi only, and the sample beacon address does not resolve).
- **Main-thread work per text or call check:** at most 1.8 ms of CPU at the 95th percentile on every phone, against a 100 ms budget. On the branch, these checks run off the main thread.
- **iOS:** not measured (no device or account). By inventory it does **no** background work: no background modes, and beacons are fetched only on Verify Caller.

Details: BASELINE.md. Budgets and their gates: BUDGETS.md.

## Delivered

| Item | Where | State |
|---|---|---|
| On-device energy test, Test Lab energy run | `EnergyOnDeviceTest.kt`, `firebase-test-lab.yml` (`energy_only`) | On `main` (`b9b6388`) |
| Event-driven beacons, checks off the main thread | Branch `energy-event-driven` | **Waiting for your decision** |
| CI energy gates (no fetch or network while idle; main-thread CPU under 100 ms; ring-time fetch within its deadline) | Branch: `ci.yml` emulator run with `energyGate=1` | CI passed on the branch (8 of 8 jobs). The gate was changed from wall time to CPU time after the emulator showed 71.5 ms wall vs 1.8 ms CPU |
| BASELINE, BUDGETS, COVERAGE_MATRIX, PLATFORM_COMPLIANCE, TELEMETRY (dashboard spec) | `docs/energy/` | On the branch |

## Coverage gaps remaining (COVERAGE_MATRIX.md)

The battery goal is met for what exists. The coverage goal is mostly unbuilt: **19 of 23 breach types are GAP** (3 Built, 1 Partial).
- **While the app is closed**, the phone covers only impersonation calls, texts and chats, and only on Android.
- **Device compromise** (root, jailbreak, emulator, hooking, tampering): no Play Integrity or App Attest.
- **No push channel**, so there are no server-triggered checks and no "Was this you?" for new devices or account changes.
- **No institution feed**, so nothing is detected for account takeover, SIM swap, payments, breach data or account-detail changes. These belong on the server, at zero phone cost, but nothing exists there yet.
- **Platform policy:** SMS access, call screening, notification access and VPN cannot go into a banking app's SDK. The SDK needs its own manifest without them, and an iOS privacy manifest (missing).

## Needs your decision

1. **Merge the event-driven branch?**
   - **For:** it removes the only polling loop, which your brief rules out. It halves idle CPU, and it moves checks off the main thread.
   - **Against:** the measured battery saving is tiny, and it reverses the M1 report's statement that nothing is fetched while a phone rings. On a slow network, a stale beacon may not arrive within 2.5 seconds, and that call then loses the "institution has no record of calling you" warning. The old loop also had stale beacons whenever Android had frozen the app, so this is not a clear loss, but it is a change to a security check.
   - **My recommendation:** merge, and add a ring-time test against a reachable beacon service on cellular to measure how often the deadline is missed.
2. **Build the push channel first** among the coverage gaps? It enables the most rows for the least battery, but it needs an institution's server integration and is outside the signed milestones.
3. **Strip SMS, call screening, notification access and VPN from the SDK** (keeping them in the standalone app)? This is my reading of Play and App Store policy.
4. **Guardian job:** keep 15 minutes while paired, or back off to 60 minutes on the guardian's phone after a quiet day?

## Not done, and why

- iOS measurement: no Apple account.
- Login, payment and app-open-5-minutes scenarios: there is no SDK, no host app, and no test for these yet.
- A full day and the cellular radio: Test Lab limits.
- Field telemetry: specified, not built.
- Deferring deferrable traffic to Wi-Fi (budget B7): not built yet; small change once approved.
