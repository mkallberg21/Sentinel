# Baseline: measured energy and resource use, before and after

13 December 2026. **Android only, measured on three real phones** in Firebase Test Lab. iOS: **not measured**. There is no Mac, no iPhone in Test Lab for this project, and no Apple Developer account, so Xcode Energy Organizer, Instruments and MetricKit cannot be run.

| | Before | After |
|---|---|---|
| Code | `main` at `b9b6388` (60-second beacon loop) | branch `energy-event-driven` (draft PR #2): no loop, event-driven fetches |
| Test Lab run | [49064036297](https://github.com/mkallberg21/Sentinel/actions/runs/49064036297) | [49064601157](https://github.com/mkallberg21/Sentinel/actions/runs/49064601157) |
| Result | 2 of 2 tests passed on each phone | 3 of 3 passed on each phone |

**Phones:** Google Pixel 9 (Android 16, high end), Samsung Galaxy S24 SM-S921U (Android 14, high end), Motorola moto g(30) (Android 12, low end). **No mid-range phone was run.**

**Test:** `android/app/src/androidTest/.../EnergyOnDeviceTest.kt`. Each number below is read on the phone and logged as a `SentinelEnergy` line; the raw lines are in each run's `sentinel-device-evidence` artifact.

## What this setup can and cannot show

- **Not "with vs without an SDK."** Sentinel is not an SDK yet and there is no host app, so the brief's host-app comparison cannot be run. Instead, before and after compare Sentinel with and without the 60-second loop.
- **Idle means "process alive, nothing on screen."** The test harness keeps the process running for 10 minutes. On a real phone, Android freezes or kills a cached app process, which would stop the old loop sooner. So the "before" cost is an upper bound for a process that stays alive.
- **No beacon was ever downloaded.** The sample institution's beacon address does not resolve, so each fetch is a failed DNS lookup, and Android bills that to its own network service, not to Sentinel ("0 bytes" below). A real beacon download, and above all **waking a cellular radio every minute, was not measured**: Test Lab phones are on Wi-Fi and charging (set to "unplugged" for the measurement).
- **Battery attribution is Android's own model** (batterystats power profile), and at this scale it is noisy. The "after" Pixel 9 was a different physical phone (capacity 4,467 vs 4,860 mAh) and shows more attributed battery despite half the CPU time and no fetches. **CPU time and fetch counts are the reliable signals.**

## Scenario 1: idle, process alive, nothing on screen (10 minutes)

| Phone | Fetch rounds (before → after) | Process CPU, ms (before → after) | App network bytes | Battery attributed, mAh (before → after) |
|---|---|---|---|---|
| Pixel 9 | 10 → **0** | 381 → **203** (−47%) | 0 → 0 | 0.00672 → 0.0143 (different phone; see above) |
| Galaxy S24 | 10 → **0** | 313 → **169** (−46%) | 0 → 0 | 0.00684 → 0.00431 (−37%) |
| moto g(30) | 10 → **0** | 383 → **161** (−58%) | 0 → 0 | 0.000331 → 0.000158 (−52%) |

The CPU that remains after the change (161 to 203 ms) is the process and test harness with no Sentinel work running: the fetch counter is 0.

**Per day (projection, not a measurement):** multiplying the 10-minute figures by 144 gives what a process kept alive all day would use. Before: 45 to 55 s of CPU and 0.001% to 0.025% of the battery. After: 23 to 29 s of CPU and 0.0005% to 0.046% (the Pixel figure is inflated by the noise above). **Both are far under the 1% budget (B1)**, with the caveat that the cellular radio cost of the old loop is not in these numbers.

## Scenario 2: events (text and call checks, Verify Caller)

| Phone | Text check on main thread, p95 wall ms (before → after) | Call check p95 wall ms | Verify Caller p95 ms | Memory, PSS MB (after) |
|---|---|---|---|---|
| Pixel 9 | 4.1 → 2.6 | 4.9 → 3.0 | 106.8 → 2.2 | 58.6 |
| Galaxy S24 | 5.5 → 3.7 | 2.1 → 2.4 | 62.6 → 30.2 | 63.2 |
| moto g(30) | 7.1 → 12.7 | 6.9 → 7.0 | 114.0 → 26.4 | 50.0 |

- 50 checks each. Main-thread **CPU** p95 was 1.1 to 1.8 ms on every phone in both runs. All are **far under the 100 ms budget (B3)**.
- On the branch, the app no longer runs these checks on the main thread at all (the test still times the engine there, to bound it).
- Verify Caller is faster after because a fresh-enough beacon is not fetched again within 2 minutes. That is a behaviour change, not an engine speed-up.
- CI emulator (branch, API 34 x86_64): text-check main-thread **wall** p95 71.5 ms with **CPU** p95 1.8 ms. The emulator is descheduled at times, so the CI gate checks CPU time.

## Scenario 3: fetch at ring time (after only)

| Phone | Time to finish the fetch attempt |
|---|---|
| Pixel 9 | 0 ms |
| Galaxy S24 | 2 ms |
| moto g(30) | 3 ms |

All three **failed immediately** (the sample address does not resolve), which proves only that a failure does not hold up the answer. **The 2.5-second deadline was not exercised by a slow network.** That needs a reachable beacon service on cellular (next step below).

## SDK size (release build, measured locally)

| ABI | Native library as built | Stripped | Compressed (gzip -9, a stand-in for download compression) |
|---|---|---|---|
| arm64-v8a | 4.43 MB | 3.11 MB | 1.43 MB |
| x86_64 | 4.79 MB | 3.65 MB | 1.51 MB |

The Kotlin side is not separable from the app until an SDK module exists.

## Scenarios the brief asked for that were not run

| Scenario | Why not | What is needed |
|---|---|---|
| Any iPhone | No Mac, device or Apple account | Apple Developer account; Test Lab iOS devices or a Mac with Instruments |
| App open for 5 minutes | Not in the test yet | Add a test that keeps `MainActivity` on screen |
| Login, payment | Sentinel has no login or payment flow; there is no host app | An SDK and a sample host app |
| One day of typical use | Test Lab caps a run at 45 minutes; the per-day figures above are projections | A field pilot with telemetry (TELEMETRY.md) or a lab phone with a power monitor |
| Mid-range Android, cellular radio | Not in the device set; Test Lab is Wi-Fi only | A phone on cellular with Battery Historian |
