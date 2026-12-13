# Energy and resource budgets

13 December 2026. Each budget names how it is measured and where it is enforced. Some figures are marked **"set from measurement"**: they get a number only once BASELINE.md has one, because an invented limit would be a guess. The brief's starting targets are kept unless a measurement shows they are wrong.

| # | Budget | Limit | Measured by | Enforced where | Status |
|---|---|---|---|---|---|
| B1 | Battery attributable to Sentinel, typical day | **Under 1%** of daily battery | batterystats attribution on real phones (Test Lab, phone set to unplugged) per scenario, combined over a stated day of use; field: Android vitals and MetricKit (TELEMETRY.md) | Nightly real-phone run (report); field dashboard (alert) | Android: measured per scenario (BASELINE.md). iOS: **not measured** (no device or account) |
| B2 | Battery while the host app is not in use | **About 0%**: no Sentinel work without an event | Idle test: beacon fetch rounds and app network bytes over 10 minutes (real phones) and 2 minutes (CI emulator) | **CI gate** (`EnergyOnDeviceTest.idleWithNothingOnScreen`, `energyGate=1`): 0 fetch rounds, under 1 KB of network | Gate on branch `energy-event-driven`. Fails on `main` (the 60-second loop) |
| B3 | Main-thread time per event | **Under 100 ms** (95th percentile) | `EnergyOnDeviceTest.eventsAndMemory`: text and call checks run on the main thread, 50 times each | **CI gate** (emulator) and nightly real phones | Gate on branch. On the branch the checks are no longer on the main thread at all; the gate still bounds the engine time |
| B4 | Heavy crypto off the main thread; hardware-backed keys | No signing, proof or key derivation on the main thread; StrongBox or Secure Enclave keys where available | Code review plus B3 | Review checklist | **GAP**: receipts are signed with a software key (review SR-02); `SecureStore` uses the Android Keystore without requesting StrongBox; guardian proofs (290 ms on desktop) run on background threads |
| B5 | Background wake-ups | Only OS-scheduled, batched jobs. None without a feature that needs them | Manifest and code inventory (PLATFORM_COMPLIANCE.md); `dumpsys jobscheduler` | Review; idle gate (B2) | One job: Family Guardian, 15 minutes, only while paired |
| B6 | Ring-time network | One beacon fetch per call at most, only if the last one is over 2 minutes old; **2.5-second deadline** so the answer stays within Android's 5 seconds | `EnergyOnDeviceTest.beaconsAreFetchedOnlyWhenAnEventNeedsThem` (asserts the deadline) | CI gate (always asserted) | Branch |
| B7 | Network batching and Wi-Fi deferral | Deferrable traffic (weekly report, shop list refresh) waits for unmetered network; security-critical traffic (beacons at ring time, Verify Caller, guardian alerts) uses any network | Code review | Review | **GAP**: the weekly report and shop list are sent at once on any network. Fix: JobScheduler with `NETWORK_TYPE_UNMETERED` and a 24-hour deadline |
| B8 | Memory | Set from measurement: measured PSS per device plus 20% | `eventsAndMemory` (`total_pss`, native and Java heap) | Nightly real-phone run | Set from measurement in BASELINE.md |
| B9 | SDK size | Set from measurement: stripped release native library per ABI, plus compressed size | Release build, `llvm-strip`, gzip (BASELINE.md) | CI size check (to add once the SDK module exists) | Set from measurement in BASELINE.md |
| B10 | Battery Saver, Low Power Mode, Data Saver | Never drop a security-critical check. Defer anything else | Code review; the OS already defers JobScheduler work in Battery Saver | Review | Event checks run regardless (they are not scheduled work). Deferrable traffic: GAP (B7) |

## Risk-adaptive cadence (proposal)

There is no polling to adapt. The cadence is the cadence of events, plus:

| Customer state | Extra on-device work |
|---|---|
| Low risk (default) | None |
| After a server-side alert (new device, account change, suspected scam call) | Push-triggered check: refresh beacons, attestation, ask the customer. **Needs push (GAP)** |
| High-risk session (payment, payee change) | Attestation and payment-time signals at the event (coverage rows 4 to 7, 13 to 17). **GAP** |
| Guardian paired | The existing 15-minute OS job; proposal: 60 minutes on the guardian's phone when nothing was received in a day (decision) |

## Changing a budget

Only with a measurement. Write the new measurement into BASELINE.md, change the number here in the same commit, and say in the commit message what the evidence is.
