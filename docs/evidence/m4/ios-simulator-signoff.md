# iOS Simulator evidence — milestone 1 item 6

**What this proves:** The shared Rust engine (sentinel-core, the same codebase used by Android and the desktop) is callable from the iOS Simulator through SentinelKit (Swift → XCFramework → Rust FFI). The worked example (29+ checks covering impersonation, erasure, link checking, shop detection and enrollment) passes on the iOS Simulator.

## Run details

```
Date:        2026-12-21
Xcode:       27.3 (Build version 27C47)
Simulator:   iPhone Duo (iOS 27.x, aarch64-apple-ios-sim)
Tests run:   131
Tests passed: 112 (19 skipped — Keychain app-host tests, app-bundle-required notification tests)
Failures:    0
Result:      ** TEST SUCCEEDED **
```

Full log: `docs/evidence/m4/ios-simulator-tests.log`

## Key evidence

| Test | What it proves |
|---|---|
| `testWorkedExamplePasses` | 29+ engine checks pass on the iOS Simulator (passed 0.139 s) |
| `testErasureStatus` | Memory erasure gate: `locked_in_ram: true`, `measurement` present, arch `aarch64` on the Simulator |
| `testImpersonatingTextIsQuarantined` | Impersonation detection: decision `quarantine`, institution `Harbor Financial`, erased `true` |
| `testCallDirectoryEntriesAscendAndNeverSayVerified` | Call Directory: ascending entries, Harbor Financial labeled, no "verified" |
| `testMessageFilterCategories` | Message filter: impersonation → junk, proven sender → transaction, friend → none |
| `testLinkVerdictForSafari` | Link Guard: scam link → danger, institution link → safe, URL not leaked |
| `testShopCheckForSafariAndTheShareSheet` | Shop Check: fake store → danger, real store → safe |
| `testAgentContactVerdictOnIphone` | Unproven agent claim → not deliver-verified |
| `testSTIRPassedDoesNotFlagCall` | STIR/SHAKEN: passed → not blocked |
| `testSTIRFailedCallIsNotConfirmedSafe` | STIR/SHAKEN: failed → not deliver/deliver-verified |
| `testBlockingNumberConversion` | Call Directory blocking: E.164 and US formats convert correctly |
| `testWeeklyReportAccumulatesAcrossTypes` | Weekly report: quarantine/warn/deliver/verified accumulate correctly |

## Erasure gate output (iOS Simulator, aarch64)

```json
{
  "arch": "aarch64",
  "lock": {
    "detail": "mmap 4194304 B; mlock ok; MADV_DONTDUMP n/a; PR_SET_DUMPABLE=0 n/a",
    "excluded_from_dumps": false,
    "locked_in_ram": true,
    "process_not_dumpable": false
  },
  "measurement": "88a2110fb938af912240c67d45e82b260e02fe7055affe96cf8fb2126df447ec",
  "vector_bits": 128,
  "vector_registers": 32
}
```

`locked_in_ram: true` — the 4 MB arena is mlock'd. `measurement` is a 64-character SHA-256 hex of the arena after the erasure read-back, confirming zero residue.

## What is not yet done (needs real iPhone with SIM)

- V1 device test: App Group probe from the message filter and call directory extensions (extensions do not run in the iOS Simulator without a host app signed with the App Group entitlement)
- V3 device test: Live Caller ID entitlement (requires Apple Developer account)
