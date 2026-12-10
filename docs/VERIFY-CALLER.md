# Verify caller

Someone calls saying they are from your bank. Verify caller asks the bank's own record whether it called you, without the bank learning anything about the call.

The user enters the number that called and, if the caller gave one, the name they used. The device fetches the newest contact beacon of each institution it is enrolled with and runs the same checks as a call screened at ring time (design steps S2 to S5). The call then joins the scam chain like any other contact, so a link or payment request that follows is judged with it, and a paired guardian is told when the outcome calls for it.

| Result | When | What the user sees |
|---|---|---|
| CONFIRMED | the institution's beacon says it contacted this user from that number, just now | "Harbor Financial confirms it called you." |
| NOT CONFIRMED | the beacon says it did not | "... has no record of calling you. This is likely a scam. Hang up and call ... on +1 800 555 0142." |
| NOT THEIR NUMBER | the institution lists its numbers and this is not one of them | "That is not a number ... uses. Hang up and call ..." |
| CANNOT CONFIRM | not enrolled with the institution, no beacon published, or the newest is too old | the reason, and the real number to call |
| UNKNOWN | the number and name match no institution Sentinel knows | advice to call the number on the card |

The headline is built only from the result, the registry name and the registry's customer number; nothing the caller said is shown back.

## Where

- Engine: `sentinel-core/src/verify.rs` (`Sentinel::verify_caller`, `CallerCheck`); FFI `SentinelEngine::verify_caller` returns the check and the outcome (for the guardian).
- Desktop: "Verify caller" card (`desktop/src/verify.rs`).
- Android: "Verify caller" card (`VerifyCallerCard.kt`). Calls Sentinel screens are also checked automatically at ring time.
- iPhone: "Verify caller" section (`SentinelService.verifyCaller`). iOS gives apps no access to incoming calls, so this is the only way to run the check there.

## Tests

- Worked example V1 to V6 (`sentinel demo`): spoofed real number NOT CONFIRMED with the real number offered and the call in the chain; real call CONFIRMED; a caller claiming Harbor from another number NOT CONFIRMED (enrolled) or NOT THEIR NUMBER (not enrolled); unknown number; not enrolled CANNOT CONFIRM with the reason.
- `sentinel-beacon-svc` service test: an institution service enrolls two customers and records a call to one; on the device the called customer gets CONFIRMED and the other NOT CONFIRMED from the same published beacon.
- FFI, desktop, Android (emulator) and Swift unit tests of the platform paths.

## Not built yet

- Picking the number from the phone's recent calls (Android needs the call log permission; iOS does not allow it).
- Beacon downloads through an oblivious gateway (see docs/OBLIVIOUS-RELAY.md); they are fetched directly today.
- Verification against a real institution's test environment (the milestone sign-off item) needs a pilot institution.
