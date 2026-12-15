# Two-way safe code and panic help

Status: built in the shared core, the institution service, the Android app and the desktop app; tested on this PC (see Tests). The iPhone screens are not built yet. Nothing here has been used on a real call with a real institution.

## What it is for

A scammer can show a credit union's real number on the member's phone, and every reputation check passes it. The contact beacon already answers "did the credit union call me in the last few minutes?". The safe code answers the question members actually ask the person on the line: **"Are you really from my credit union?"**

1. The agent's screen (or the institution's CRM) asks the institution's Sentinel service for the member's code: `POST /v1/safe-code {"customer_ref": "..."}`.
2. The agent reads the six digits out.
3. The member opens Sentinel, picks the credit union and types what they heard. The phone says **"The code matches: this is someone at Harbor Financial"** or **"That code is not from Harbor Financial. Hang up and call +1 800 555 0142."**

The phone never shows a code of its own, so there is nothing a scammer can ask the member to read out. The code only travels from the institution to the member.

**Panic help** is one large button at the top of the app: "On a call you are not sure about?". It tells the member to hang up and lists the verified number of each institution from the signed registry, the member's own institutions first. On Android, tapping a number opens the dialer with it filled in; Sentinel places no call and needs no phone permission for this.

## How the code is made

Member and institution already share a 32-byte secret `K` from enrollment (the beacon's key), so nothing new is set up and nothing is sent to the phone.

`code = HMAC-SHA256(K, "sentinel-safe-code/v1" || institution id || step)`, first 8 bytes as a number, modulo 1,000,000, written as 6 digits. `step` is Unix time divided by 30.

The phone accepts the codes of the current step, the two before it (time to read the code out) and the one after (phone clock behind), about 90 seconds in all, and compares all four in constant time. Code: `crates/sentinel-core/src/safecode.rs`.

| Property | Value |
|---|---|
| Chance a guessed code matches | 4 in 1,000,000 |
| Code useful for | about 90 seconds, one member, one institution |
| New secrets or keys to manage | none |
| Network use on the phone | none for the check itself; the app refreshes beacons first so a stop notice is seen |

## Breach containment

Issuing a code makes a member's phone say the caller is really at the institution, so it follows the rules in docs/BREACH-CONTAINMENT.md:

- `POST /v1/safe-code` needs a key with the new `safe_code` scope (an agent desktop gets only that scope).
- Each code counts against the member's contact limit (20 an hour by default, shared with recorded contacts); a refusal is a `member_limit` security event with route `safe_code` and no member reference. A spike pauses the service.
- While the service is paused (kill switch, spike or pause file) it answers 503 and issues no codes.
- Every call is in the hash-chained audit log, with the member as a keyed hash.
- **Emergency stop.** When a stop notice for the institution reaches a phone, the phone records a tag of the enrollment secret it holds (`HMAC(K, label)`, not the secret) and from then on answers "Sentinel cannot confirm Harbor Financial right now. Hang up and call ..." for codes made from that secret, across restarts. This stays true after the institution recovers and lists a new key, because the member secrets may have been copied; the member enrolls again to get a new secret, and codes work again.

Wording after a stop stays neutral ("cannot confirm"): telling members about a breach is the institution's decision.

## Limits, stated plainly

- **Relay by a scammer.** A scammer who calls the institution posing as the member, at the same moment as calling the member, could get a real agent to read the member's code and relay it. The service cannot tell. The institution's procedure must give codes only on calls it placed, or after the member has passed its own authentication. This is in the API contract.
- **Stolen member secrets.** Anyone with a copy of the institution's member secrets can make codes until the emergency stop reaches the phones (about a minute after it is posted for Android and desktop, at the next check on iPhone once built). Encrypted storage of member secrets in the institution's database is not built (docs/BREACH-CONTAINMENT.md section 5).
- **Offline phone.** The check works offline, but a phone that cannot fetch beacons also cannot receive a stop notice.
- **Members must enroll.** A member who never enrolled with the institution has no code to check; the app says so and gives the verified number.

## Tests

| Test | What it shows |
|---|---|
| `safecode.rs` unit tests | Codes match for 90 seconds and not after; skew of one step; spaces and dashes; another member's or institution's code never matches; junk input; codes look uniform |
| Worked example `SC1`, `SC2` | Harbor's agent's code matches; a made-up code, another member's code and a 90-second-old code do not; control: a device not enrolled has nothing to check; panic help lists Harbor's verified number first. Also runs on Android devices (`EngineOnDeviceTest`) |
| `crates/sentinel-core/tests/safe_code.rs` | Through the engine; after an emergency stop a correct code is refused, across a restart and after the registry lists a new key; re-enrolling works; saved state holds no secret |
| `crates/sentinel-beacon-svc/tests/safe_code.rs` | End to end: enrollment link from the service, code from the service, match on the phone; 403 without the scope, 404 for unknown members; per-member limit; kill switch stops codes; resumed only on the host; audit and security logs hold no member reference |
| `crates/sentinel-beacon-svc/tests/openapi.rs` | `POST /v1/safe-code` matches the contract (OpenAPI 1.4.0) |
| `scripts/test-institution-clients.py` | The Python and JavaScript clients get a code against the real service binary |
| Android `SafeCodeOnDeviceTest`, desktop `verify.rs` test | The app layers answer and never return a code |

## Not built yet

| Item | What closes it |
|---|---|
| iPhone screens (safe code and panic help) | Swift screens over the same FFI calls; verified only on CI, which is paused until 1 January 2027 |
| "Is this really you?" button that reaches the fraud team | A route from the phone through the Sentinel service to the institution, sending a tag derived from `K` so the institution knows which member asked |
| Agent desktop screen | The institution's CRM calls `POST /v1/safe-code` (Python and JavaScript clients included); a ready-made widget for specific CRMs is not built |
| Use on a real call with a real institution | A pilot |
