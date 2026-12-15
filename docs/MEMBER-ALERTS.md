# Member alerts: "Is this really you?" and "I think I've been scammed"

Status: built in the shared core, the institution service, the Sentinel service (forwarding), the Python and JavaScript clients, the Android app and the desktop app; tested on this PC (see Tests). The iPhone screens are not built. Nothing here has run against a real institution's fraud team.

## What it does

Two buttons put the member in touch with their own institution's fraud team at the moment it matters:

| Button | Where | What the fraud team receives |
|---|---|---|
| "Ask Harbor Financial's fraud team: is this really you?" | Safe code card, during a call | Member `m-1234` asked at 14:02 whether a call claiming to be Harbor was real |
| "I think I've been scammed: tell Harbor Financial" | Panic help | Member `m-1234` at 14:05 thinks they have been scammed |

The fraud desk reads the alerts from `GET /v1/alerts` (API key with the `alerts` scope), with the institution's own member reference, and acts in its own systems: call the member back on the number it has on file, watch or hold payments, freeze cards. Sentinel does none of those itself.

The person's Family Guardians are told too (caregiver mode, docs/GUARDIAN.md), with only the kind and the minute, never which institution, whether or not the fraud team was reached.

The member is always told to hang up and call the verified number from the signed registry, whether or not the alert got through:

- sent: "Harbor Financial's fraud team has been told you asked. Hang up and call +1 800 555 0142; do not stay on the line."
- not sent: "Sentinel could not reach Harbor Financial's fraud team. Call +1 800 555 0142."

## Privacy

An alert carries the kind, the institution and the minute, and nothing else: no message, number, name or member reference. The member is identified only by a tag that changes every minute:

`tag = HMAC(K, "sentinel-ask-id/v1", institution, minute)`, first 16 bytes, where `K` is the member's enrollment secret.

| Who | Sees |
|---|---|
| The institution | Which member sent which kind of alert, and when. It already knows its members |
| The Sentinel service (K6 Labs) | That an alert for Harbor Financial passed through, with a tag it cannot link to a member or to any other alert |
| The oblivious relay | That this phone sent something to the Sentinel service, but not what or to whom |

The phone sends one request, only when the member taps. Nothing runs in the background (energy brief).

## How the institution checks an alert

`proof = HMAC(K, "sentinel-ask/v1", institution, minute, kind, nonce)`, with a random 16-byte nonce.

1. The service builds an index of every enrolled member's tag for the current minute and the one either side, once a minute when an alert arrives (three HMACs per member; about 300,000 for 100,000 members, well under a second on one core: **modeled**, not measured). Enrolling or unenrolling rebuilds it at the next alert.
2. It finds the member by the tag and checks the proof in constant time. Alerts more than a minute from the institution's clock are refused.
3. The same nonce is accepted once (a retry is answered 200, with no second alert).
4. Code: `crates/sentinel-core/src/ask.rs`, `crates/sentinel-beacon-svc/src/alerts.rs`.

## Breach containment

An alert can never make a phone show CONFIRMED or change what Sentinel says about a call. The worst a forged or stolen-secret alert can do is bother the fraud team:

- at most 5 alerts per member per hour (then 429 and an `alert_limit` security event);
- an alert proved by no enrolled member is refused (403, `alert_unproved` event); after 600 of those in a minute, every alert is refused for the rest of the minute (`alert_flood` event);
- security events carry no member reference; accepted alerts go to the audit log with the member as a keyed hash;
- alerts are still accepted while the beacon is paused and still forwarded during an emergency stop, because members reaching their institution matter most then.

## Running it

| Who | Setting |
|---|---|
| Institution service | `--alerts-file alerts.jsonl` (or `alerts_file` per tenant) keeps alerts across restarts; it holds member references, so it is the institution's data on its own host. A system with the `alerts` scope reads the feed |
| Sentinel service | Nothing new: alerts go to the institution's service next to the beacon address it already knows (`.../v1/beacon` becomes `.../v1/ask`) |
| Fraud desk | `Client(base, key).alerts(after)` in Python, `alerts(after)` in JavaScript |

## Tests

| Test | What it shows |
|---|---|
| `ask.rs` unit tests | An alert verifies only with its key, institution, kind and minute; tags change every minute; no secret in the alert |
| `crates/sentinel-beacon-svc/tests/alerts.rs` | End to end from the service's own enrollment link: the fraud desk sees the member and the kind; a retry is one alert; the feed continues with `after`; only the `alerts` scope reads it; a stranger's, changed or old alert is refused; 5 an hour; security log has no member reference; an unenrolled member cannot send; alerts survive a restart |
| `crates/sentinel-relay-svc/tests/ask_forward.rs` | The Sentinel service forwards alerts unchanged, passes the institution's answer back, refuses junk and oversized bodies, adds no client address |
| `crates/sentinel-beacon-svc/tests/openapi.rs` | `POST /v1/ask` and `GET /v1/alerts` match the contract (OpenAPI 1.5.0) |
| `scripts/test-institution-clients.py` | The Python and JavaScript clients read the feed from the real service binary |
| Android `SafeCodeOnDeviceTest`, desktop `verify.rs` test | The alert carries no secret; every message gives the verified number |

## Not built yet

| Item | What closes it |
|---|---|
| iPhone buttons | Swift over the same FFI calls; verifiable only on CI, which is paused until 1 January 2027 |
| Pushing alerts into the institution's case system (instead of the desk reading the feed) | A connector per case or CRM product, tested against a real one |
| One-tap card freeze and the guided recovery checklist | The institution's card-control API (often from its card processor) |
| Use with a real fraud team | A pilot |
