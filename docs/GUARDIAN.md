# Family Guardian (step S9)

A family member (the guardian) is told when a high-risk scam attempt reaches the person they look after, so they can call them. The guardian learns when it happened, how far it got and what Sentinel paused, and nothing else.

## What the guardian sees

Real output from the end-to-end test:

```
Paired. You will be told when a high-risk scam attempt reaches them.
At 08:24 UTC, a high-risk scam attempt across 1 channel reached the payment or code request stage. Consider calling them.
At 08:28 UTC, Sentinel paused them before opening a link during a high-risk scam attempt. Consider calling them.
Today: 2 checked, 0 warned, 2 stopped, 1 paused before acting.
```

(The apps show the time in the guardian's own time zone.)

An alert is built from a fixed record (`sentinel_core::guardian::AlertBody`): alert kind, sequence number, time rounded to the minute, risk level, furthest scam stage, the kind of action paused (open a link, call, pay, share a code), number of channels, and daily counts. The record has no text field, so message content, phone numbers, names, links and institution names cannot be put in an alert, and the guardian's device refuses any field it does not know. The worked example checks this (`sentinel demo`, checks W3 "guardian: ...").

## When an alert is sent

| Event | Alert |
|---|---|
| A linked chain of calls, texts or emails reaches the "ask" stage (money, a code, a payment) at high risk | High-risk attempt |
| The user is about to open a link, call a number, pay or share a code during a high-risk chain, and Sentinel holds it | Action paused |
| End of day, or "Send today's summary" | Counts only |

## Pairing

1. On the guardian's device: Family Guardian, "I look after someone", Create a pairing link. The link holds the guardian's public key and a mailbox id.
2. Give the link to the person in person (QR code in the mobile apps). They paste it under "Protect me".
3. Both screens show the same six-digit code. If the codes differ, someone substituted a key: stop and pair again.

## Security

- Each alert is signed by the protected device (P-256 ECDSA) and sealed to the guardian (P-256 ECDH, HMAC-SHA-256 key derivation, AES-256-GCM, a fresh key per alert). The guardian pins the device key from the first message; alerts signed by any other key, replayed or out of order are refused.
- Every sealed alert is padded to the same size, so the relay cannot tell a pairing, an alert and a summary apart.
- The relay (`crates/sentinel-relay-svc`) keeps sealed alerts in a mailbox named by a random id until the guardian collects them, then deletes them (at most 200 per mailbox, 14 days). The mailbox id is a hash of the guardian's read token: the protected device can post but not read, and the relay's own memory is not enough to read either. The relay has no accounts and stores no names or numbers.

## Running the relay

```
cargo run --release -p sentinel-relay-svc -- --listen 127.0.0.1:8788
```

| Route | Caller | |
|---|---|---|
| `POST /v1/guardian/{mailbox}` | protected device | one sealed alert (exactly the padded size, else 400) |
| `GET /v1/guardian` | guardian, `Authorization: Bearer <read token>` | collect and delete |
| `GET /healthz` | | `ok` |

## Tests

- `cargo test -p sentinel-core guardian`: pairing, same size for every alert, refusals (replay, tampering, another device, another guardian), unknown fields, bad links.
- `cargo test -p sentinel-relay-svc`: pair, run scam items through the engine, post to the relay, collect, open; relay refusals and limits.
- `sentinel-desktop --guardian-check <relay>`: the desktop app against a running relay over HTTP, playing both people (CI on Linux).

## Not built yet

| Item | Status |
|---|---|
| Zero-knowledge proofs of the daily counts (ROBZ proof engine) | Planned. Counts are signed by the device, not proven |
| Android and iOS screens, push notifications to the guardian | Planned. Engine and FFI (`GuardianSide`, `GuardianSender`) are ready |
| Private keys in the OS key store | The desktop build stores them in its data folder |
| Hosted relay, behind the oblivious relay so it also cannot see IP addresses; rate limits | Planned (hosting is billed at cost) |
| Several guardians, or one guardian for several people | One pairing per role per device in this build |

## Phones

Android (`Guardian.kt`, `GuardianCard.kt`) and iPhone (`SentinelService` in SentinelKit, the app's Family Guardian section) do both roles: the guardian shows a QR code and a `sentinel-guardian:` link, the protected person scans or pastes it and both screens show the same code. Alerts are sent after every check on the phone (texts, calls, shared links, opened links), queued on Android when offline, and go through the privacy relay when one is set. Tested on the Android emulator (`ServiceOnDeviceTest`) and in the Swift tests (`ServiceTests`), each against a real service behind a real oblivious relay.
