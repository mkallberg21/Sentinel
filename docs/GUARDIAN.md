# Family Guardian (step S9)

A family member (the guardian) is told when a high-risk scam attempt reaches the person they look after, so they can call them. The guardian learns when it happened, how far it got and what Sentinel paused, and nothing else.

## What the guardian sees

Real output from the end-to-end test (`sentinel-desktop --guardian-check`, 13 December 2026: one scam text stopped, one link paused, then the daily summary, whose proof the guardian's device checked before showing it):

```
Paired. You will be told when a high-risk scam attempt reaches them.
At 02:07 UTC, a high-risk scam attempt across 1 channel reached the payment or code request stage. Consider calling them.
At 02:07 UTC, Sentinel paused them before opening a link during a high-risk scam attempt. Consider calling them.
Today: Sentinel stopped or paused 1 to 4 scam attempts.
```

(The apps show the time in the guardian's own time zone.)

An alert is built from a fixed record (`sentinel_core::guardian::AlertBody`): alert kind, sequence number, time rounded to the minute, risk level, furthest scam stage, the kind of action paused (open a link, call, pay, share a code), number of channels, and, in a daily summary, a band of scam attempts stopped or paused (none, 1 to 4, 5 to 19, 20 or more). The record has no text field, so message content, phone numbers, names, links and institution names cannot be put in an alert, and the guardian's device refuses any field it does not know. The worked example checks this (`sentinel demo`, checks W3 "guardian: ...").

## When an alert is sent

| Event | Alert |
|---|---|
| A linked chain of calls, texts or emails reaches the "ask" stage (money, a code, a payment) at high risk | High-risk attempt |
| The user is about to open a link, call a number, pay or share a code during a high-risk chain, and Sentinel holds it | Action paused |
| End of day, or "Send today's summary" | A proven band only, never exact counts |
| The person taps "is this really you?" or "I think I've been scammed" to reach their institution's fraud team (docs/MEMBER-ALERTS.md) | Caregiver mode: "they asked the fraud team at their bank or credit union whether a caller was really from it" or "they told the fraud team ... they think they have been scammed. Call them now." Which institution is not said. Sent whether or not the fraud team could be reached |

## Household (Android)

A caregiver looks after up to 5 people (for example both parents), each paired with their own link and QR code, and gives each a name that stays on the caregiver's phone; alerts read "Mom: At 14:02 ...". A person can have up to 3 guardians (for example two adult children), and every alert goes to each of them. Each person and each guardian can be stopped on their own. A single pairing saved by an earlier build becomes the first entry. Tested on the Android emulator (`ServiceOnDeviceTest.aHouseholdCaregiverHearsFromEachPersonByName`, against a real service behind a real oblivious relay); not yet run, because Actions (and so the emulator job) is paused until 1 January 2027.

The limits of 5 and 3 match the Household plan in the pricing strategy; nothing is locked behind payment yet (docs/BILLING.md, Decisions).

A guardian app from an earlier build cannot read the two caregiver-mode alert kinds and shows "An alert was refused." until it is updated; it never shows anything wrong.

## Daily summaries: a proven band, not counts

The protected device keeps its exact counts. A summary carries only the band, plus a zero-knowledge proof (`sentinel-zk`, the Project ROBZ proof engine: Pedersen commitments on Ristretto255 and Bulletproofs range proofs) of this statement: there are two whole numbers, stopped and paused, each below 65,536, whose sum lies in the band. The guardian's device checks the proof before showing the summary and refuses it otherwise. The proof is bound to the mailbox, the alert's sequence number and minute, and its digest is inside the device's signature, so it cannot be moved to another alert or another guardian.

What the proof shows and what it does not:

- It shows that the band is consistent with counts the device committed to, while the guardian learns only the band (checked, warned and exact stopped and paused counts are not sent).
- It does not show that the counts are true. The protected device does the counting; a device running modified code could commit to false counts. The signature ties the summary to the paired device; nothing ties it to what really happened on the phone.

Measured (`cargo test -p sentinel-core --lib guardian -- --nocapture`, this PC, optimised build of the proof code): the largest alert is 3,355 of the 4,096 padded bytes; one proof took about 0.3 s to make and 0.16 s to check while the other tests ran alongside. Phone timings are not measured yet.

Tests (`guardian.rs`): every band boundary including counts above the proof's range; a summary relabelled with a band its counts do not fit is refused; a proof moved to a later alert is refused; a summary without a proof, or a proof on any other alert, is refused; the opened alert has no checked, warned or count fields.

## Pairing

1. On the guardian's device: Family Guardian, "I look after someone", Create a pairing link. The link holds the guardian's public key and a mailbox id.
2. Give the link to the person in person (QR code in the mobile apps). They paste it under "Protect me".
3. Both screens show the same six-digit code. If the codes differ, someone substituted a key: stop and pair again.

## Security

- Each alert is signed by the protected device (P-256 ECDSA) and sealed to the guardian (P-256 ECDH, HMAC-SHA-256 key derivation, AES-256-GCM, a fresh key per alert). The guardian pins the device key from the first message; alerts signed by any other key, replayed or out of order are refused.
- Every sealed alert is padded to the same size (4,096 bytes, alert format 2), so the relay cannot tell a pairing, an alert and a summary apart.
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
- `sentinel-desktop --guardian-check <relay>`: the desktop app against a running relay over HTTP, playing both people, including a daily summary whose proof must be accepted and show only the band (CI on Linux).

## Not built yet

| Item | Status |
|---|---|
| Push notifications to the guardian | Android checks for alerts about every 15 minutes while online (`GuardianJob`, platform job scheduler) and shows each as a notification; iPhone checks when the guardian taps the button. Instant push needs Firebase and Apple push accounts |
| Hosted relay, behind the oblivious relay so it also cannot see IP addresses; rate limits | Planned (hosting is billed at cost) |
| Several guardians, or one guardian for several people, on the desktop app and iPhone | Built on Android (Household, above). The desktop keeps one pairing per role: its key store holds at most 2,560 bytes per secret, so several pairings need one key-store entry each. iPhone needs the same change in Swift, verifiable only on CI |
| Linking a caregiver to the institution's trusted contact record (for brokerages, FINRA Rule 4512, **VERIFY** scope) | The institution's own records; Sentinel would only deliver the content-free alerts above |

## Phones

Android (`Guardian.kt`, `GuardianCard.kt`) and iPhone (`SentinelService` in SentinelKit, the app's Family Guardian section) do both roles: the guardian shows a QR code and a `sentinel-guardian:` link, the protected person scans or pastes it and both screens show the same code. Alerts are sent after every check on the phone (texts, calls, shared links, opened links), queued when offline (Android, iPhone and desktop; at most 20 sealed alerts, sent in order when the service can be reached: on Android by the job scheduler, on iPhone when the app is opened, with no background task), and go through the privacy relay when one is set. Both phones have Send today's summary and Stop for each role; Stop forgets that role's keys. Pairing keys are in the OS key store on all three platforms (docs/SECRETS-AT-REST.md). Tested on the Android emulator (`ServiceOnDeviceTest`) and in the Swift tests (`ServiceTests`, including alerts queued with the network down, sent in order once it is back and all opened by the guardian, and Stop), each against a real service behind a real oblivious relay.
