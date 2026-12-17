# Sentinel Signal

Status: built in the shared core (`crates/sentinel-core/src/signal.rs`, fed automatically by every checked item and action, by member alerts and by the platform's remote-access-during-call report), the FFI (`signal`, `note_remote_access_during_call`) and the institution service (`POST /v1/signal/check`, scope `signal`, contract 1.6.0). Tests: unit tests in `signal.rs`, `crates/sentinel-core/tests/signal.rs` (end to end and held-out rates), the contract test. Not built yet: sending it from the Android or iPhone app or the SDK with a payment, delivery to payment operators, any measurement on real data.

## What it says

"This member is under active scam pressure right now", as one of three levels, with one category, for one payment request:

| Level | When (fixed rules over what Sentinel itself saw in the last 30 minutes) |
|---|---|
| high | A contradicted claim with an ask or pressure, a chain at high risk, an item held, an action held, a remote-access tool running during a call, or a member alert sent |
| elevated | Any other flagged item or warned action |
| none | Nothing flagged in the last 30 minutes |

Categories: `impersonation-contact`, `scam-contact`, `action-continues-scam`, `remote-access-during-call`, `member-alert`.

## What leaves the phone

Only this, sent by the institution's app with the payment request:

| Field | Content |
|---|---|
| `audience` | The institution's registry id |
| `level`, `category` | Closed words above |
| `issued_at`, `expires_at` | Valid for 5 minutes |
| `request_nonce` | The nonce of the institution's own payment request (binds the signal to that payment) |
| `tag` | A member tag that changes every minute (the member alerts tag) |
| `proof` | HMAC with the member's enrollment secret |

No message, number, name, link, other institution, score or time of the scam. The test `only_closed_fields_leave_the_phone` checks the exact field list and that every string is the audience, a closed word or hex.

## How the fraud engine uses it

`POST /v1/signal/check` with the member reference it already has, the request nonce and the signal. The answer is `none`, `elevated`, `high` or **`unknown`** with the reason (`missing`, `not-enrolled`, `malformed`, `wrong-audience`, `wrong-request`, `expired`, `not-yet-valid`, `bad-proof`, `replayed`). Unknown is never none: the engine applies its own rules. Each signal is accepted once.

Latency budget: the signal is made on the phone from memory (no network) and travels inside the payment request the app already sends, so it adds no round trip. The check at the institution is one HMAC. Neither is measured yet on a phone.

## Measured so far

`rates_on_the_held_out_library` prints, for each held-out scam library (synthetic, one item per fresh engine), how many scams raised the signal and how many genuine items raised it. Those figures go here from the first gate run; until then there are none. Pilot data (real) is needed for the published precision and false-positive rate.

## Limits

- The 30-minute memory is in RAM: an app restart forgets it, and the signal says none until Sentinel sees something new.
- Malware on the phone that reads the enrollment secret can forge "none". The institution should treat the signal as one input, never as clearance.
- One item per engine in the library rates: a real scam usually spans several contacts, which raises the level further.
