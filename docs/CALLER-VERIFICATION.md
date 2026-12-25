# Caller verification for contact centers

Status: built in the shared core (`crates/sentinel-core/src/member_verify.rs`), the institution service (`crates/sentinel-beacon-svc/src/member_verify.rs`, four routes, contract version 1.6.0), the Sentinel service (forwarding `POST /v1/member-key/{institution}` and `POST /v1/member-verify/answer/{institution}` like member alerts), the FFI (`member_key_request`, `member_answer_body`, `member_answer_seal`) and the Android app (`CallerVerification.kt`: one Keystore key per institution, StrongBox when present, usable for 30 seconds after the biometric or PIN; registered at enrollment; a card with "It's me", "Not me" and "They called me"). Tests: `crates/sentinel-beacon-svc/tests/member_verify.rs`, `tests/openapi.rs`, `crates/sentinel-relay-svc/tests/member_forward.rs`, and DER signature parsing in `sentinel-trust` (`der_signatures_from_phone_key_stores_are_read`). The Android code is compiled and linted locally; it has not run on a phone or emulator (emulator tests wait for CI). Not built yet: iPhone and desktop screens, hardware key attestation, and any contact-center integration. Nothing here has run against a real institution or a real call.

## What it stops

Account takeover through the contact center. The caller has the member's personal details (from a breach), the password (phished) and the member's phone number (SIM swap, so one-time codes texted to it reach the attacker). Every knowledge or SMS check passes. This check asks for something none of those give: the member's enrolled phone, unlocked by the member.

## How it works

1. **Once, after enrollment**, the member's app makes a signing key in the phone's key store (Android Keystore or the iPhone Secure Enclave: the private half cannot be copied out, and each use needs the phone's biometric or PIN) and registers the public half with the institution. The registration is proved with the member's enrollment secret, so the institution knows whose key it is, and carries the per-minute member tag of the member alerts, so the Sentinel service carrying it cannot tell who it is.
2. **On a call**, the agent's screen asks the institution's service to verify the caller (`POST /v1/member-verify`) and reads the six digits it returns to the caller.
3. The caller types them into Sentinel. The phone asks **"Did you call Harbor Financial just now?"** with three answers: Approve, "This is not me", and "Harbor called me". Approve needs the biometric or PIN.
4. The phone signs the answer with the device key, adds a proof made with the enrollment secret, and sends it (`POST /v1/member-verify/answer`).
5. The agent's screen reads the result (`GET /v1/member-verify/{id}`): **VERIFIED**, or **NOT VERIFIED** with exactly one reason code.

Pull only: nothing is pushed to the phone, nothing runs in the background (energy brief), and the code travels only from the institution to the caller. If the member has no registered key, the agent sees NOT VERIFIED `no-device` at once and no code is issued.

| Reason code | Meaning | What the agent does |
|---|---|---|
| `no-device` | The member has no registered device key | Verify another way |
| `no-answer` | No answer within 120 seconds | Do not proceed; offer a call back to the number on file |
| `member-denied` | The member's phone said "this is not me" | Treat the caller as an impostor |
| `member-reports-inbound-call` | The member said Harbor called them and asked for the code | Treat the caller as an attacker relaying a takeover; security event raised |
| `wrong-member` | The code was entered on a different member's enrolled phone | Treat the caller as an impostor; security event raised |
| `bad-signature` | The answer was not signed by the member's registered key (for example a copied enrollment secret) | Treat the caller as an impostor |
| `device-too-new` | The key was registered less than 72 hours ago (re-enrollment, possible SIM swap) | Verify another way; review the re-enrollment |
| `key-not-hardware` | The institution requires a hardware key and the app reported a software key | Verify another way |

## Acceptance tests (in `tests/member_verify.rs`)

| Brief | Test | Result |
|---|---|---|
| A caller with the correct personal details, a stolen password and a SIM-swapped number cannot pass | Six attacks: voice only with no device (`no-answer`); the code entered on the attacker's own enrolled phone (`wrong-member`); a copied enrollment secret with another key (`bad-signature`); the attacker gets the member re-enrolled through the swapped number and registers a new phone (`device-too-new`, and the member's old phone no longer answers for the account); a member who is called and told to enter the code says so (`member-reports-inbound-call`) or denies (`member-denied`); code guessing from the attacker's phone stops after 5 wrong codes an hour (429) | See the gate run recorded in the commit |
| The real member passes in under 10 seconds | The real member answers 8 seconds (simulated clock) after the challenge; the agent's screen shows VERIFIED with `answered_after_secs` 8. The service and signing time of the whole exchange is measured on this PC and asserted under 2 seconds | The 8 seconds of the member's own time is **modeled**, not measured. A timed run with people on real phones is needed (GAP) |

Also tested: forged registrations and answers are refused; the security log names no member; an agent key without the `member_verify` scope is refused; a software key is refused when hardware is required.

## Limits, stated plainly

- A member who is talked into approving a code that a scammer reads to them passes. The approval screen asks whether the member made the call and offers "Harbor called me"; the institution should start challenges only on calls the member placed. This is the same relay problem every approve-on-phone scheme has.
- A phone that is unlocked and in the attacker's hands passes.
- "Hardware-backed" is the app's claim today. Checking Android key attestation and Apple App Attest is not built (GAP), so a modified app could register a software key and claim hardware.
- The 72-hour cooling period also delays genuine new members. An institution can shorten it (`Policy.cooling_secs`) for keys registered in a branch or after its own strong check.
- Re-enrolling a member forgets the old key. An institution whose re-enrollment can be triggered by a text to the number on file must review re-enrollments, because that is exactly what a SIM swapper will try; the cooling period buys that time.

## Contact-center integration (VERIFY)

The API is plain HTTPS and JSON, so any agent desktop that can call a URL can use it. Packaged integrations are not built. Candidates to confirm with the pilot: the institution's contact-center platform (Genesys Cloud, NICE CXone, Amazon Connect, Five9 and Twilio Flex are common in US financial institutions: VERIFY with the pilot) and its CRM or core banking agent screen. A webhook for results is not built; the agent's screen reads the result.

## Pricing (proposal)

Per verification started, billed to the institution. No price is set; see docs/ACQUIRER-PLAN.md section 4.
