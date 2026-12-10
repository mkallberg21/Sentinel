# Threat advisories and the watchtower

Sentinel reacts to events outside the device. When a company is breached, scammers use the leaked names, numbers and account details to pose as that company or as banks. The watchtower notices, decides how Sentinel should tighten, tests that change, and publishes it without waiting for a person, unless the test fails.

## What an advisory does

An advisory is a signed instruction: for this scope, until this time, be stricter. It never loosens a check and never affects a sender Sentinel has proven.

| Scope | When the watchtower proposes it | Effect on the device | Lasts |
|---|---|---|---|
| `institution:<id>` | a verified breach at a registry institution's domain | an unproven text or email that claims it and tells a story, presses or asks (pretext, pressure, request) is held instead of only warned about, with the reason shown | 90 days |
| `brand:<domain>` | a breach at a brand Shop Check protects | a lookalike of that brand's store is dangerous rather than doubtful | 60 days |
| `all` | a verified breach that leaked at least a million phone numbers | an unproven institution claim that asks for something (code, payment, password) is held | 30 days |

Devices refuse lists not signed by an advisory key the registry lists (the registry root vouches for the advisory key and can revoke it), lists older than the newest they accepted, advisories longer than 120 days, and scopes naming institutions not in the registry.

## The watchtower pipeline

`sentinel-watchtower` (crate `crates/sentinel-watchtower`), scheduled every six hours by `.github/workflows/watchtower.yml`:

1. **Watch**: the public breach list (Have I Been Pwned, verified breaches only; fabricated and spam lists ignored), breaches added in the last 30 days.
2. **Match** them to the registry (`registry/us-starter.json`), Shop Check's brands, and the phone-number rule.
3. **Gate** each candidate on the engine before signing:
   - the scam library and both held-out sets: no legitimate message may become held, and no scam may stop being caught;
   - for an institution: its genuine, proven email must stay verified, a plain notice linking to its own site must not be held, and an unproven impersonation must now be held.
4. **Publish** what passed: signed with the advisory key (repository secret `SENTINEL_ADVISORY_KEY`), served by the relay at `GET /v1/advisories` (`sentinel-relay-svc --advisories-file`). A failed candidate fails the workflow, so a person is told.

First live run, 2026-12-10: 1,060 breaches on the list, 11 added in the last 30 days, none at the five registry institutions or at a Shop Check brand. One candidate: `all`, from the DoorDash breach added on 2026-12-07 (273 million records with phone numbers). It passed the gate and was published.

What the gate measured, honestly: on the scam library and the held-out sets the advisories changed nothing (no extra holds, no new false holds), because most scams there are already contradicted and held. Their effect is on the narrower case they target: an impersonation that cannot be disproven, such as an email spoofing the institution's own address where the provider recorded no DMARC result. The worked example (B1) and the gate's institution check show that case moving from a warning to held.

## Tests

- Worked example B1 to B5 (`sentinel demo`): the effect, proven sender and other institution unaffected, expiry, forged key, rollback, over-long advisory, brand advisory on a lookalike store.
- `cargo test -p sentinel-watchtower`: a real excerpt of the breach list (gives the DoorDash `all` advisory, which passes), a synthetic breach at Chase (labelled as not real) to exercise the institution path, and old, unverified and fabricated entries ignored.
- `sentinel-relay-svc` serves the published file unchanged; FFI refuses a list from an unlisted key.

## Not built yet

- Production advisory key in a key store, and the production registry listing it (the sample registry of development builds lists only its own test key, so devices on it ignore the hosted list).
- Other sources: state attorney general breach notices, FTC and IC3 alerts, the threshold reports from users, scam texts reported to 7726.
- Automatic retraining of the on-device model from new scam wording, behind the same gate.
- Android and iPhone loading `/v1/advisories` (the desktop app and FFI do).
