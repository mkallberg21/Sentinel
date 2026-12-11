# Sentinel threat model

What Sentinel protects, from whom, how, and where the protection stops. Written from the code in this repository at the commit that adds it; each mitigation names the code or test that implements it, and each gap names the finding (`docs/FINDINGS.md`) or the milestone item that closes it. The data formats are in `docs/FORMATS.md`.

Status words: **Built** (in the code and tested), **Partial** (some of it built; the rest named), **Open** (not built, or a known weakness), **Out of scope** (Sentinel does not try to stop it).

## 1. What is protected

| Asset | Why it matters |
|---|---|
| The content of the user's texts, calls, emails and links | The product promise: Sentinel inspects it on the device and keeps no history |
| The user's contacts with institutions (who called whom, when) | Learning this is itself a privacy harm, and helps a scammer time an attack |
| The correctness of a "verified" or CONFIRMED result | A false one tells the user to trust a scammer. This is the worst failure Sentinel can have, worse than a missed warning |
| The registry root key | Whoever holds it decides which numbers, domains and keys count as a bank's |
| Institution signing keys | Sign Sender Passes and contact beacons |
| Pairwise secrets (K), one per user and institution | Let the user's device check the beacon; let the holder test whether the institution contacted that user |
| Epoch keys (E) of the cross-channel chain | While alive they link events; destroying them is what makes the chain unreadable |
| The device receipt key | Signs erasure receipts |

## 2. Parties and what each is trusted with

| Party | Trusted with | Not trusted with |
|---|---|---|
| The user's device and its operating system | Running Sentinel correctly; the platform's own copies of messages | Nothing is hidden from it (see section 5) |
| The registry operator (Project ROBZ or K6 Labs) | Signing a correct registry and publishing revocations | Message content, who checks which institution |
| An institution | Its own entries and keys; recording its real contacts in the beacon | Which customer checked its beacon, or when |
| The privacy relay (an independent operator in production) | Forwarding encrypted requests | Learning both who asks and what they ask for |
| Browsers | Delivering navigation events to the extension | Nothing else; the extension sends addresses only to the local app |

## 3. Attackers

- **A1 Remote scammer.** Can spoof caller ID and SMS sender names, register lookalike domains, send any text, call many people, and try again at no cost. Cannot read the user's device.
- **A2 Network observer.** Sees the device's traffic (beacon and registry downloads) but not its memory.
- **A3 Compromised or careless institution, or a stolen institution key.**
- **A4 Compromised registry operator or root key.**
- **A5 Someone who examines the device afterwards** (a memory dump or a forensic image taken after the chain window has ended). The milestone 2 sign-off tests this directly.
- **A6 A curious vendor**: K6 Labs or Project ROBZ wanting to learn what users receive.
- **A7 Local malware** running as the same user or as root.

## 4. Threats and mitigations

| # | Threat | Attacker | Mitigation | Status |
|---|---|---|---|---|
| T-1 | A message or call claims to be a registered institution but comes from elsewhere | A1 | S4 compares the claim with the proof present; a claim with no proof, or with proof of someone else, is a delta and the item is warned, silenced or blocked (`origin.rs`, worked example `sentinel demo`) | **Partial.** Claim detection uses a word list and an on-device model; held-out catch rates are 90 to 92% with 9 to 10% false alarms, synthetic data only (F-3). DKIM and STIR/SHAKEN results are taken from the item as given; reading them from real platform data is not built |
| T-2 | A forged Sender Pass | A1 | P-256 signature by a key listed under that institution and not revoked; bound to the recipient, the channel and a 10 to 20 minute epoch (`pass.rs` tests `pass_is_bound_to_key_epoch_recipient_channel_and_nonce`, `a_revoked_key_is_refused`) | **Built** |
| T-3 | A genuine pass replayed to the same user | A1 with a copy of a pass | Each nonce is accepted once | **Built** in the engine: accepted nonces are saved with the durable state and replayed passes stay refused after a restart (`restart_keeps_rollback_and_replay_protection`, F-6); Android and desktop save it; the iOS extensions need the App Group (added, device test pending) |
| T-4 | A spoofed call shows CONFIRMED | A1 | The beacon is signed by the institution's listed key; the device computes the token from K, which the attacker does not have | **Partial.** By chance alone, a contact the institution did not make is confirmed about 6n / 2^32 of the time: 1 in 7,000 checks for a filter of 100,000 contacts. The attacker cannot aim for it, but a scam run at volume will hit it. Measured by `false_confirmation_rate_is_about_six_minutes_times_the_filter`. F-4 lists the options; the solution design's "one in four billion" is wrong |
| T-5 | An old beacon is replayed to hide or invent a contact | A2 | A beacon more than 3 minutes old is `stale`; an older beacon can only lack recent contacts, which gives NOT CONFIRMED (the safe direction) | **Built** |
| T-6 | An older registry, signed before a key was revoked, is served to the device | A2, A3 | The serial only moves forward and the registry expires (`registry.rs` test `verify_checks_signature_time_rollback_and_revocation`) | **Built** in the engine: the highest serial is saved and an older registry is refused as Stale after a restart (F-6). Releases are made with `sentinel registry sign` and served at `/v1/registry` (docs/REGISTRY-RELEASES.md) |
| T-7 | A stolen institution key signs passes or beacons | A3 | Revocation list in the registry; a device that was offline refuses the key once it syncs (`a_revoked_key_is_refused`) | **Partial.** Until the device syncs, the key works. The beacon service now has per-system keys limited to their routes, per-key rate limits and a hash-chained audit log (docs/BEACON-SERVICE.md); HSM storage of institution keys is not built |
| T-8 | The registry root is stolen or forged | A4 | Hybrid signature: P-256 and ML-DSA-65 must both verify, so breaking one scheme is not enough (`hybrid.rs` test `both_halves_are_required`); the root key is pinned in the app | **Partial.** The root is a development key file today; the HSM, the key ceremony and a root rotation procedure are not built |
| T-9 | A pass for a customer who has not enrolled reveals their address | anyone holding the pass | The commitment is an HMAC with a public key, so it hides nothing from someone who can guess the address; phone numbers can be enumerated | **Open, by design.** Use the enrolled binding wherever possible; FORMATS.md section 5 says so |
| T-10 | The enrollment link is read by someone else | A1 shoulder-surfing, A7 | The link holds K. Its holder can test whether the institution contacted the user and can receive passes bound to that user; it cannot make the device show CONFIRMED for a contact the institution did not record | **Partial.** Shown once; stored sealed by an Android Keystore key, in the iOS Keychain, and in the OS key store on desktop (docs/SECRETS-AT-REST.md); QR scanner and unenroll on all apps and in the service. A link read before it is used still gives its holder the K of that user |
| T-11 | The beacon download shows who checks which institution, and when | A2, A3, A6 | Design: download through an oblivious relay | **Built** for beacons, the registry and service calls: Oblivious HTTP through a relay to the service, which fetches beacons from institutions and caches them for 20 s (test `beacons_and_registry_through_the_oblivious_gateway`). Production needs the relay run by a separate company (milestone 3) |
| T-12 | Message content is recovered from the device after inspection | A5 | Each item is parsed in a page-locked arena; after inspection the arena is zeroed, flushed and read back, the stack below the call and the vector registers are cleared, and a signed receipt records the result (`gate.rs`, `sentinel faults` refuses both injected faults) | **Partial.** Locked RAM, not encrypted memory. On Android the arena is 56 KB because apps may lock only 64 KB (F-2). A Windows register-clearing bug that corrupted the caller's values on CPUs without AVX-512 was found and fixed (F-8); F-1 is probably the same cause. ARM64 code has run on Apple Silicon and the iOS Simulator, not on a phone. See section 5 for copies outside Sentinel |
| T-13 | Events are linked or read after the chain window | A5, A6 | Entities are stored only as HMAC(E, ...) tokens; E lives in a separate locked key store and is overwritten, flushed and read back at rotation, and the events are dropped (`chain.rs`, `keystore.rs` test `destroy_reads_back_zero`) | **Built** for the chain; the memory-dump test by a reviewer is a milestone 2 sign-off item |
| T-14 | The vendor learns what users receive | A6 | Nothing about an item leaves the device: verdicts are made locally, receipts hold no content and no hash of content, the browser extension talks only to the local app | **Built** in the code paths here; a network capture over a full test day (milestone 2 sign-off) has not been made |
| T-15 | A lookalike domain passes as the institution's | A1 | Domains match exactly or as true subdomains after normalization (`lookups_normalize`: `harborfinancial.example.evil.test` and `evilharborfinancial.example` do not match) | **Built** |
| T-16 | A signature made for one kind of object is presented as another | A1, A3 | Every signed message starts with its own label; hybrid keys sign only the kinds in `hybrid::KINDS` (F-5; `both_halves_are_required`, `signing_another_kind_is_refused`); the format vectors include a cross-object control | **Built** |
| T-17 | Items crafted to exhaust or poison the arena | A1 | An item too large for the arena overflows and is held, never delivered unchecked; a failed erasure poisons the gate until it is cleared | **Built**, fails closed. A flood can stop protection (items are held), which is a denial of service, not a bypass |
| T-18 | A web page abuses the desktop app through the extension | A1 | The browser starts the native host only for the listed extension IDs; requests are size-limited and only `check-link` and `ping` exist (`desktop/src/native_host.rs`) | **Built.** The check runs as the navigation starts, so the site still receives the request; the warning replaces the page before the user can type |
| T-19 | The on-device model is used to wave a scam through | A1 | The model can only raise Deliver to Warn; it never blocks and never overrides a proven sender | **Built** |
| T-20 | The beacon service's API is used by someone other than the institution | A1, A2 | Bearer key compared as a hash without an early exit; the body is parsed only after authentication | **Built**: per-system keys limited to routes, rate limits, hash-chained audit log with tamper check, client libraries tested end to end (`each_system_gets_only_its_routes_its_rate_and_an_audit_trail`, `scripts/test-institution-clients.py`). TLS deployment is with the host |
| T-21 | **Beacon timing attack**: the institution, the service or a network observer correlates *when* a device downloads a beacon with when the institution called that customer, to learn who checks, or that a call reached a phone | A2, A3, A6 | Beacons are downloaded on a fixed schedule (every 60 s while enrolled), never in response to a call, so download times carry no information about calls; downloads go through the oblivious relay, so neither the institution nor the service can tie a download to a device; the service caches each beacon for 20 s, so the institution sees one request per period whatever the number of devices; the beacon holds every recent contact of the institution, not only this customer's | **Partial.** Schedule, relay and cache built (Android `BeaconFetcher`, desktop `verify.rs`, `relay.rs` test). Open: Verify caller on iOS fetches when the user taps, so its timing shows that someone using the relay checked around then (no device identity); a random delay before that fetch is planned |
| T-22 | **Beacon size timing**: the beacon grows when the institution calls more people, revealing its call volume; a fingerprint present for a few minutes reveals a contact time | A2, A6 | Fingerprints are keyed per customer and truncated to 32 bits, so the list says nothing about whom; the beacon covers the last few minutes only | **Open, accepted.** The institution's call volume per minute is visible to anyone who downloads the beacon. Padding to a fixed size is possible at a bandwidth cost and is listed for milestone 3 |
| T-23 | **Relay abuse**: the oblivious relay is used to flood the service or to stuff the scam-store and scam-number lists with fake reports; or the relay operator colludes with the service | A1, A6 | Reporter keys need a proof of work and a maturity period, and the lists count distinct networks, not reports; the relay adds a keyed network tag authenticated by a secret shared with the service, and requests without a valid tag all count as one network; the relay sees addresses but only ciphertext, the service sees requests but only the relay | **Partial.** Built and tested (`oblivious_gateway_serves_the_same_routes_and_keeps_network_counting`, sybil tests in docs/SHOP-CHECK.md). Collusion between relay operator and service defeats the split: mitigated by choosing a separate operator (Fastly or Cloudflare OHTTP) and by contract, not by code. Rate limits at the relay are the operator's |
| T-24 | **Lost or stolen phone** | Thief holding the phone | Nothing about past items is stored; the chain lives in memory and its keys are destroyed within two hours; enrollment links, guardian keys and the report key are in the platform key store, bound to the device and not backed up (`allowBackup=false`); unenroll at the institution removes the customer's secret there, after which beacons carry none of that customer's contacts | **Partial.** With the phone unlocked, a thief can open Sentinel, see enrolled institutions and use Verify caller; they learn nothing about past messages. A guardian pairing stays active until the guardian unpairs. Remote wipe is the platform's |
| T-25 | **Synthetic voice on a call** (a cloned relative or bank agent) | A1 | Desktop call voice check scores call audio inside the erasure gate; voice challenge (repeat-back phrase) and family code word (docs/VOICE.md) | **Partial.** Held-out detection is 45% at 0.55% false alarms on clean audio and 27% on phone and VoIP audio, below a useful target. Phones cannot hear call audio. The code word does not depend on the model |

## 5. Where Sentinel's protection stops

- **The operating system keeps its own copies.** The SMS database, the call log, the mail store and notification history belong to the platform or the mail provider. Sentinel erases its own inspection memory; it cannot erase those, and the "no history" promise applies to what Sentinel itself keeps.
- **Local malware with the user's privileges or root (A7)** can read Sentinel's memory while an item is being inspected. Locked memory keeps data out of swap and crash dumps; it does not stop a process that can read other processes. **Out of scope.**
- **Hardware attacks** (cold boot, bus probing) on locked RAM. **Out of scope.**
- **A scam that never claims an institution** produces no delta. Only the chain stages and the on-device model can flag it, at the rates in F-3.
- **iOS limits**: the message filter can read what the app shares but cannot write back, and the call directory gets no per-call information, so texts and calls cannot feed the chain on iOS (docs/M1-FEASIBILITY-REPORT.md, V1).
- **Voice cloning**: see T-25.

## 6. Review

This model was written by the team that wrote the code. It should be read by the outside reviewers in milestone 6 and updated whenever a finding is opened or closed, a format number changes, or a platform test in milestone 1 changes what a platform allows.
