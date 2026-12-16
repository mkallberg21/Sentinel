# Acquirer plan: network, distribution, data

Draft 0.1, 15 December 2026. Written as the lead architect and read back as an acquirer's due-diligence team. Every statement is based on the repository and our docs. **BUILT** means code with tests in this repository; **BRANCH** means code on an unmerged branch; **DESIGN** means a written design and no code; **GAP** means missing, with what closes it; **VERIFY** marks anything that depends on regulations, partner APIs or market data we have not checked. Accuracy figures are labelled real, synthetic or modeled. Estimates are in build days and are judgments, not measurements.

## 1. What an acquirer pays for, and where Sentinel stands today

| Driver | What a buyer would test | Where Sentinel stands (evidence) | Biggest gap |
|---|---|---|---|
| (1) Network others depend on | Do organizations and devices rely on a shared registry they cannot easily rebuild? | Signed registry with hybrid post-quantum signatures, transparency log and federated k-of-n signing (BRANCH `verified-contact`, `federated-apps`); open spec and conformance suite (BRANCH `conformance`); self-serve onboarding for any organization (BUILT here, docs/SENDER-NETWORK.md) | No live organizations or devices. Zero network today |
| (2) Distribution | Installed base on devices and inside institutions | Android, iPhone and desktop apps, browser extension, white-label branding (BUILT); embeddable SDK (DESIGN, section 3.3) | No store release, no pilot institution signed. iPhone unverified until CI returns on 1 January 2027 |
| (3) Unique data or signals | Signals nobody else can produce, under privacy rules a buyer can defend | Proof-of-origin results, scam-in-progress stages, threshold scam intel, member alerts, all computed on the device (BUILT). Caller verification results at the institution (BUILT here) | Sentinel Signal risk attestation not built; no measured precision on real data |
| (4) Defensible IP | Patents, trade secrets, hard engineering | Erasure gate on locked memory with fault-injection tests; pull-only verification flows designed around a named patent (Hiya US10122851B2) | Patent filings: owner to confirm what exists (GAP). Freedom-to-operate review by a patent attorney (GAP) |
| (5) Proven outcomes | Losses prevented, takeovers stopped, measured | Real-data figures exist for the detection layer only: real SMS 0.3% warned and 0% held of genuine texts; real phishing texts 88% and real impersonation texts 85% flagged (real); voice model 49.9% caught at 0.2% false alarms (real, held-out) and 0.3% out of domain | No pilot, so no outcome data. Takeovers stopped and losses avoided are unmeasured |
| (6) Clean diligence | Can the buyer read the risks in a day? | Threat model, findings register (17 findings with evidence), claims map, milestone status, breach containment, resilience docs (BUILT) | SOC 2 not started; no outside penetration test; licence inventory and SBOM (BRANCH `hardening` has reproducible builds; SBOM GAP) |

Plain reading for a buyer today: strong engineering and privacy design, credible defensibility story, no network, no distribution and no outcome data yet. The plan below adds the pieces that turn the first three into measured numbers during the pilot.

## 2. Features and the drivers each strengthens

| # | Feature | Drivers | Metric (how measured) | Build order | Status |
|---|---|---|---|---|---|
| 1 | Verified-sender network for every business | (1) network, (3) data | Senders enrolled by tier and kind, median time to listing (`GET /v1/network/metrics`, BUILT); verified contacts per day (institution `GET /v1/report`, BRANCH); devices verifying (registry downloads per day, GAP); share of a sender's traffic verified (GAP, needs sender volume) | First | **BUILT** (onboarding, format change, acceptance test); billing, SMS provider and applicant web page GAP |
| 2 | Call-center caller verification | (5) outcomes, (2) distribution into institutions, (4) IP | Verifications started; VERIFIED rate for real members; NOT VERIFIED by reason code (counts of `wrong-member`, `device-too-new`, `member-reports-inbound-call` are takeover attempts stopped); median seconds to answer | First | **BUILT** in core and institution service with acceptance tests; app screens and FFI GAP |
| 3 | Embeddable SDK | (2) distribution | Institutions integrated; installs through institution apps; SDK size per ABI (built, stripped, gzip) and battery per scenario (Test Lab) | First | **BUILT** for Android as a library module (docs/SDK.md); iPhone package, sample app, portal and measurements GAP |
| 4 | Sentinel Signal risk API | (3) data, (5) outcomes | Precision and false-positive rate on the synthetic held-out library and on pilot data; latency to the payment decision; payments paused | Second | **BUILT** in core, FFI and institution service (docs/SENTINEL-SIGNAL.md); sending it from the apps and SDK, and real-data rates, GAP |
| 5 | Verified payee before money moves | (5) outcomes, (1) network | Scam payees warned or blocked in the test payment flow; false warnings on the scam-free set; payee checks per day | Second | **DESIGN**; parts BUILT (`check_action` holds payments that continue a scam; threshold scam intel) |
| 6 | Know Your Agent | (1) network, (4) IP | Agents listed; inbound agent checks; unverified agents warned | Design now | **BRANCH** for institution agents (`agent-contact`); delegation and assistant protection **DESIGN** |
| 7 | Verified human credentials | (3) data, (4) IP | Device keys bound to a government digital ID; assurance level | Design now | **DESIGN** (brief text ends mid-item; section 3.7 covers what it states) |

## 3. Each feature

### 3.1 Verified-sender network (build now)

Built in this branch: docs/SENDER-NETWORK.md has the full description and test. Summary:

- Registry kinds are open: any lower-case word is kept exactly, so later kinds never break an installed app. Utility, health care, retailer, telecom, delivery and technology are named.
- Self-serve onboarding at the Sentinel service: domain proof by a well-known file, number proof by a code, automatic identity check by Legal Entity Identifier (GLEIF), domain age by RDAP, name-collision check against everything listed, tiers 0, 1, 2. Only tier 2 is listed on devices. Revocation by domain-proof recheck at every export and by operator suspension with a reason code.
- Acceptance test (fictional utility): enrolls, is exported into a signed registry, its spoofed texts are not verified and carry its safe route, its own signed mail is verified. Lookalikes, young domains and name collisions are not listed.

GAP to close for a live network: an SMS and voice provider account for number codes (Twilio or similar, owner's account); an applicant web page; billing (Stripe exists for the desktop app, docs/BILLING.md, and needs a sender plan); the operator's review screen; device counts without identifiers; Sender Pass issuing for organizations without a beacon service (a hosted pass signer is the next step, 5 days). DNS TXT proofs as an alternative to the file (2 days).

### 3.2 Call-center caller verification (build now)

Built in this branch: docs/CALLER-VERIFICATION.md. The member's phone holds a device-bound key registered with the institution, proved with the enrollment secret; the agent reads six digits; the member approves with biometric or PIN; the agent sees VERIFIED or NOT VERIFIED with one of eight reason codes. A caller with personal details, a stolen password and a SIM-swapped number fails in each of six tested ways. The real member's answer is checked in under 2 seconds of service and signing time; the 8 seconds of the member's own time in the test is modeled.

Built since: FFI functions, Sentinel service forwarding and the Android key and screen (compiled, not yet run on a phone). GAP: iPhone and desktop screens (4 days; iPhone verified only on CI after 1 January 2027); Android key attestation and Apple App Attest checks (5 days, VERIFY Apple's terms for server-side App Attest checks); contact-center integrations (VERIFY which platform the pilot runs; 5 to 10 days each); a timed run with people on real phones for the 10-second target.

### 3.3 Embeddable SDK (build now, next)

Built since: the Android library module `android/sentinel-sdk` with checks, Link Guard, enrollment, safe code, panic routes and caller verification (docs/SDK.md). What existed before: the shared core is already a library with a UniFFI surface (`crates/sentinel-ffi`) that the Android and iPhone apps call; an XCFramework is built in CI; white-label branding per institution (`crates/sentinel-branding`, `GET /v1/branding`). What an SDK adds:

| Item | Plan | Days |
|---|---|---|
| Android library | A Gradle library module `sentinel-sdk` with the native libraries per ABI and a Kotlin API: verified contacts, Link Guard check of a link the host app shows, scam-in-progress state, caller verification answer, risk attestation (when built). No permission beyond each feature's own: the host app asks, the SDK never declares phone or SMS permissions | 6 |
| iPhone library | Swift package wrapping the XCFramework with the same API; `PrivacyInfo.xcprivacy` privacy manifest (required reasons for any API used) | 5 (verified only on CI after 1 January 2027) |
| Privacy | One privacy document listing every byte that can leave the device per feature, matching the existing guarantees: nothing about content; registry and beacons through the oblivious relay | 1 |
| Developer kit | Sample banking app for each platform, sandbox (the pilot test environment script already starts every service locally), integration guide | 6 |
| Measurements | Release size per ABI built, stripped and gzip; battery and CPU per scenario on real phones in Test Lab, with the existing energy test | 3 |

Acceptance: an engineer who has not seen the code integrates the sample banking app in under a week (measured by timing one person, GAP until we have that person); size and battery published from measurement only.

### 3.4 Sentinel Signal risk API (build second)

A short signed statement from the member's phone: **"this member is under active scam pressure right now"**, with a level (none, elevated, high) and one coarse category (impersonation contact, remote access during a call, payment requested by an unproven contact, member alert sent). The format reuses the workforce risk claim (docs/workforce/PHASE0-DESIGN.md, conditional access): signed by the device key from caller verification, audience the member's institution, valid at most 5 minutes, bound to a nonce from the institution's payment request, closed category list, fixed rules (no model on call data). It carries no content, number, name, link or institution other than the audience.

Built since: the core tracker, the signed signal and `POST /v1/signal/check` (docs/SENTINEL-SIGNAL.md). It is proved with the enrollment secret rather than a device key, so making it never needs the biometric. Delivery: inline with the institution's own app request (through the SDK), so the fraud engine receives it with the payment and no extra network round trip is added. Latency budget: signing on the phone under 50 ms (set, not measured); no added network time. To payment operators only with the member's consent, relayed by the institution.

A missing attestation never means "none" (same rule as conditional access). Precision and false positives will be measured on the synthetic held-out scam library (labelled synthetic) and on pilot data (real). A network capture test asserts that only the attestation leaves the device. Estimate 8 days after the SDK. Pricing per transaction checked (section 4).

### 3.5 Verified payee before money moves (build second)

Combines what exists: the verified directory and registry (is the payee a listed organization, and is this its listed account?), threshold scam intel (has the payee been reported by enough independent devices?), the chain (`check_action` already holds a payment whose payee appeared in an earlier scam message), and the risk attestation. Answers: verified payee, unknown payee, reported scam payee, payee contradicts the claimed institution.

Privacy: payee identifiers leave the device only as keyed fingerprints with their own label, the same way scam numbers do, so the service cannot tell kinds apart. Organizations list payment accounts in their registry entry only as fingerprints (format change, optional field).

VERIFY: whether US real-time payment networks (FedNow, RTP) or Nacha rules require or offer a confirmation-of-payee step and how a third party may take part; the UK's Confirmation of Payee and the EU's Verification of Payee under the Instant Payments Regulation are reference designs (VERIFY dates and scope). Acceptance: a reported scam payee is warned or blocked in a test payment flow; legitimate payees in the scam-free set show no warning. Estimate 10 days.

### 3.6 Know Your Agent (design now)

Built on a branch: institutions list their own AI agents (id, label, key, channels, what each may ask for), agents sign format 2 passes, phones show "Verified Harbor Financial assistant", an agent key can never sign a stop notice, and fake "AI assistant" texts are flagged (branch `agent-contact`, gate queued).

Design for the rest:
- **Delegation credentials.** The member's phone signs, with the caller-verification device key, a credential saying "this agent acts for me" with a scope (actions, amount limit, counterparties, expiry). Revocation from the member's app updates a list the institution checks. Institutions check an inbound agent's credential before acting (`POST /v1/agent-check` on the institution service).
- **Warnings.** An agent that claims to represent the member's bank and is not listed is contradicted, like any unlisted sender.
- **The member's own assistant.** An on-device check the assistant calls with a message, email or page before acting on it: unproven claims, asks, and instruction-like content aimed at an assistant (fixed phrase lists, no content leaves the device). Prompt-injection detection is a heuristic with no measured accuracy yet; it must be labelled that way.
- **Standards (VERIFY each):** Google's Agent Payments Protocol, Visa Intelligent Commerce, Mastercard Agent Pay, W3C Verifiable Credentials 2.0, IETF and OpenID work on agent identity.

### 3.7 Verified human credentials (design now)

The brief's text ends at "Bind the device key to a government digital ID". Design for that sentence: the member presents a government digital ID (a mobile driver's licence under ISO/IEC 18013-5 in person or 18013-7 online, or a wallet ID from Apple or Google; VERIFY which states and wallets, and the issuer trust lists such as AAMVA's) to the institution through the app; the institution checks the issuer's signature and records that the caller-verification device key belongs to a person whose identity it has checked at a stated assurance level (VERIFY NIST SP 800-63-4 levels). Sentinel stores no identity data; the institution keeps what it already must. The caller-verification result then reads "VERIFIED (identity-bound key)". Please send the rest of item 7 so the design covers all of it.

## 4. Business model (proposals, not prices agreed with anyone)

| Product | Who pays | Unit | Notes |
|---|---|---|---|
| Sender verification (tier 2 listing) | The organization | Per verified sender per year, plus volume bands for passes issued or contacts recorded | Consumers never pay to verify |
| Institution-grade listing with beacon | The institution | Existing member-protection contract | Unchanged |
| Caller verification | The institution | Per verification started | Reports takeover attempts stopped by reason code |
| Sentinel Signal | Institution or payment operator | Per transaction checked | Only after measured precision is published |
| Payee check | Payment app or institution | Per check | |
| SDK | Institution | Included with member protection | Distribution, not revenue |

No reimbursement, insurance or money-back guarantee is offered in any package; the value is the product's own result.

## 5. Why each type of acquirer would care, and what they would find today

| Acquirer | What they would buy | What they find today | What makes it a clear yes |
|---|---|---|---|
| Payment network | A trust layer before money moves: verified payee and the risk attestation | Designs, and a payment hold rule in the engine | Signal precision on pilot data; payee checks in a real flow |
| Core banking provider | Caller verification and member protection to sell into its institutions | Built institution service with an API contract and clients | One pilot institution live, then the SDK in its app |
| Security platform | Verified identity for every contact, workforce edition | Designs, workforce directory on a branch | Workforce pilot results |
| Consumer security company | Apps, detection, family features | Built apps with real-data detection figures | Store releases and installs |
| Carrier or phone maker | A registry and verification layer next to STIR/SHAKEN | Engine already uses carrier attestation where the platform exposes it | Device counts; sender network size |
| Identity firm | Device-bound keys used at the moment of contact, agent credentials | Caller verification built; Know Your Agent designed | Identity-bound keys (item 7) and agent checks in use |

## 6. Diligence package: what exists and what is missing

| Item | Status |
|---|---|
| Threat model with mitigations and status | BUILT (docs/THREAT-MODEL.md; this branch adds T-31 to T-33) |
| Findings register with evidence | BUILT (docs/FINDINGS.md) |
| Claims map from design to code | BUILT (docs/CLAIMS-MAP.md) |
| API contract with tests | BUILT (openapi.json 1.6.0 on this branch) |
| Conformance suite and open spec | BRANCH |
| Reproducible builds, fuzzing, security policy | BRANCH (`hardening`) |
| Software bill of materials and licence inventory | GAP: generate from Cargo and Gradle, 1 day |
| Outside penetration test | GAP: needs a vendor and budget |
| SOC 2 | GAP: not started; Type I needs about 3 months with a vendor (VERIFY) |
| Patent filings and freedom to operate | GAP: owner to confirm filings; attorney review needed |
| Data map (what leaves which device to whom) | Partly in each feature doc; one consolidated map GAP, 1 day |

## 7. Decisions needed from the owner

1. An SMS and voice provider account for number proofs (Twilio or similar).
2. Which contact-center platform the pilot uses, for the first caller-verification integration.
3. Whether sender verification may be sold before the pilot ends (it touches organizations outside finance).
4. What patent filings exist, and whether to file on caller verification and the sender network before any public description.
5. The rest of brief item 7.
