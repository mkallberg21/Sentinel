# Project ROBZ Sentinel

**Proof, not guesswork, against bank, payment and government impersonation scams.**

Sentinel protects people on Android, iPhone, Windows, macOS and Linux from scams that pretend to be a bank, a payment app or a government office. These arrive as calls, texts, emails, links, QR codes, chat messages, fake stores and cloned voices. Sentinel does not guess from the wording alone. It compares **who a contact claims to be** with **who it can be proven to be**. When the two differ, it stops the scam at the moment of harm and gives the person the institution's real number.

> [!IMPORTANT]
> Confidential, shared with partners for evaluation. Institutions, numbers and domains in the samples are fictional. The exception is the US starter registry, which uses real public contact details, each quoted from the institution's own page.

---

## Why Sentinel is different

| Most scam blockers | Sentinel |
|---|---|
| Guess from words and blocklists | **Proves origin**: a signed Sender Pass, email DKIM with DMARC alignment, call STIR/SHAKEN, and a private yes or no from the institution itself (the contact beacon) |
| Upload messages to a cloud service for scoring | **Checks on the device**, in locked memory that is **erased and read back before anything rings or notifies**, and issues a signed erasure receipt |
| Look at one message at a time | **Links a text, a call and an email** from the same scam across channels, without keeping a history |
| Warn after the fact | **Pauses the risky action** (opening the link, calling back, paying, sharing a code) and offers the verified safe route |
| Tell family members everything | **Family Guardian** alerts carry no content, names or numbers. Daily summaries carry a **zero-knowledge proof** of a range, never exact counts |
| Share what users report | **Threshold intel**: a scam site or number is published only after enough independent reporters agree, and reports go through a relay that cannot see who sent them |

---

## How a check works

```mermaid
flowchart LR
    A[Call, text, email,<br/>link, QR, chat] --> B[S1 Locked intake<br/>RAM-locked arena]
    B --> C[S2 Who it claims to be<br/>signed registry]
    C --> D[S3 What can be proven<br/>Sender Pass, DKIM, STIR,<br/>institution beacon]
    D --> E[S4 Claim vs proof<br/>proven, unproven,<br/>contradicted]
    E --> F[S6 Cross-channel chain<br/>keyed tokens, RAM-only keys]
    F --> G[S7 Pause at the point<br/>of harm, real number]
    G --> H[S8 Erase, read back,<br/>sign receipt]
    H --> I[Notify or ring]
```

Real output from this build: `sentinel check` on a text claiming to be a fictional bank (trimmed):

```json
{
  "decision": "quarantine",
  "tier": "contradicted",
  "institution": "Harbor Financial",
  "contradictions": ["sender-number-not-theirs", "callback-not-theirs"],
  "safe_route": { "phone": "+1 800 555 0142", "url": "https://harborfinancial.example" },
  "receipt": {
    "report": {
      "lock": { "locked_in_ram": true, "excluded_from_dumps": true },
      "steps": ["zero: 4194304 of 4194304 B", "flush", "stack", "registers", "read-back: 0 non-zero bytes"],
      "verified": true
    },
    "sig": "1b5d577e71ca..."
  }
}
```

A result can leave the check only after the read-back finds no leftover data. If erasure fails, the item is held and nothing is shown.

---

## What is built

### Apps

| Platform | What it does today |
|---|---|
| **Android** | **Call screening at ring time**: block, silence or warn. On real phones the slowest screening took **11.5 ms of Android's 5,000 ms limit**. Uses the carrier's caller ID check (STIR/SHAKEN) on Android 11 and later: a passed check proves the call, a failed one (the carrier says the caller ID was spoofed) contradicts it. A call showing a real institution's published customer number is treated as a claim to be that institution and warned unless proven, with the real number to call back.<br/>**Messages**: text warnings, chat app notifications.<br/>**Links**: **Link Guard**, an on-device DNS filter that stops scam, lookalike and reported sites in every app; a QR scanner that checks links before opening them; share-to-check.<br/>**Also**: Verify Caller, enrollment with an institution, reporting a scam number, the weekly report, **Challenge a caller** (repeat-back phrase and family code word, kept only as a salted hash), and **Family Guardian** in both roles with background alerts.<br/>**Safe code and panic help**: the member types the six digits an agent reads out and the app says whether they came from the institution; a panic button lists the verified numbers from the signed registry. Two buttons, "Is this really you?" and "I think I've been scammed", reach the institution's fraud team, only when tapped.<br/>**Household**: a caregiver looks after up to 5 people, each paired separately and named only on the caregiver's phone; a person can have up to 3 guardians, who are told when the person asks the fraud team for help (which institution is never said). Its on-device test passes on an Android 14 emulator.<br/>**Caller verification**: when the member calls the institution, the agent reads a six-digit code and the member approves it on the enrolled phone with a device key unlocked by biometric or PIN (compiled and linted; not yet run on a phone or emulator).<br/>**Inbox Check** for IMAP accounts with an app password, read-only, checked on the phone over Android's own TLS (Outlook and Gmail sign-in waits for the Microsoft and Google app registrations).<br/>**Account security check**: seven questions about bank, email and carrier settings, answered on the phone with no network request.<br/>**Getting help**: Show support details lists a fixed set of facts (app version, protection mode, institution list dates, settings) and never message content; copied only on tap.<br/>**Company directory** from a company's device management (managed configuration), for the small business edition below.<br/>On an Android 14 emulator (simulated device, not a real phone) the full on-device suite passed 47 of 47 with the services running (`docs/evidence/android-emulator-run-2026-12-25.log`).<br/>Says on the home screen when the institution list is out of date, and lists open-source licences |
| **iPhone** | SentinelKit engine; Messages filter (impersonation goes to Junk, proven senders to Transactions); Call Directory labels; Safari Link Guard; Inbox Check; Verify Caller; Challenge a caller.<br/>**Share extension**: shared links, shared text and **screenshots** (read on the phone with Apple's Vision framework, offline) are checked without quoting the text.<br/>**Family Guardian** screens for both roles, with today's summary, Stop, and alerts queued while offline.<br/>**Also**: Call Directory blocking list, a QR scanner, panic help with the verified numbers from the signed registry, Household (a caregiver pairs with several people), local notifications for new mail and the weekly report.<br/>Tested in CI on macOS and the iOS Simulator, and on a Mac in the iOS Simulator: 131 SentinelKit tests run, 112 passed, 19 skipped (they need a signed app host), 0 failures, including the worked example and an erasure status with RAM locking on Apple silicon (`docs/evidence/m4/`). Not yet run on a real iPhone. iPhone gives apps no carrier caller ID result. Says when the institution list is out of date (written and unit tested; not yet built in CI). Privacy manifests declare no tracking and the one data type it sends, not yet confirmed by an App Store upload (`docs/APP-PRIVACY.md`).<br/>**Safe code and fraud team alerts** now use the member's own enrollment credential, as on the desktop: the safe code is checked on the phone, and an alert carries a keyed proof and an anonymous per-minute tag, so two members get different proofs (`docs/evidence/m4/ios-member-credential-tests.log`). Caller verification on iPhone still checks only on the phone, until the Secure Enclave device key is built. Also an **Account security check** section (written, compiled only when CI returns) |
| **Desktop** (Windows, macOS, Linux) | **Checks**: messages and links, clipboard Link Guard, and on Windows **screenshots** copied to the clipboard (read with the text recognition built into Windows, offline; picture copies are zeroed).<br/>**Email**: **Inbox Check** (read-only, through Sentinel's own small IMAP client that caps each response at 64 MB and zeroes what it read; uses the email provider's DKIM and DMARC results), **new-mail watching with notifications**.<br/>**Calls**: Verify Caller, a **live voice check during calls** for AI-cloned voices, a voice challenge and family code word.<br/>**Also**: safe code, panic help and fraud team alerts; Family Guardian with caregiver mode (one pairing per role), enrollment links and guardian, report and mailbox keys kept in the OS key store (Credential Manager, Keychain or Secret Service; a Linux desktop with no keyring falls back to a file and says so), installers built in CI. Says when the institution list is out of date, and lists open-source licences. An **Account security check** card and a **Getting help** section with the same closed support details as Android.<br/>**Subscription screens** (subscribe monthly or yearly, manage subscription) on top of the Stripe service path; not yet run against a Stripe account. Gmail and Outlook sign-in for Inbox Check is started but not usable until the Google and Microsoft app registrations exist |
| **Browser extension** (Chrome, Edge, Brave, Firefox) | Replaces an impersonating page with a warning and leaves the institution's real site alone. Uses the desktop app as its engine |

### For institutions

| Component | What it does |
|---|---|
| **Contact beacon service** | The institution records each real call or message, and member devices can privately ask "did you really contact me?" without revealing who asked. The service publishes a signed list of fingerprints every minute, never numbers or names |
| **Institution API** | **Routes**: enroll, unenroll, record contacts, issue Sender Passes, issue a member's **two-way safe code** (`POST /v1/safe-code`), read the fraud desk's **member alert feed** (`GET /v1/alerts`), **verify a caller** (`/v1/member-verify`), check a **Sentinel Signal** (`POST /v1/signal/check`), and pause the service (`POST /v1/pause`).<br/>**Access control**: each system's API key is limited to its routes, with a per-key rate limit; unknown keys are limited to 30 a minute per institution and recorded. A **hash-chained audit log** records the status each caller got; protecting it against whoever holds the log file needs signed checkpoints or an outside anchor (not built yet, finding F-13).<br/>**Contract**: an **OpenAPI 3.1 contract** that CI checks route by route.<br/>**Clients**: Python and JavaScript libraries |
| **Connectors (no code at the institution)** | A credit union's Twilio account or call-centre platform records each call or text through its own webhook settings. Twilio events are checked with Twilio's signature (against Twilio's published test vectors); other platforms map their fields in a configuration file. Members are found by phone through keyed hashes given at enrollment, never the number itself. Tested end to end to the member's device. Not built yet: a run against a live Twilio account, and connectors checked against named call-centre platforms' real accounts |
| **Member alerts and safe codes** | The fraud desk receives "is this really you?" and "I think I've been scammed" alerts with its own member reference and no message, number or name; the Sentinel service forwards them without anything identifying and cannot link two alerts. An agent reads a six-digit safe code (valid about 90 seconds) that the member checks in the app. An alert can never make a phone show CONFIRMED. Not yet used with a real fraud team or on a real call (`docs/MEMBER-ALERTS.md`, `docs/SAFE-CODE.md`) |
| **Caller verification for contact centers** | Stops account takeover by a caller who has the member's details, password and SIM-swapped number: the agent's screen gets a six-digit code to read out, the member approves on the enrolled phone with a device key behind biometric or PIN, and the agent sees VERIFIED or NOT VERIFIED with one reason code (for example `wrong-member`, `device-too-new` for a key registered under 72 hours ago, or `member-reports-inbound-call`). Built in the core, institution service, Sentinel service and Android. Not built yet: iPhone and desktop screens, hardware key attestation, contact-center integrations, a run on real phones; a member talked into approving a relayed code still passes (`docs/CALLER-VERIFICATION.md`) |
| **Sentinel Signal** | A signed, single-use "this member is under scam pressure right now" (none, elevated or high, with one category) that the institution's app can attach to a payment request for its fraud engine. No message, number, name or link; valid 5 minutes; a missing or refused signal reads `unknown`, never none. Built in the core and institution service. Not built yet: sending it from the apps or SDK, any measurement on real data (`docs/SENTINEL-SIGNAL.md`) |
| **Android SDK** | A library module an institution's own Android app can embed: checks, Link Guard, enrollment, safe code, panic routes and caller verification, with no background work. **Ask before sending money**: before a payment the institution's app gets only a yes or no caution with signals from a fixed list (payee seen in a scam Sentinel warned about, a call in progress, remote control active), never a message, number or name; Sentinel never blocks the payment (`transferCheck` on Android, `TransferCheck.ask` in SentinelKit). A **sample banking app** shows it; its on-device test passes on an Android 14 emulator. Not yet run on a real phone. Not built yet: the iPhone sample, size and battery measurements, a pilot institution's own app (`docs/SDK.md`, `docs/CHANGE-ORDERS.md`) |
| **Breach containment** | A breach of the institution, its calling vendor or Sentinel cannot reach members through their phones: phones refuse oversized or over-long beacons, so a stolen signing key can do no worse than the honest worst case; an **emergency stop** signed by an offline key revokes a stolen key on phones within a minute; per-member limit (20 contacts an hour), spike pause, and a kill switch that only the host can undo; a security event feed with no member data.<br/>**Member secrets sealed at rest**: the service's state file is sealed with AES-256-GCM under a key kept in its own file and bound to the institution, saved on every enrollment, unenrollment and device key before the route answers, and per institution in multi-tenant mode; a file that does not open stops the service and is never overwritten; the sealing key can be changed with one restart.<br/>**Signing keys in an HSM** over PKCS#11, for the institution's key and its automated assistants' keys: made and used inside the token, imported or extractable keys refused, and a signing failure answers 503 with nothing signed another way. Tested on SoftHSM only.<br/>Not built yet: an HSM at the host, member secrets in the institution's own database with the sealing key in its key management, and the registry root key ceremony (`docs/BREACH-CONTAINMENT.md`) |
| **Fail safe when offline** | The engine needs no network to start or check. If the service cannot be reached past the registry's life, the phone keeps protecting on the last verified registry but vouches for nothing: genuine contacts are warned about and beacons answer cannot confirm. The desktop, Android and iPhone apps say on screen that the institution list is out of date (the iPhone notice is not yet built in CI) (`docs/RESILIENCE.md`) |
| **Daily counts for monitoring tools** | A read-only report key pulls one record per completed day (`GET /v1/report`): counts of enrollments, contacts by channel, passes, safe codes, member alerts and security events, as JSON, JSON lines, CEF or a Splunk HTTP Event Collector batch. Counts only, from the institution's own service, never from members' phones; counter names come from a fixed list and counts of 1 to 4 are suppressed. Not built yet: a run against a real SIEM instance (each ingestion path is marked to verify), pushing on a schedule, counts kept across a restart (`docs/INSTITUTION-EXPORT.md`) |
| **Verified assistants** | An institution can list up to 16 automated assistants in the registry, each with its own key, channels and a fixed list of what it may ask for. A proven assistant shows as the institution's verified assistant; a message calling itself the institution's assistant without proof, or a proven assistant asking outside its list (for example for a one-time code), is contradicted; a revoked assistant is refused offline. Built in the engine, service, clients and the Android and desktop wording. Not built yet: the assistant's name on iPhone, and use by a real institution's assistant (`docs/AGENT-CONTACT.md`) |
| **Alongside enterprise security** | Sentinel protects members on their own devices and works alongside an institution's zero-trust and endpoint vendors, replacing none of them; the apps contain no software of those vendors (`docs/ENTERPRISE-COEXISTENCE.md`) |
| **Multi-tenant hosting** | One service hosts many institutions. Each has its own signing key, API keys, audit log, customer data and branding, kept apart and tested: one institution's key gets 401 (rejected) on another's routes |
| **White label as configuration** | Each institution's branding (name, logo, colours, fonts, support links, email sender name, and text in English and Spanish) is configuration, not code.<br/>The default is *Sentinel by K6 Labs*. White label is **off unless turned on**, and turning it on or off needs no new app release or restart.<br/>Branding is refused if its colours fail the WCAG AA readability standard or any text is missing |
| **Pilot test environment** | One command starts a test institution, the Sentinel service, the oblivious relay and two devices. The institution's real call shows CONFIRMED; a spoofed call from the same number shows NOT CONFIRMED. The institution sees nothing that identifies a device. 11 of 11 checks pass in CI |
| **Security package** | Architecture and data-flow diagrams, data inventory, cryptography, and security questionnaire answers drawn from the code (`docs/pilot-package/`) |
| **Deploy package** | One container image for the service, oblivious relay and beacon service, a compose file with TLS, registry update and incident steps (`docs/OPERATIONS.md`), built and tested in CI. Queued guardian alerts and threshold intel are kept across restarts in a sealed state file (AES-256-GCM, key in its own file; a file that does not open stops the service). On one desktop PC, not yet on a host: a backup and restore drill passed 17 of 17, an incident drill 14 of 14, and a load test, after fixing the two failures it found (F-28), ran 1.46 million ring-time checks through the oblivious relay in 5 minutes with 0 errors. A support runbook says what support can and cannot see (`docs/SUPPORT.md`). Not built yet: a host and domains, an independent relay operator, alerting and on-call, an HSM at the host (the signing code for it is built), support channel and staff (`docs/OPERATIONS.md`) |
| **Audit preparation** | Packs ready for independent auditors (`docs/audit/`): cryptography and app test packs, a request for proposal, and our own OWASP MASVS and ASVS self-assessments. Published test vectors run as tests: NIST ACVP ML-DSA (30), Wycheproof ECDSA P-256 (262) and AES-256-GCM (66). Our own black-box test of the services: 106 probes, 0 failed. These are self-assessments, not certifications; no audit firm is hired yet |
| **Small business edition** (staff protection, change order 12) | Built in the core, the institution service and Android: a signed **company directory** checked on the employee's phone (a call or message claiming the help desk or finance from another number is contradicted, and any bank-detail change is at least a warning), loaded from device management with a pin and an emergency stop; **help-desk caller verification** pull only (the agent reads a code, the employee's enrolled device signs the answer with a device-bound key; service side and statement formats built, phone screens not yet) with a locked-down help desk page; staff risk levels from a closed list of events, sent to the company's identity tools as Shared Signals tokens by poll only; monthly staff reports with counts of 1 to 4 suppressed; report to security with no free text; the employee's own record of risk alerts and appeals through the help desk. The employee notice is a draft for the company's counsel. The managed configuration test passes on an Android 14 emulator. Not built yet: the employee screens and work device keys on phones and Windows, key attestation checked against platform roots, the IP attorney review, a small business pilot customer (`docs/CHANGE-ORDERS.md`, `docs/workforce/`) |

### Beyond the milestones

| Piece | What it does |
|---|---|
| **Device safety** | Checks the phone or computer itself: remote-access tools, banking-malware permissions, root, screen lock, updates, malware protection, firewall and disk encryption. Warns of a **scam in progress** when a remote-access tool or screen sharing is active during a call. A password leak check sends only a 5-character hash prefix, through the service and relay. Real run on a Windows PC and the Android emulator; iPhone code tested in CI only (`docs/SHIELD.md`) |
| **Verified contact standard** | A draft open specification (`docs/spec/verified-contact.md`, draft 0.1, not submitted anywhere) and a library for a federated registry: 2 of 3 signers, an RFC 9162 transparency log checked against the Certificate Transparency vectors, and witness cosigning, all checked offline on the device. The engine, app interface, relay route and operator tooling are built: a device accepts a newer release only if it extends the log it already saw, refuses forged, unlogged, rolled-back and forked releases, and keeps its checkpoint across restarts. A **conformance suite** of 31 signed cases gives the answer a conforming device must give for registries, Sender Passes, beacons and stop notices (`docs/spec/conformance.md`); it shows consistency only, since no second implementation exists yet. Not built yet: the apps still use the single root until the other signers and witnesses exist, witnesses as separate services, and log monitoring |
| **Verified-sender network** | Any organization that contacts consumers (a utility, hospital or retailer, not only banks) can enroll itself, prove its domains and numbers, pass a 90-day domain age, identity and name-collision check, and be listed in the next signed registry; its spoofs then show as not confirmed. A domain that stops serving its proof drops out of the next export. Built in the Sentinel service and tested with fakes for the web, text provider, RDAP and GLEIF. Not built yet: a text provider account, billing, an applicant page, and any real organization enrolled (`docs/SENDER-NETWORK.md`) |
| **Continuous assurance** | Coverage-guided fuzzing with 15 targets over every parser that reads outside bytes, scans for secrets, undocumented `unsafe` code, app permission drift, insecure storage, licences and cryptography in use, and mutation testing of the security modules. Helpers may only open drafts for a person to review. First results: 854,608 fuzz inputs, one real defect found and fixed (F-22), one test gap found and fixed (F-21). Every one of the 55 `unsafe` sites now states why it is sound (F-20, fixed; the review found and fixed an undeclared register, F-24), and crates without `unsafe` forbid it. A dependency advisory check (`cargo audit`) fails on any unreviewed advisory: its first run patched the post-quantum signature library (F-23). The new IMAP client's fuzz target found a crash in its response parser before merge (F-25, fixed). Run on the development PC; not built yet: a dedicated runner, and advisory checks for Android libraries (`docs/ASSURANCE.md`) |
| **Threat desk** | A daily job reads public scam and fraud reports, writes test cases for new threats (fictional institutions only, scams plus legitimate controls, kept as regression tests) and opens any countermeasure as a draft for review. Nothing it builds reaches a phone until a person approves it (`docs/THREAT-DESK.md`) |
| **Desktop subscriptions** | Stripe checkout, webhook and a signed subscription token checked offline, on the service and core, tested against a fake Stripe (`docs/BILLING.md`). The desktop app's subscription screens are built. Not built yet: a Stripe sandbox run, the price and trial decisions, Google Play and App Store billing |
| **Built, hidden until an outside step** | Behind release switches, each waiting on what is named: a **breach exposure check** for email and phone (only 6 of 64 hash characters leave the phone, through the oblivious relay; test data only until a breach data licence), **silence reported scam numbers** (on the published list or not, no score; a proven caller is never silenced; IP attorney review), **post-call review** (three yes or no answers after a call join the scam chain; legal review), and a **credit monitoring referral** card (a partner agreement). An Android **reproducible build check** built the shared core library and the unsigned release APK twice on one PC with identical results; the two-machine comparison is still to do (`docs/CHANGE-ORDERS.md`) |

### Privacy infrastructure

| Piece | What it does |
|---|---|
| **Oblivious relay** (Oblivious HTTP, RFC 9458) | Devices fetch beacons, the registry and scam intel through a relay, so neither the institution nor Sentinel learns which device asked |
| **Signed registry** | Lists institutions with their domains, numbers and keys, signed with **hybrid P-256 + ML-DSA-65 (post-quantum)** signatures. Older registry versions and revoked keys are refused, even offline. On an Android emulator kept offline while a release revoking an institution's key was published, the phone refused that institution's next beacon once it synced (`docs/evidence/m3/`); not yet run on a real phone |
| **Family Guardian relay** | Each alert is signed by the device, encrypted so only the guardian can read it, and padded to one size, so the relay cannot tell an alert from a summary |
| **Guardian range proofs** | Each daily summary carries a **zero-knowledge proof (Bulletproofs)** that the counts fall in a range (none, 1 to 4, 5 to 19, 20 or more), tied to that guardian and that alert so it cannot be reused. The largest alert is 3,355 of 4,096 bytes. On a PC a proof takes about 0.29 s to make and 0.16 s to check |
| **Threshold intel** | A scam store or scam number is published only after enough independent reporters agree. Reports count only from keys at least a day old, and only once per network. Reporters register with proof of work. Tested with k = 3: a scam store's or scam number's fingerprint reported by 2 devices stays unpublished after 0 to 30 days, a repeat report from the same device does not count, and the third device publishes it (`docs/evidence/m5/`). Message senders (text short codes and sender IDs, and exact email addresses, never a whole domain) are reported and flagged the same way, never for a proven sender. Not built yet: a report-sender button on iPhone |
| **Watchtower** | Turns public breach news into signed threat advisories every six hours. An advisory ships only if it holds no legitimate message in the test library |

---

## Measured results

Every figure below comes from a command in this repository, and each row says whether the data is real, synthetic or modeled.

| Test | Result |
|---|---|
| **Real genuine texts**: SMS Spam Collection, 2,351 genuine texts never trained on | **0.3% warned, 0% held** (targets: 5% and 1%) |
| **Real spam**: same set | 87% flagged |
| **Real phishing texts never trained on**: SMS Phishing Dataset, CC BY 4.0 | **88% flagged**; genuine texts 0.6% warned |
| **Real texts impersonating US registry institutions**: IMC 2025 smishing dataset, 390 reported texts | **85% flagged** as published. 94% with the dataset's redacted links restored (modeled) |
| **Same set, held-out half (189 texts), with the senders the dataset records**, after adding the USPS short code | Held as published: **25.9% before, 36.5% to 39.2% after**; flagged unchanged at 84.7%. USPS texts held: 23 before, 43 to 48 of 55 after. Real genuine texts unchanged (8 of 2,351 warned, none held). Not measured: genuine USPS texts in the field |
| **Synthetic** held-out scam sets | Set 1: 13 of 13 caught; set 2: 95% caught; no legitimate message held |
| **Worked example** from the solution design: scam text, spoofed call, lookalike link, guardian, and controls | **88 of 88 checks pass**, run on the Android app (emulator) and the desktop app (`docs/evidence/m1/core-recordings.log`) |
| **Erasure on real ARM64 hardware** | Apple Silicon: 62 of 62 checks, no data left behind. Pixel 9, Galaxy S24 and moto g(30): all pass, with read-back in locked memory |
| **Injected erasure faults** (zeroing skipped or partial) | Both caught by the read-back and refused |
| **Memory dump after the chain window** (Windows, full-memory dumps) | **0 earlier chain tokens in 10 of 10 runs** once the rotating key's window ended, and none of the planted message text, link or numbers; a control dump while the key is live finds all 5 tokens. The first runs found 1 to 3 tokens left in 7 of 10 runs (finding F-26, fixed: token lists are now wiped when freed) |
| **Network capture** (Android 15 emulator, about 15 minutes) | While texts and calls arrived, Sentinel sent nothing; when the person checked a link, only the bare site name left, as disclosed. 232 search patterns found nothing else, and a planted control was caught. Not yet run: a full test day on a real phone |
| **Guardian device review** (Android 15 emulator) | The guardian received the worked example's alert through the Sentinel service and oblivious relay; its stored settings, key store entries and screen held none of the scam's wording, institution name, link or numbers, and a planted control was found. Not yet run on two real phones |

> [!NOTE]
> **Voice clone detection is still in progress.**
> - **Shipped model (v3):** catches about 50% of unseen synthetic voices in the ASVspoof 2019 benchmark at 0.2% false alarms. That is below the signed target of 80% caught at 2% false alarms, and the model does not carry over to modern commercial voices.
> - **v5 (fine-tuned speech models, not adopted):** the best caught 98% of unseen voice clones on its blind test, but flagged 3.3% (clean) to 16% (phone band) of real meeting and public speech, above the 2% limit.
> - **v6 (more real room and phone-line speech, not adopted):** real speech flagged on its blind test fell to 1.3% to 2.5%, but only 47% to 59% of clones from an unseen cloning system were caught.
> - **v7 (zero-shot clones in training, not adopted):** caught 94.5% to 95.7% of clones from an unseen cloning system but flagged 2.2% to 4.0% of real speech on its blind test, above the 2% limit.
> - **v8 (random band limiting in training, not adopted):** flagged 15.7% to 17.0% of real speech on its blind test. Most of that came from a fault in our own data preparation (finding F-30: 79 of 200 real earnings-call clips were decoded as clipped square waves); decoded correctly, v8 still flags 11.0% of real earnings calls, so real phone-band call audio is the open problem.
> - **Against the signed target** (at least 80% caught with at most 2% of real speech flagged, held-out ASVspoof 2019, clean): the shipped v3 does not meet it. v6, v7 and v8 meet it as written (97.9%, 97.6% and 97.4% caught at 0.0% flagged) but fail our stricter blind-test rule, so none is adopted and the milestone 5 voice item is not met.
> - **How they were judged:** plan, data and adoption rule were committed before training, and each test set was scored once. v3 stays in the desktop app. Next: a plan with real phone and conference-call speech in training and a rebuilt blind set, before any further GPU spend (`docs/VOICE.md`).

---

## Quality and engineering

- **Rust core**, shared by every platform through UniFFI bindings (Kotlin, Swift and the desktop app).
- **CI on every push**, on Linux, Windows and macOS (Apple Silicon):
  - **Code checks:** formatting, lint with warnings as errors, all tests, injected erasure faults, and the worked example run repeatedly.
  - **Formats:** data formats rechecked by a separate Python implementation.
  - **Institution side:** client libraries against the real service, and the pilot environment.
  - **Desktop:** installers built and self-tested on all three systems.
  - **End to end:** the browser extension in real Chromium, Inbox Check against a real mail server, Family Guardian and Shop Check over HTTP and through the oblivious relay.
  - **Mobile:** the Android emulator suite and the iOS Simulator tests.
  - GitHub Actions is paused until 1 January 2027; changes merged since then were checked with the full gate on a local PC, and their Android emulator and iOS tests run when CI returns.
- **Findings register** (`docs/FINDINGS.md`) records every defect found in our own work, with evidence and the fix. A finding is closed only when counted CI runs show the fix held.
- **Hardening:** enrollment links from outside the app must be signed by the institution with a key the registry lists and be current, so a link sent by a scammer cannot replace an enrollment (finding F-19, fixed on Android, iPhone and desktop; the phone paths run on CI when it returns). An attack-surface inventory (`docs/ATTACK-SURFACE.md`), a security posture summary (`docs/SECURITY-POSTURE.md`) and a reporting policy (`SECURITY.md`). A reproducible build check: on Windows, the command-line tool and both services built twice came out byte for byte identical once header time stamps and symbol tables are stripped; shipped builds are not yet stripped that way, and Linux and macOS are not yet checked.
- **Open-source notices** in every app (Android, iPhone, desktop), generated from the third-party code actually built into each, with a scan that fails when they fall out of date. MPL-2.0 wording awaits counsel's review before launch.
- **Threat model** covering 36 threats (`docs/THREAT-MODEL.md`), versioned data formats (`docs/FORMATS.md`), and a claims map that ties each design step to its code and notes any differences (`docs/CLAIMS-MAP.md`).

---

## Status

Overall: about **68%** of milestones 1 to 5, weighted by each milestone's value ([docs/MILESTONE-STATUS.md](docs/MILESTONE-STATUS.md)). The percentages measure build progress; formal sign-off is tracked separately in the status file.

| # | Milestone | Built |
|---|---|---|
| 1 | Design lock and feasibility tests | 70% |
| 2 | Shared core, Android and desktop | 70% |
| 3 | Contact beacon and institution toolkit | 80% |
| 4 | iOS app | 55% |
| 5 | Guardian, threshold intel, VoIP voice | 70% |
| 6 | Audit, pilot and launch | 25% |

Change orders 1 to 16 are optional work outside these percentages; the status of each is in `docs/CHANGE-ORDERS.md`. Merged code is not an authorization: each change order is authorized separately.

Milestone 1 is now scored against the 10 items of its sign-off checklist (none signed yet; 3 have complete evidence). Its evidence pack is in `docs/evidence/m1/`: a CI pipeline log, recordings of the shared core in the Android and desktop apps (iPhone still to record), a key ceremony procedure rehearsed on SoftHSM (`docs/KEY-CEREMONY.md`), and filing and hosting packages (`docs/STORE-ACCOUNTS.md`, `docs/HOSTING-AND-HSM-OPTIONS.md`).

Evidence packs for milestones 2, 3 and 5 map every sign-off item (`docs/evidence/m2/`, `m3/`, `m5/`). Met: the memory dump (milestone 2), the revocation honored by a phone that was offline (milestone 3, emulator), the guardian device review (emulator) and the threshold test (milestone 5). Partly met or open: the network capture over a full day on a real phone, real-phone runs, Play approval, delivery to a pilot institution, and the voice target.

These items need outside parties rather than code:
- the Google Play organization account and Play approval;
- the Apple Developer account, which unblocks iPhone device tests, Live Caller ID and TestFlight;
- a pilot institution;
- hosting;
- the external audit.

---

## Repository map

```
crates/
  sentinel-core        the engine: claims, proofs, chain, interlock, guardian, weekly report
  sentinel-erasure     locked arena, domain allocator, erase-before-settle gate, key store
  sentinel-trust       P-256, ML-DSA-65, hybrid signatures, registry, Sender Pass
  sentinel-zk          zero-knowledge range proofs (Bulletproofs) for guardian summaries
  sentinel-ffi         UniFFI surface for Android, iOS and desktop
  sentinel-beacon-svc  institution service: beacon, API, audit log, tenants, branding
  sentinel-branding    per-tenant branding and white label configuration
  sentinel-relay-svc   guardian relay, threshold intel, weekly reports, OHTTP gateway
  sentinel-oblivious   Oblivious HTTP (RFC 9458)
  sentinel-mail        read-only IMAP Inbox Check and new-mail watching
  sentinel-watchtower  signed threat advisories from public breach news
  sentinel-shield      device safety: remote access, device posture, password leak check
  sentinel-cli         sentinel demo | check | faults | registry
third_party/           mail-parser with a two-line memory patch (SENTINEL-PATCH.md)
android/               Android app (Kotlin, Compose) and the sentinel-sdk library module
apple/                 SentinelKit and the iPhone app with its extensions
desktop/               Tauri desktop app for Windows, macOS and Linux
browser-extension/     Link Guard for Chrome, Edge, Brave and Firefox
clients/               Python and JavaScript institution client libraries
registry/              US starter registry (50 institutions)
fuzz/                  fuzz targets, seed corpus and stored crash inputs
deploy/                container image, compose file and TLS proxy settings for hosting
docs/                  feature docs, status, threat model, pilot package
```

## Try it

You need Rust; the toolchain version is pinned in `rust-toolchain.toml`. On Windows with the GNU toolchain, put MinGW on `PATH` first.

```
cargo run --release -p sentinel-cli -- demo
cargo run --release -p sentinel-cli -- check --channel sms --from "+1 555 0199" --body "Harbor Financial: unusual activity, call 555-0100"
cargo run --release -p sentinel-cli --features fault-injection -- faults
cargo run -p sentinel-beacon-svc -- --tenants-file crates/sentinel-beacon-svc/sandbox/tenants.json
```

## Documentation

| Topic | Doc |
|---|---|
| Institution service, API, tenants and connectors | [BEACON-SERVICE](docs/BEACON-SERVICE.md) |
| Family Guardian, Household and range proofs | [GUARDIAN](docs/GUARDIAN.md) |
| Safe code, panic help and member alerts | [SAFE-CODE](docs/SAFE-CODE.md), [MEMBER-ALERTS](docs/MEMBER-ALERTS.md) |
| Breach containment, offline behaviour, enterprise security | [BREACH-CONTAINMENT](docs/BREACH-CONTAINMENT.md), [RESILIENCE](docs/RESILIENCE.md), [ENTERPRISE-COEXISTENCE](docs/ENTERPRISE-COEXISTENCE.md) |
| Verified contact specification, conformance suite, threat desk | [verified-contact](docs/spec/verified-contact.md), [conformance](docs/spec/conformance.md), [THREAT-DESK](docs/THREAT-DESK.md) |
| Daily counts export, verified assistants | [INSTITUTION-EXPORT](docs/INSTITUTION-EXPORT.md), [AGENT-CONTACT](docs/AGENT-CONTACT.md) |
| Caller verification, Sentinel Signal, SDK, verified-sender network | [CALLER-VERIFICATION](docs/CALLER-VERIFICATION.md), [SENTINEL-SIGNAL](docs/SENTINEL-SIGNAL.md), [SDK](docs/SDK.md), [SENDER-NETWORK](docs/SENDER-NETWORK.md) |
| Security posture, attack surface, continuous assurance | [SECURITY-POSTURE](docs/SECURITY-POSTURE.md), [ATTACK-SURFACE](docs/ATTACK-SURFACE.md), [ASSURANCE](docs/ASSURANCE.md) |
| Inbox Check and new-mail watching | [MAIL](docs/MAIL.md) |
| Verify Caller | [VERIFY-CALLER](docs/VERIFY-CALLER.md) |
| Oblivious relay | [OBLIVIOUS-RELAY](docs/OBLIVIOUS-RELAY.md) |
| Scam stores and threshold intel | [SHOP-CHECK](docs/SHOP-CHECK.md) |
| On-device scam model and real-text results | [MODEL](docs/MODEL.md) |
| Voice clone detection | [VOICE](docs/VOICE.md) |
| Device safety | [SHIELD](docs/SHIELD.md) |
| Hosting and operations, desktop subscriptions | [OPERATIONS](docs/OPERATIONS.md), [BILLING](docs/BILLING.md) |
| Support, audit preparation | [SUPPORT](docs/SUPPORT.md), [audit](docs/audit/) |
| Change orders, small business edition | [CHANGE-ORDERS](docs/CHANGE-ORDERS.md), [workforce](docs/workforce/) |
| Android, desktop, browser extension | [ANDROID](docs/ANDROID.md), [DESKTOP](docs/DESKTOP.md), [BROWSER-EXTENSION](docs/BROWSER-EXTENSION.md) |
| Threat model, formats, secrets at rest, iPhone privacy | [THREAT-MODEL](docs/THREAT-MODEL.md), [FORMATS](docs/FORMATS.md), [SECRETS-AT-REST](docs/SECRETS-AT-REST.md), [APP-PRIVACY](docs/APP-PRIVACY.md) |
| Pilot security package | [pilot-package](docs/pilot-package/) |
| Status and design mapping | [MILESTONE-STATUS](docs/MILESTONE-STATUS.md), [CLAIMS-MAP](docs/CLAIMS-MAP.md), [FINDINGS](docs/FINDINGS.md) |

## Engineering rules

- Nothing that inspects content runs outside the erasure gate. A result leaves the gate only after the read-back passes.
- Every refusal carries a reason code, and tests check the code.
- No claim of hardware protection this build does not have: the arena is locked RAM, not encrypted memory.
- Accuracy figures come from data never tuned on, and are labelled real, synthetic or modeled.
- Code taken from Project ROBZ is listed in [docs/PROVENANCE.md](docs/PROVENANCE.md), and a security fix to that code lands in both projects.
