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
| **Android** | **Call screening at ring time**: block, silence or warn. On real phones the slowest screening took **11.5 ms of Android's 5,000 ms limit**.<br/>**Messages**: text warnings, chat app notifications.<br/>**Links**: **Link Guard**, an on-device DNS filter that stops scam, lookalike and reported sites in every app; a QR scanner that checks links before opening them; share-to-check.<br/>**Also**: Verify Caller, enrollment with an institution, reporting a scam number, the weekly report, and **Family Guardian** in both roles with background alerts |
| **iPhone** | SentinelKit engine; Messages filter (impersonation goes to Junk, proven senders to Transactions); Call Directory labels; Safari Link Guard; Inbox Check; Verify Caller; Family Guardian |
| **Desktop** (Windows, macOS, Linux) | **Checks**: messages and links, clipboard Link Guard.<br/>**Email**: **Inbox Check** (read-only IMAP using the email provider's DKIM and DMARC results), **new-mail watching with notifications**.<br/>**Calls**: Verify Caller, a **live voice check during calls** for AI-cloned voices, a voice challenge and family code word.<br/>**Also**: Family Guardian, secrets kept in the OS key store, installers built in CI |
| **Browser extension** (Chrome, Edge, Brave, Firefox) | Replaces an impersonating page with a warning and leaves the institution's real site alone. Uses the desktop app as its engine |

### For institutions

| Component | What it does |
|---|---|
| **Contact beacon service** | The institution records each real call or message, and member devices can privately ask "did you really contact me?" without revealing who asked. The service publishes a signed list of fingerprints every minute, never numbers or names |
| **Institution API** | **Routes**: enroll, unenroll, record contacts, issue Sender Passes.<br/>**Access control**: each system's API key is limited to its routes, with a per-key rate limit and a **tamper-evident audit log**.<br/>**Contract**: an **OpenAPI 3.1 contract** that CI checks route by route.<br/>**Clients**: Python and JavaScript libraries |
| **Multi-tenant hosting** | One service hosts many institutions. Each has its own signing key, API keys, audit log, customer data and branding, kept apart and tested: one institution's key gets 401 (rejected) on another's routes |
| **White label as configuration** | Each institution's branding (name, logo, colours, fonts, support links, email sender name, and text in English and Spanish) is configuration, not code.<br/>The default is *Sentinel by K6 Labs*. White label is **off unless turned on**, and turning it on or off needs no new app release or restart.<br/>Branding is refused if its colours fail the WCAG AA readability standard or any text is missing |
| **Pilot test environment** | One command starts a test institution, the Sentinel service, the oblivious relay and two devices. The institution's real call shows CONFIRMED; a spoofed call from the same number shows NOT CONFIRMED. The institution sees nothing that identifies a device. 11 of 11 checks pass in CI |
| **Security package** | Architecture and data-flow diagrams, data inventory, cryptography, and security questionnaire answers drawn from the code (`docs/pilot-package/`) |

### Privacy infrastructure

| Piece | What it does |
|---|---|
| **Oblivious relay** (Oblivious HTTP, RFC 9458) | Devices fetch beacons, the registry and scam intel through a relay, so neither the institution nor Sentinel learns which device asked |
| **Signed registry** | Lists institutions with their domains, numbers and keys, signed with **hybrid P-256 + ML-DSA-65 (post-quantum)** signatures. Older registry versions and revoked keys are refused, even offline |
| **Family Guardian relay** | Each alert is signed by the device, encrypted so only the guardian can read it, and padded to one size, so the relay cannot tell an alert from a summary |
| **Guardian range proofs** | Each daily summary carries a **zero-knowledge proof (Bulletproofs)** that the counts fall in a range (none, 1 to 4, 5 to 19, 20 or more), tied to that guardian and that alert so it cannot be reused. The largest alert is 3,355 of 4,096 bytes. On a PC a proof takes about 0.29 s to make and 0.16 s to check |
| **Threshold intel** | A scam store or scam number is published only after enough independent reporters agree. Reports count only from keys at least a day old, and only once per network. Reporters register with proof of work |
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
| **Synthetic** held-out scam sets | 92% and 95% caught; no legitimate message held |
| **Worked example** from the solution design: scam text, spoofed call, lookalike link, guardian, and controls | **67 of 67 checks pass** |
| **Erasure on real ARM64 hardware** | Apple Silicon: 62 of 62 checks, no data left behind. Pixel 9, Galaxy S24 and moto g(30): all pass, with read-back in locked memory |
| **Injected erasure faults** (zeroing skipped or partial) | Both caught by the read-back and refused |

> [!NOTE]
> **Voice clone detection is still in progress.**
> - **Shipped model (v3):** catches about 50% of unseen synthetic voices in the ASVspoof 2019 benchmark at 0.2% false alarms. That is below the proposed target of 80% caught at 2% false alarms, and the model does not carry over to modern commercial voices.
> - **Next model (v5):** now training on a rented GPU. It uses a fine-tuned speech model, more varied real speech, real-room and phone-call audio effects, and a new blind test voice generator.
> - **How v5 will be judged:** the scripts and plan were committed before training, and each test set is scored once. The result will be reported as measured.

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
- **Findings register** (`docs/FINDINGS.md`) records every defect found in our own work, with evidence and the fix. A finding is closed only when counted CI runs show the fix held.
- **Threat model** covering 25 threats (`docs/THREAT-MODEL.md`), versioned data formats (`docs/FORMATS.md`), and a claims map that ties each design step to its code and notes any differences (`docs/CLAIMS-MAP.md`).

---

## Status

Overall: about **63%** of milestones 1 to 5, weighted by each milestone's value ([docs/MILESTONE-STATUS.md](docs/MILESTONE-STATUS.md)). The percentages measure build progress; formal sign-off is tracked separately in the status file.

| # | Milestone | Built |
|---|---|---|
| 1 | Design lock and feasibility tests | 95% |
| 2 | Shared core, Android and desktop | 70% |
| 3 | Contact beacon and institution toolkit | 75% |
| 4 | iOS app | 40% |
| 5 | Guardian, threshold intel, VoIP voice | 65% |
| 6 | Audit, pilot and launch | 0% |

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
  sentinel-cli         sentinel demo | check | faults | registry
android/               Android app (Kotlin, Compose)
apple/                 SentinelKit and the iPhone app with its extensions
desktop/               Tauri desktop app for Windows, macOS and Linux
browser-extension/     Link Guard for Chrome, Edge, Brave and Firefox
clients/               Python and JavaScript institution client libraries
registry/              US starter registry (12 institutions)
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
| Institution service, API and tenants | [BEACON-SERVICE](docs/BEACON-SERVICE.md) |
| Family Guardian and range proofs | [GUARDIAN](docs/GUARDIAN.md) |
| Inbox Check and new-mail watching | [MAIL](docs/MAIL.md) |
| Verify Caller | [VERIFY-CALLER](docs/VERIFY-CALLER.md) |
| Oblivious relay | [OBLIVIOUS-RELAY](docs/OBLIVIOUS-RELAY.md) |
| Scam stores and threshold intel | [SHOP-CHECK](docs/SHOP-CHECK.md) |
| On-device scam model and real-text results | [MODEL](docs/MODEL.md) |
| Voice clone detection | [VOICE](docs/VOICE.md) |
| Android, desktop, browser extension | [ANDROID](docs/ANDROID.md), [DESKTOP](docs/DESKTOP.md), [BROWSER-EXTENSION](docs/BROWSER-EXTENSION.md) |
| Threat model, formats, secrets at rest | [THREAT-MODEL](docs/THREAT-MODEL.md), [FORMATS](docs/FORMATS.md), [SECRETS-AT-REST](docs/SECRETS-AT-REST.md) |
| Pilot security package | [pilot-package](docs/pilot-package/) |
| Status and design mapping | [MILESTONE-STATUS](docs/MILESTONE-STATUS.md), [CLAIMS-MAP](docs/CLAIMS-MAP.md), [FINDINGS](docs/FINDINGS.md) |

## Engineering rules

- Nothing that inspects content runs outside the erasure gate. A result leaves the gate only after the read-back passes.
- Every refusal carries a reason code, and tests check the code.
- No claim of hardware protection this build does not have: the arena is locked RAM, not encrypted memory.
- Accuracy figures come from data never tuned on, and are labelled real, synthetic or modeled.
- Code taken from Project ROBZ is listed in [docs/PROVENANCE.md](docs/PROVENANCE.md), and a security fix to that code lands in both projects.
