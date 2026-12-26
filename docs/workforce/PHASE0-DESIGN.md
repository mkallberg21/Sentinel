# Sentinel Workforce Edition: Phase 0 design

Draft 0.1, 15 December 2026. **Design only: nothing in this document is built.** Every statement about the current product refers to code on `main` (commit `2780d1d`) or to an open branch, named where it matters. Anything missing is marked **GAP** with what closes it. Market, vendor and API statements not yet checked against the vendor's own documentation are marked **VERIFY**. Each item carries its phase: **P0** (decided now), **P1** (credit union staff pilot), **P2** (general business release).

## 1. What the workforce edition is, and is not

Sentinel proves who a contact really is (signed registry, Sender Pass, contact beacon, carrier and email authentication) and interrupts a scam while it is happening (device safety, scam in progress). Today it protects an institution's members. The workforce edition points the same core at a company's own staff, whose costliest attacks are impersonation:

| Attack | Public example | What Sentinel adds |
|---|---|---|
| Help-desk impersonation | MGM Resorts, September 2023: attackers got in after tricking the IT service desk (Bloomberg, 16 Sep 2023) | The help desk can prove the caller holds the employee's enrolled device; the employee can prove the help desk is really calling |
| Executive impersonation, deepfake video | Arup, 2024: about $25 million paid after a video call with a deepfaked CFO (CNN, 16 May 2024) | Verified identity from a device-bound key, not from face or voice |
| Vendor impersonation, bank-detail change | Common business email compromise pattern (VERIFY current FBI IC3 figures before quoting) | Any bank-detail change is verified through the company's signed directory, never through the contact details in the request |
| Stolen vendor credentials | Avant, disclosed December 2026: data accessed "using a third-party vendor's credentials", close to 11 million people affected (SecurityWeek, 11 Dec 2026) | Partial only: Sentinel can make a vendor's *contact* verifiable and can feed risk into access decisions on employees' devices; it does not see or stop a vendor logging in with stolen credentials. Say so in every brief |

**It does not replace** device management (Intune, Jamf), endpoint detection and response, email security gateways or the identity provider. It runs alongside them and, through conditional access (section 9), feeds them one extra signal. It is an app on the employee's work device, and it is always described as one (the wording rule `tests/wording.rs` on the hardening branch applies).

**It never surveils employees.** Message content, call audio, browsing and personal app data never leave the device, company-owned or not (section 4).

## 2. Architecture decisions (P0)

These are the choices that keep the member product and the workforce edition one codebase. Each is needed before Phase 1 starts.

### D1. The company directory is its own signed document, not part of the public registry

The public registry (`crates/sentinel-trust/src/registry.rs`) lists real institutions for every user. Company entries must not go there:

- `InstitutionKind` is a closed serde enum (bank, credit-union, card-issuer, brokerage, insurer, payment-app, government). Adding a kind such as `employer` or `help-desk` makes every older app reject the **whole** registry. That is a format change, not a data change.
- A help desk's direct line, an executive's mobile number and a vendor's remittance contact are confidential to the company. The public registry is public.
- Each company needs its own signing keys, revocation and emergency stop, without the Sentinel operator in the loop.

Decision: a new signed object, the **company directory** (`sentinel-trust`, new module `directory.rs`, P1):

| Field | Meaning |
|---|---|
| `format`, `tenant`, `serial`, `issued_at`, `expires_at` | As in the registry; rollback refused by serial, as `Durable` already does for the registry |
| `entries[]` | One per verified contact: `id`, `name` ("IT Help Desk", "Jane Doe, CFO"), `role` from a closed list (`help-desk`, `executive`, `finance`, `hr`, `security`, `vendor`, `other`), `numbers`, `domains`, `addresses` (exact email addresses, because staff share the company domain with attackers who compromise one mailbox), `keys` (Sender Pass and beacon keys), `safe_route` (how to reach them for real), `may_ask` (reuses the agent-contact scope list from the agent branch: code, password, payment, remote-access, card-number, personal-id) |
| `policy` | Company settings the device enforces: payment threshold, help-desk rules, conditional-access levels (section 9). Signed, so a local attacker cannot change them |
| `emergency_keys` | As for institutions (`sentinel_trust::stop`) |
| signature | By the company's directory key, held by the company (hybrid P-256 plus ML-DSA, like the registry root) |

**Trust anchor.** A device learns which directory key to trust in one of two ways. Both are decisions for the owner (section 12):

1. **Through device management (managed app configuration).** The admin pushes `tenant`, the directory key and the service address. This is good for company-owned devices. Anyone who controls the device management console controls the anchor, which is already true of everything else on a managed device.
2. **Through a signed enrollment link.** The link is signed by a key the public registry lists for the company, as the F-19 signed enrollment links do on the hardening branch. This needs the company listed publicly, which some companies will refuse.

**Engine change (P1).** The engine holds the public registry plus zero or more company directories. Directory entries are matched by the same origin logic (`origin.rs`), with ids namespaced `<tenant>/<entry>`. **A directory can never claim a public institution's name, domain or number.** If it tried, the public registry wins and the entry is refused, so a compromised company key cannot make "Chase" look verified.

### D2. The staff beacon is a second tenant on the beacon service the institution already runs

`sentinel-beacon-svc` already records contacts (`POST /v1/contacts`, connectors `POST /v1/hooks/{name}`), issues Sender Passes (`/v1/pass`) and safe codes (`/v1/safe-code`), takes member alerts (`/v1/ask`, `/v1/alerts`), and has the kill switch (`/v1/pause`), per-member limits and a hash-chained audit log.

- **P1:** the pilot credit union runs a second instance, or a second institution id, for staff (`<cu>-staff`). It has its own signing keys, its own enrollment secrets and its own API keys, so a breach of one side never vouches on the other. The help desk's dialer records outbound calls exactly as the member contact centre does. Staff then get "Verified: [Credit Union] IT Help Desk" from code that exists today (Verify caller, `docs/VERIFY-CALLER.md`).
- **P2:** a hosted multi-tenant service. It needs per-tenant keys, per-tenant audit logs, tenant isolation tests and a per-tenant kill switch. GAP: the service is single-tenant today.

### D3. A device-bound key for every enrolled employee device (new)

Today a device holds a symmetric enrollment secret per institution (`K`, kept sealed by a Keystore key; `docs/SECRETS-AT-REST.md`). The secret proves membership to the beacon. It cannot prove that *this person, on this device, right now* approved something. The workforce features need that proof (help-desk approval, payment verification, risk claims, meeting badge).

Decision (P1): each enrolled device makes a P-256 key that **cannot leave the hardware** and **needs the user's biometric or device PIN for every use**:

| Platform | Store | User check | Attestation | Status |
|---|---|---|---|---|
| Android | Android Keystore, StrongBox where present, `setUserAuthenticationRequired` | `BiometricPrompt` with device credential fallback | Key attestation chain (Google roots, checkable offline, no developer account needed: VERIFY) | GAP: no such key today |
| iPhone | Secure Enclave, access control `.userPresence` | Face ID, Touch ID or passcode | App Attest (needs the Apple developer account the owner is still obtaining) | GAP; only `LAContext` for the passcode posture check exists (`DeviceSafety.swift`) |
| Windows | TPM through the Platform Crypto Provider | Windows Hello | TPM key attestation (VERIFY) | GAP |
| macOS | Secure Enclave | Touch ID or password | GAP | GAP |

The public key is registered with the company service at enrollment and bound to the employee's identity. In P1 that binding comes from the pilot's identity provider sign-in (OpenID Connect) or from a one-time enrollment code issued by IT. In P2 it also comes from SCIM provisioning. A device with no hardware-backed store can still enroll, but it is marked `software-key` and policy can refuse it.

### D4. No push channel: the employee starts every approval

The brief asks the help desk to "send a verification challenge to the caller's enrolled device". A push to a chosen device runs into three walls:

- the energy brief (no keep-alive sockets without proof and approval);
- the missing Firebase and Apple push accounts;
- the standing patent guardrail in `docs/SHIELD.md`. Hiya US10122851B2 (active to 2037) claims a server that identifies the called device and sends it verification messages. The rule there is "never add a per-device verification endpoint".

Decision: **pull, not push.** The help desk reads a short code to the caller, and the caller enters it on their enrolled device (section 6.2). This gives the same assurance, because only the enrolled device with the user's biometric can approve. It also needs no push, and the server never chooses a device to contact. **A patent attorney should still review this flow** before P1 ships, because it is closer to that patent's subject than anything built so far.

Push may come back in P2 as an optional notification ("the help desk is waiting for you") carrying no challenge, once the push accounts exist and the attorney has cleared it.

### D5. The content boundary does not move

Every inspection still runs inside the erasure gate (`sentinel-erasure`, `Gate::inspect`), and results leave only after the read-back. The workforce edition adds **no** content export. What may leave a device is listed field by field in section 4, and each format is `deny_unknown_fields` with no free-text field. This follows the guardian rule (`guardian::AlertBody` has no string field), which is what makes it a guarantee rather than a promise.

### D6. Fixed rules, not models, for anything that touches a call

Conditional-access and scam-in-progress signals are fixed conditions: a yes or no "call in progress" from the platform, a verified or not verified result from the beacon, and a remote-access tool active or not. They never come from a model fed call audio, a transcript or the calling number. That keeps outside Hiya US20260222486A1 (pending), the guardrail recorded in `docs/SHIELD.md`, and it keeps the shield rule: "no rule here listens to a call, reads its content, or scores the calling number; 'call in progress' is a yes or no from the platform."

The voice model stays a separate, secondary signal on desktop only (section 6.4).

### D7. Fail-safe, never fail-open

Already true for members (`docs/RESILIENCE.md`, `tests/offline.rs`): with no service, the engine warns more and never shows "verified". The workforce edition keeps this and adds the access side (section 9.6): if Sentinel or the identity provider cannot be reached, the company's existing policy applies and nothing is granted because of Sentinel.

### D8. One app, two modes

The same Android, iPhone and desktop apps run member mode and work mode. Work mode switches on only through managed configuration or a staff enrollment. On a personal phone (BYOD), work mode runs only inside the work profile or as a managed app (section 7). Member mode in the personal profile stays the private consumer product, and the employer cannot see it at all.

## 3. Component map

```
 EMPLOYEE DEVICE (work profile / managed app)              COMPANY SIDE (run by the company, or hosted)
 +--------------------------------------------+            +-----------------------------------------+
 | Sentinel app, work mode                    |            | Staff beacon service (beacon-svc,       |
 |  engine: public registry + company dir.    |  beacon    |  second tenant)                         |
 |  erasure gate (all inspection here)        |<-----------|  contacts, passes, safe codes           |
 |  shield: posture, remote access, calls     |  (pull,    |  NEW: staff routes (approve, verify,    |
 |  device-bound key (hardware, biometric)    |   via      |       payment cases, risk claims)       |
 |                                            |   relay)   |  hash-chained audit log                 |
 |  leaves the device ONLY:                   |----------->|                                         |
 |   - approvals signed by the device key     |            |  -> help-desk console / ticket tool     |
 |   - risk claims (level, category, expiry)  |            |  -> identity provider (risk signal)     |
 |   - counts for aggregate reports           |            |  -> SIEM / XDR (incident signals)       |
 |   - reports the employee chose to send     |            |  -> admin console (aggregates)          |
 +--------------------------------------------+            +-----------------------------------------+
        ^  company directory (signed), policy                        ^
        |  managed app configuration (tenant, key, URL)              |
 +------+-----------------+                                  +-------+------------------+
 | Device management       |                                 | Identity provider        |
 | (Intune, Jamf)          |                                 | (Entra ID, Okta, Google) |
 +-------------------------+                                 +--------------------------+
```

The device reaches the company service through the oblivious relay where the route allows it (`docs/OBLIVIOUS-RELAY.md`), as members do. For routes that must name the employee (approvals, risk claims), the relay hides the network address but not the identity, which the company already knows.

## 4. What the employer can and cannot see

This is the core promise. It must be written into the product, the contract and the employee notice in the same words.

### 4.1 Field by field

| Data | Leaves the device? | Who receives it | Phase |
|---|---|---|---|
| Message text, email bodies, subjects, attachments | **Never** | | P0 rule |
| Call audio, transcripts, who an employee called or texted | **Never** | | P0 rule |
| Links an employee opened, browsing, DNS lookups | **Never** (Link Guard decides on the device; `DnsGuardService`) | | P0 rule |
| Personal apps, personal profile, personal accounts | **Never**; not even visible to the work profile app | | P0 rule |
| Which apps are installed | **Never** as a list. Only the fact "a remote-access tool is active", as a category, inside a risk claim | Identity provider, security team | P1 |
| Help-desk approval: approved or declined, device key id, time, reason code | Yes, when the employee approves or declines a help-desk check they started | Help desk, audit log | P1 |
| Payment verification: case id, directory entry verified against, result, approver device key ids | Yes, when the employee records a verification | Finance workflow, audit log | P1 |
| Risk claim: risk level (none, elevated, high), one coarse category, expiry, device key id, user id | Yes, when risk changes and at sign-in to a sensitive app | Identity provider; security team for "high" | P1 (pilot IdP), P2 (all) |
| Counts for reports (impersonation attempts by type, verified and unverified contacts, scam-in-progress events) | Yes, as daily counts from a fixed list, with small counts suppressed | Admin console, SIEM | P1 |
| "Report this to security" | Only if the employee taps it and confirms what is sent, which is a category and a time, plus content only if the employee explicitly attaches it | Security team | P1 |
| Device posture (screen lock, OS age, root or jailbreak, disk encryption) | As a pass or fail category inside the risk claim. Device management already reports this in more detail | Identity provider | P1 |

**Per-person data, stated plainly.** Conditional access only works if the identity provider knows *whose* device is at risk. A risk claim therefore names the employee. It says, for example, "Pat's work phone: high risk, remote access during an unverified call, 14:02 to 14:09". It never says who called, what was said or which app. Help-desk approvals and payment verifications also name the employee, because that is their purpose. **Everything else the employer sees is aggregate.** Section 12 asks the owner to confirm this boundary.

### 4.2 Draft plain-language notice for employees (P1, to be reviewed by the company's counsel)

**Superseded by docs/workforce/EMPLOYEE-NOTICE.md**, written from the built code: it drops the in-app record and one-tap appeal below until they are built (W9) and says monthly, not daily, totals.

> **What Sentinel does on your work device.** Sentinel checks whether calls, texts, emails and chats that claim to come from our help desk, our executives, our finance team or our vendors really do. It checks on your device. Your messages, calls, browsing and personal apps are never sent to us or to anyone else.
>
> **What we, your employer, can see.**
> - Totals across the company, such as "12 fake help-desk calls this month".
> - When you choose to verify yourself to the help desk, whether you approved.
> - Payment checks you record.
> - Short-lived risk alerts from your work device, such as "remote access during an unverified call". These name you and the kind of risk, but never who contacted you or what was said.
> - Anything you choose to report.
>
> **What we cannot see.** What any message or call said, who you talk to, what sites you visit, which apps you have, and anything in your personal profile or personal apps.
>
> **Your own record.** You can see every risk alert and access decision about you in the app, and appeal any of them with one tap.

## 5. Data flows

### 5.1 Verifying an incoming contact (P1, reuses member flow)

```
Help desk dialer --(records contact)--> staff beacon service --(beacon, public)--> employee device
Employee device: incoming call/text/email --> engine in erasure gate:
   company directory match? beacon confirms? Sender Pass valid? DKIM+DMARC own domain?
   --> "Verified: Harbor CU IT Help Desk"  or  "NOT CONFIRMED: this is not from the help desk"
   --> one tap: call the help desk at the directory number (safe_route)
Nothing leaves the device. Only a daily count is added to the report.
```

### 5.2 Help desk verifying a caller (P1, new)

```
1. Caller phones help desk claiming to be Pat; asks for a password reset.
2. Agent: "Verify caller" for Pat   --> service makes code 482 913 (6 digits, 3 minutes,
                                        bound to Pat and to this agent; audit entry)
3. Agent reads 482 913 to the caller.
4. Pat's enrolled device: Pat opens "Verify me to the help desk", answers
   "Did YOU call the help desk just now?"  [Yes, I called them]  [No, someone called me]
   enters 482 913 --> biometric or PIN --> device key signs
   {tenant, user, code hash, time, local risk level} --> POST /v1/staff/approve
5. Agent console: APPROVED (Pat's work phone, hardware key, 14:03)
               or NOT VERIFIED + reason: no-enrolled-device | expired | wrong-code |
                  declined | someone-called-me | key-revoked | device-at-risk
```

A voice-only caller without the device cannot complete step 4. A stolen password plus a SIM swap gives the attacker Pat's number, not Pat's hardware key or biometric. "No, someone called me" declines the check *and* raises an incident signal, because it is the pattern of an attacker relaying the code through the real employee.

### 5.3 Payment or bank-detail change (P1, new)

```
Email "from vendor": "our bank details changed" --> engine flags pretext "bank-detail change"
   (fixed phrase list, inside the gate), claim of a directory vendor without that vendor's proof
   --> employee sees: "Do not use the contact details in this message.
                       Verify by calling Acme Supplies at the directory number."
Employee calls the directory number, confirms --> "Record verification" (case id, vendor entry,
   result) signed by device key --> service.
Above the company threshold: a second verified person approves on their own device.
Service issues a signed verification receipt; the AP or wire workflow requires its id.
```

The message itself never leaves the device. The case holds the directory entry id, the action and the amount the company's workflow already knows.

### 5.4 Conditional access (P1 for the pilot IdP): see section 9.

## 6. Features

Each feature lists what exists on `main`, what is new, and its phase.

### 6.1 Verified internal contacts (P1)

- **Exists:** origin proof for calls, texts and emails (`origin.rs`); Sender Pass (`pass.rs`); contact beacon (`beacon.rs`, `sentinel-beacon-svc`); Verify caller; safe code for live calls (`safecode.rs`, `docs/SAFE-CODE.md`); safe routes (`SafeRoute`). Chat apps are checked from notifications on Android (`ChatNotificationListener`); the iPhone cannot read other apps' messages.
- **New (P1):**
  - the company directory (D1);
  - "Verified: [Company] [Role]" wording;
  - an executive-name rule. A claim to be a directory person from an address or number not in their entry is contradicted, but **only with an ask or pressure**, because executives' names are ordinary names (the F-7 lesson: real names are ordinary words). Friend-text controls are needed, as in `tests/us_starter.rs`;
  - a one-tap "contact the real person" built from `safe_route`.
- **Not covered:** Slack, Teams and Zoom chat *inside* their desktop apps. There is no notification hook Sentinel reads on desktop today. GAP; P2 through the meeting and chat integrations.

### 6.2 Help-desk caller verification, both directions (P1)

- **Inbound** (help desk verifies caller): flow 5.2. New routes on the staff service:
  - `POST /v1/staff/challenge` (scope `helpdesk`);
  - `POST /v1/staff/approve` (device key, no API key);
  - `GET /v1/staff/challenge/{id}` (scope `helpdesk`).

  Each follows the OpenAPI contract rules and `record_contact`-style limits. P1 console: a small page served by the staff service, plus the Python and JavaScript clients. **Ticket tools (P2):** ServiceNow, Jira Service Management, Zendesk and Freshservice. VERIFY which the pilot uses and their current app or integration APIs.
- **Outbound** (employee verifies the help desk): exists today through the beacon and the safe code once the help desk is a staff tenant (D2). The help-desk agent reads the safe code and the employee's app shows whether it matches.
- **Acceptance tests (P1):**
  - a caller with no enrolled device is refused (`no-enrolled-device`);
  - a stolen password plus SIM swap is simulated by a fresh device with the user's number and no registered key, and is refused;
  - a correct device with a wrong code, and an expired code, are refused;
  - "someone called me" declines and emits an incident signal;
  - a replayed approval is refused;
  - a revoked device key is refused;
  - an approval from a device reporting a remote-access tool active is `device-at-risk`;
  - control: a genuine approval passes.

### 6.3 Payment and bank-detail change verification (P1)

- **Exists:** pretext, pressure and ask detection in the engine; the agent branch's `may_ask` list including `payment`; `check_action` holds an action linked to a contradicted chain.
- **New (P1):**
  - a "bank-detail change" pretext phrase list with controls;
  - vendor entries in the directory;
  - flow 5.3;
  - second approver above `policy.payment_threshold`;
  - signed receipts.
- **Integration:** in P1, a receipt id the credit union's existing wire or ACH procedure records by hand. In P2, connectors for core banking and accounts-payable systems. VERIFY which the pilot runs and their APIs.
- **Honest limit:** Sentinel sees requests that arrive on a device it protects. A request made on paper, by fax or to a shared mailbox nobody opens in Sentinel is outside it. The workflow rule ("no change without a receipt") is what covers those, and it is the company's to enforce.

### 6.4 Verified meeting participants (P2)

- A badge from the device-bound key: the participant's Sentinel app signs a join statement for the meeting id. A meeting add-in checks it and shows "verified [Company] employee". An unverified participant using a directory person's name is flagged.
- **Integration paths:** VERIFY all three. Microsoft Teams apps in meetings; Zoom Apps SDK; Google Meet add-ons.
- **Deepfake detection is secondary,** and only its measured figures may be shown. From `docs/VOICE.md`, shipped v3, held-out unseen attacks, clean audio: 49.9% caught at 0.2% real speech flagged; out of domain, 0.3% caught. The v5 and v6 models were not adopted under the plan's rule. **No deepfake video detection exists.** The badge is the defence. The model is not.

### 6.5 Scam in progress (P1, mostly exists)

- **Exists** (`docs/SHIELD.md`):
  - remote-access tool active during a call: Android and desktop;
  - screen recorded or shared during a call: Android 15+ and iPhone;
  - posture checks;
  - Link Guard (Android DNS);
  - QR scanner with link check (Android);
  - signed catalogue updates of remote-access tools through the registry.
- **New (P1):**
  - a work-mode policy so a company can turn the alarm into an incident signal (opt-in by the company, shown in the employee notice);
  - the same checks feed the risk claim (section 9);
  - managed-device coverage means the app runs in the work profile. **Limit:** in a work profile, Android shows the app only work-profile apps and notifications (VERIFY on a real device), so a remote-access tool installed on the personal side is not seen. That is the price of not inspecting the personal side, and the notice says so.

### 6.6 Deployment and administration (P1 minimal, P2 full)

- **P1 minimal:**
  - Android Enterprise managed configuration (`app_restrictions.xml`, read through `RestrictionsManager`) and iOS managed app configuration (`com.apple.configuration.managed`) carrying `tenant`, the directory key, the service URL and the enrollment mode;
  - Windows silent install through Intune;
  - enrollment through the identity provider's sign-in or an IT-issued code;
  - a command-line admin tool (extending `sentinel registry` with `directory sign | add | revoke`).
  - **GAP:** none of this exists. The desktop installers are NSIS `.exe`, `.dmg` and `.deb`/AppImage (`docs/DESKTOP.md`). Intune's Win32 app wrapper or an MSIX package is needed: VERIFY which suits the pilot.
- **P2 full:**
  - SAML and OIDC single sign-on for the console;
  - SCIM provisioning (users in and out; leavers' device keys revoked automatically);
  - a web admin console for enrollment status, the directory, policy and aggregate reports;
  - Jamf and Intune profiles published;
  - SIEM and XDR exports.
- **SIEM and XDR exports:** reuse the institution-export design on the `institution-export` branch (not yet merged): counter names from a fixed list, completed days only, counts of 1 to 4 reported as 0 and named in `suppressed`, and its own read-only key scope. Targets to VERIFY against current APIs: CrowdStrike Falcon, Microsoft Sentinel, Splunk.

### 6.7 Reporting that respects privacy (P1)

- Aggregate dashboards: impersonation attempts by type, verified versus unverified contacts, scam-in-progress events, payment verifications. All are counts, with no per-employee rows.
- **Small-company problem:** a credit union with 40 staff will see many weekly counts between 1 and 4, which the suppression rule hides. Options: monthly periods, fewer categories, or a company-chosen threshold with a floor. A decision is needed (section 12).
- **Employee-initiated escalation:** "Report this to security" shows exactly what will be sent before sending. By default that is the category, the time and the verdict. Content goes only if the employee attaches it, as a separate confirmed step. The report goes through the same no-free-text format, plus the optional attachment.

### 6.8 Trust and compliance (P2)

The following are GAPs to be written in P2, drawn from the code like the existing `docs/pilot-package/SECURITY-QUESTIONNAIRE.md`:
- a SOC 2 readiness plan;
- a security whitepaper;
- the employee privacy notice (draft in 4.2);
- data processing agreement terms;
- a vendor questionnaire answer set.

**No SOC 2 report exists and none may be claimed.** The audit log is hash-chained, but F-13 is still open: whoever holds the log file can rewrite it. A tamper-evident log for access decisions therefore needs signed checkpoints anchored outside the holder. The transparency-log code on the verified-contact branch is the candidate. GAP.

## 7. BYOD separation

| Platform | How work and personal are separated | What Sentinel work mode can see | What it cannot |
|---|---|---|---|
| Android, personal phone | Android Enterprise work profile; Sentinel installed in the work profile by device management | Work-profile apps and their notifications (work email app, Teams); calls placed through a work-profile softphone; posture | Carrier calls and SMS (the personal dialer and messaging apps own them); personal apps; personal notifications. VERIFY on a real device whether call screening is available to a work-profile app; assume not |
| Android, company phone | Fully managed device, or work profile on a company-owned device | As member mode today: calls, texts, chat notifications, Link Guard, posture | Personal side if the company uses a work profile on company-owned devices |
| iPhone, personal | User enrollment with managed apps, managed Apple ID (VERIFY current Apple terms) | Managed app data; call in progress (yes or no); screen captured | Messages and calls in other apps (iOS never allows this for any app) |
| iPhone, company | Supervised device, managed app | As member mode today | As above |
| Windows and Mac | Company device only for work mode (P1) | Mail through the company mailbox (Microsoft 365 needs OAuth, a GAP in `docs/MAIL.md`); call voice check; posture; remote-access tools | Personal computers are not supported in work mode in P1 |

**Rule:** a work-mode app must never read the personal profile, even where an OS would allow it. A test on each platform asserts that work mode refuses a personal-side source. GAP.

## 8. Device management design (P1 minimal)

Managed app configuration keys (the same names on Android and iPhone):

| Key | Example | Secret? |
|---|---|---|
| `sentinel.tenant` | `harbor-cu-staff` | No |
| `sentinel.directory_key` | public key JSON | No |
| `sentinel.service_url` | `https://staff.harbor-cu.example` | No |
| `sentinel.enrollment` | `idp` or `code` | No |
| `sentinel.idp_issuer` | the company's OIDC issuer | No |
| `sentinel.work_mode_required` | `true` | No |

**Nothing secret goes in managed configuration.** Every admin of the device management console can read it. Enrollment secrets and device keys are made on the device during enrollment.

- **Intune:** Android Enterprise app configuration policy; iOS app configuration policy; Windows Win32 app (VERIFY).
- **Jamf:** App Config for iOS; configuration profile for macOS.

Silent install only where the OS allows it: fully managed Android, supervised iPhone, Windows and Mac through device management.

## 9. Conditional access: a tricked employee can't become the attacker's way in

### 9.1 Goal

When Sentinel on a work device sees the signs of a scam in progress, the company's identity provider pauses, steps up or limits access to sensitive systems until the risk ends. Phase: P0 design, P1 for the pilot's identity provider, P2 for all major providers.

### 9.2 Signals (computed on the device, inside the erasure gate where content is involved)

| Signal | Level | Source today | Clears when |
|---|---|---|---|
| Contradicted call, text or email in progress or in the last N minutes | elevated | Engine verdicts (exists) | N minutes pass with no new one, the call ends, or a verified help-desk action clears it |
| Unverified call in progress claiming a directory role (help desk, executive) | elevated | Engine plus directory (P1) | Call ends |
| Screen shared, or remote-access tool active, during an unverified call | high | Shield (exists, Android and desktop; screen share on Android 15+ and iPhone) | Tool stops and call ends |
| Remote-access tool installed or started within N minutes of such a call | high | Shield (exists for active tools; "installed within N minutes" needs install time, Android `PackageManager` first install time: VERIFY in a work profile) | Tool removed |
| Scam or lookalike link opened, malicious QR scanned | elevated | Link Guard, QR scanner (Android, exists) | N minutes |
| Posture failure (no screen lock, outdated OS, root or jailbreak, disk encryption off, banking-malware permissions) | elevated or high by policy | Shield (exists) | Fixed |
| Help-desk verification failed or "someone called me" for this user | high | Staff service (P1) | Verified help-desk action |

**Rules, not models (D6).** The signal never includes the number, the URL, the app name or the content. It carries one coarse category from a closed list: `unverified-contact`, `remote-access-during-call`, `screen-share-during-call`, `scam-link`, `posture`, `helpdesk-check-failed`.

**No polling (energy brief).** Signals are computed when something happens: a call starts or ends (the platform's call-state callback, already used), a verdict is made, the shield runs, the app opens, or a sign-in asks for a claim. No background timer runs.

### 9.3 The risk claim

```json
{
  "format": 1,
  "tenant": "harbor-cu-staff",
  "user": "<IdP subject id>",
  "device_key": "<key id>",
  "level": "high",
  "category": "remote-access-during-call",
  "issued_at": 1781546520,
  "expires_at": 1781546820,
  "nonce": "<32 hex>",
  "audience": "<IdP or Sentinel service id>",
  "sig": "<device-bound key signature>"
}
```

- `deny_unknown_fields`, with no free-text field, so content cannot ride along (D5).
- Expiry is at most 5 minutes. A new claim is minted when the state changes and on request at sign-in.
- It is bound to the device key and the user. The service checks the key is registered to that user and not revoked.
- `nonce` and `audience` stop replay to another receiver.

### 9.4 How it reaches the identity provider

```
device --(risk claim, on change / at sign-in)--> staff service (verifies signature, key, expiry, nonce)
   --> standards path: Shared Signals Framework transmitter, CAEP events
          "device-compliance-change" / "session-revoked"            --> IdP (receiver)
   --> provider paths (VERIFY each):
          Microsoft Entra ID: Intune Mobile Threat Defense partner connector (device risk
            -> compliance -> conditional access); authentication context for sensitive apps;
            external authentication method for step-up from the enrolled device
          Okta: Identity Threat Protection receiving shared signals; device assurance
          Google Workspace: context-aware access with a device trust partner
   --> optional: same event to Intune/Jamf compliance, CrowdStrike / Microsoft Defender as input
```

**Suppression defence:** an attacker who blocks the device's network stops "high" from being sent. So for **sensitive apps**, the company can require a **fresh claim at sign-in**: step-up from the enrolled device. A device under attack signs "high" or cannot sign at all. Either way, no step-up means no access to the sensitive app. Everything else stays under the company's existing policy. This needs no polling.

| Provider | P1 path (pilot) | What must be verified first | Status |
|---|---|---|---|
| Microsoft Entra ID | Most likely for a credit union on Microsoft 365 (VERIFY with the pilot). Step-up through an external authentication method, plus device risk through the Intune partner path | Partner program requirements and cost; whether a third party can mark device risk; continuous access evaluation for revoking sessions in seconds | GAP, VERIFY |
| Okta | Shared signals receiver | Which event types Identity Threat Protection acts on; partner listing | GAP, VERIFY |
| Google Workspace | P2 | Device trust connector program | GAP, VERIFY |
| Any receiver | Shared Signals Framework transmitter (OpenID; VERIFY the final status of SSF 1.0 and CAEP 1.0) | | GAP |

### 9.5 Policy (company-set, signed in the directory `policy`)

- **Elevated:** step-up from the enrolled device for sensitive apps (finance, admin consoles, wire and payment systems, HR, source code). The company names the apps in its identity provider. Sentinel only sends the level.
- **High:** pause sensitive apps and revoke their sessions where the provider supports continuous access evaluation, and send security an incident signal with no content. The employee sees a calm explanation and the verified help-desk number from the directory.
- **Never** block emergency calling, the verified help desk, or the Sentinel app itself. Sentinel cannot block those anyway; the rule applies to what it asks the provider to do.

### 9.6 Safety and fairness

- **Fail-safe:** no claim, or an unreachable Sentinel or provider, means the company's existing policy applies. A missing claim is never treated as "none". The only case where a missing claim refuses access is the company's own opt-in "fresh claim at sign-in" for sensitive apps.
- **False-positive budget:** written down before any tuning. For example, at most 1 high-risk pause per 50 employees per month that the employee successfully appeals. It is measured in the pilot and reported, labelled real.
- **One-tap appeal ("this was a real call"):** this goes to the help desk, which verifies the employee (flow 5.2) and clears the risk with a signed action.
- **Audit:** every access decision is logged with its reason code, and the employee sees their own events in the app. Tamper evidence needs the F-13 fix (section 6.8).
- **BYOD:** signals come only from the work profile or managed apps.

### 9.7 Acceptance tests (P1, against a test tenant where the provider offers one)

1. **Simulated attack:** an unverified "IT help desk" call plus a remote-access tool started. Access to a test finance app is paused within seconds (measured, real), and security receives an incident signal with no content.
2. **Recovery:** the call ends and the tool is removed. Access is restored after step-up from the enrolled device.
3. **Network capture:** a capture on the device's interface during test 1 shows only the signed risk claim leaving, and its fields are exactly the list in 9.3. This reuses the recording-proxy approach of `scripts/pilot-test-env.py`.
4. **Provider outage:** the existing policy applies, and nothing is granted.
5. **Replay:** replaying an expired claim, a claim for another audience, a claim with a reused nonce, or a claim signed by a revoked or unregistered key is refused, each with its reason code.

Test tenants: an Okta developer tenant is free (VERIFY). A Microsoft Entra test tenant needs a developer program or paid tenant (VERIFY current eligibility). Until a tenant exists, the tests run against a reference Shared Signals receiver in CI. That proves the format and the device side, not the provider's reaction, and the results must say so.

## 10. Threat model additions (ids WT-n to avoid clashes with open branches)

| Id | Threat | Defence in this design | Phase |
|---|---|---|---|
| WT-1 | Attacker calls the help desk as an employee (MGM pattern) | Pull approval from the enrolled device with hardware key plus biometric (5.2) | P1 |
| WT-2 | Attacker relays the help-desk code through the real employee ("we're verifying you, read me the code" or "enter this code") | "Did YOU call the help desk?" choice; "someone called me" declines and raises an incident; wording never asks the employee to read a code out | P1 |
| WT-3 | SIM swap plus stolen password | Neither yields the device key; enrollment of a new device needs IdP sign-in plus IT approval, and revokes nothing silently | P1 |
| WT-4 | Stolen or unlocked device | Every key use needs biometric or PIN; device management wipe; key revoked through SCIM leaver or admin | P1, P2 |
| WT-5 | Forged risk claim (signal spoofing) to lock out a victim or clear an attacker | Signed by a registered hardware key, short expiry, audience, nonce; service verifies before forwarding | P1 |
| WT-6 | Suppressing the risk signal (block network, kill the app) | Fresh claim at sign-in for sensitive apps; missing claim never means "none" | P1 |
| WT-7 | Replaying an old "none" claim | Expiry at most 5 minutes, nonce, audience | P1 |
| WT-8 | Compromised company directory key adds a fake "help desk" | Directory emergency stop; device management can re-pin; a directory can never claim public institutions; directory changes logged | P1 |
| WT-9 | Insider admin reads employees' messages through Sentinel | No route or format carries content; formats are `deny_unknown_fields` with no text field; tests assert it | P0 rule |
| WT-10 | Executive name false positives (common names) | Contradiction needs a directory claim plus ask or pressure; friend-text controls | P1 |
| WT-11 | Vendor bank change sent where Sentinel cannot see it | Workflow rule "no change without a receipt"; stated as a limit | P1 |
| WT-12 | Deepfake executive on a video call | Badge from device key (P2); voice model secondary with measured figures only | P2 |
| WT-13 | Breach of the staff service | Separate tenant and keys from members (D2); kill switch; blast-radius table row; members unaffected | P1 |
| WT-14 | Personal-side leakage on BYOD | Work profile or managed app only; test that work mode refuses personal sources | P1 |
| WT-15 | Lockout of a legitimate employee during an emergency | Never ask for emergency calling or the help desk to be blocked; appeal; false-positive budget | P1 |

## 11. What in the current code would block this, and the decision for each

| Current constraint | Blocks | Decision |
|---|---|---|
| Closed `InstitutionKind` enum in the public registry | Company entries in the registry | Separate directory (D1); public registry format unchanged |
| Engine holds one `Registry` | Directories | Engine holds public registry plus directories (P1). `Durable` gains a per-directory serial (optional field, older state files still load) |
| Beacon service is single-tenant | Hosted multi-company | P1 second instance; P2 multi-tenant |
| Scopes are a fixed enum (`ALL_SCOPES`, 7) | Help-desk routes | Add `helpdesk`, `payments` scopes; additive, OpenAPI minor version |
| No device-bound key | Approvals, claims, badge | New per platform (D3) |
| No managed configuration support | Device management | P1 Android and iPhone managed config |
| Audit log rewritable by its holder (F-13 open) | "Tamper-evident" decision log | Signed checkpoints, candidate from the transparency branch |
| Patent guardrails (`docs/SHIELD.md`) | Push challenge to a device; model on call data | Pull flow (D4); fixed rules (D6); attorney review |
| Export suppression of small counts | Small-company reports | Owner decision (section 12) |
| Desktop mail is IMAP only; Microsoft 365 needs OAuth | Work email on desktop | P1 needs Microsoft Graph or OAuth IMAP with a registered app (needs a Microsoft account decision) |

**Nothing here requires changing a signed format that members' apps already read.**

## 12. Decisions (approved by the owner, 15 December 2026)

The owner approved the recommended choice for each open question. These now bind the Phase 1 plan.

| # | Question | Decision |
|---|---|---|
| 1 | Directory trust anchor (D1) | **Both, in order.** P1: managed app configuration from the company's device management, because the pilot's work devices are managed and the console already controls everything on them. P2: a signed enrollment link verified against a key the public registry lists for the company, for companies without device management. A directory is never trusted from an unsigned link or from the service alone |
| 2 | Help-desk approval (D4) | **Pull only**: the agent reads a code and the employee enters it on the enrolled device. No push in P1. A patent attorney reviews the flow and the D4 reasoning before the pilot goes live; building may start before the review, shipping may not |
| 3 | Per-person data (4.1) | **As written**: risk claims, help-desk approvals and payment verifications name the employee; everything else is aggregate. Nothing else may name an employee without a new written decision |
| 4 | Small-company reporting (6.7) | **Monthly periods by default, fixed floor of 5**: counts of 1 to 4 are reported as 0 and named as suppressed. A company of 200 or more may choose weekly. The floor cannot be lowered by a company |
| 5 | Pilot facts | **Planning assumption until confirmed**: Microsoft Entra ID and Intune, company-owned Windows computers, a mix of company and personal phones (work profile on personal Android, managed apps on personal iPhone). The plan names where a different answer changes the work |
| 6 | Provider accounts | **Owner action**: apply for the Microsoft partner path (Intune Mobile Threat Defense connector, Entra external authentication method) and open an Okta developer tenant for tests. Until then, tests run against a reference Shared Signals receiver and are labelled as such |
| 7 | Fresh claim at sign-in (9.4) | **Company opt-in, off by default**, and recommended to the pilot for wire, payment and admin apps only. With it off, a missing claim never changes access |

Next documents: `PHASE1-PLAN.md` (build plan), `PHASE2-ROADMAP.md`, `COMMERCIAL.md` (packaging, prices, pilot metrics), and the CISO brief.
