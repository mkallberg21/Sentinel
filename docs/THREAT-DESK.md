# Threat desk

Every morning a scheduled job reads public reports of new scams and fraud, decides which ones Sentinel should answer, builds and tests the answer on its own branch, and opens it as a **draft pull request that is not merged and not deployed**. Project ROBZ gets an internal message listing what was built. Nothing reaches a phone until a person reviews the draft, approves it and it ships through the normal release path.

## Sources

Public feeds only; no accounts and no member data. Read by `threat_desk_feed.py` (kept with the job, outside the repo), which keeps only items about scams, impersonation, fraud or phone malware and skips anything seen before.

| Source | How it is read |
|---|---|
| FBI IC3 public service announcements | RSS |
| FTC consumer alerts | The Internet Archive's copy (ftc.gov refuses scripts) |
| Have I Been Pwned, verified breaches | Public API (the watchtower's source) |
| CFPB newsroom | RSS |
| BleepingComputer, Krebs on Security, Malwarebytes Labs, Help Net Security, Troy Hunt | RSS, filtered for scam and fraud items |

Reddit's scam forums refuse scripts and are not read.

## What the desk may build

| Answer | Where | Rule |
|---|---|---|
| Threat cases (always) | `crates/sentinel-core/testdata/threat-desk/<date>-<slug>.jsonl` | Scam cases modelled on the reported threat plus legitimate controls, using only the fictional institutions (Harbor, Summit, Lakeside, `.example` domains, 555 numbers). From the day they merge they are regression tests (`tests/threat_desk.rs`): a control is never held and a scam is flagged, except ids starting `gap-`, which mark a known gap |
| An engine, registry, advisory or device-safety catalogue change | The usual crates and files | Only to make Sentinel stricter about unproven contacts. Never loosens a check, never touches a proven sender, never edits the held-out sets, never signs anything |
| A log row | This file, "Log" | Threat, source, answer, status |

`cargo run -p sentinel-core --example threat_cases -- <file>` prints how the engine handles each case.

## Rules the job follows

- One branch per day (`threat-desk/<date>`), a draft PR with the label `threat-desk`, never merged, never marked ready. Approval and merge are a person's.
- Every claim about a threat quotes its source and date. Cases are labelled synthetic: they are written from the report, not taken from real messages.
- Tests run on this PC in the shared build slot at low priority: fmt, clippy, the threat desk and worked example tests, and the worked example (`sentinel demo`); the whole workspace test when engine code changed.
- If nothing new is relevant, no branch and no PR, and the message says so in one line.

## Log

| Date | Threat (source) | Answer | Status |
|---|---|---|---|
| 2026-12-15 | Microsoft 365 "SoftSeal" spoofing: attackers made Microsoft's servers vouch for phishing mail sent from 100+ brands' real domains, passing SPF and DMARC (Help Net Security and BleepingComputer, 15 December 2026; Microsoft advisory ADV260002) | Checked: Sentinel counts an email as proven only with a DKIM signature from the institution's own domain plus DMARC, so this mail (SPF only) is never shown as verified. Cases `2026-12-15-softseal-m365-spoof.jsonl`: three spoofs of registry institutions' own domains, three controls | Measured (synthetic cases): 3 of 3 spoofs quarantined, but on their links (LinkNotTheirs); the link-free case 04 is quarantined on its callback number (CallbackNotTheirs), so every spoof is caught by where it sends the member, not by the authentication check itself. What the authentication check shows directly: an SPF-only message from the institution's own domain is never shown as verified (control 02); genuine DKIM-signed controls delivered as verified; a genuine notice without DKIM (SPF only) is warned about, not held, because it is not proven. Seed case added with the desk |
| 2026-12-22 | "LimoLane" security-alert phishing: fake password-manager security notices (MFA disabled, account recovery, emergency access) sent from compromised real business mailboxes rather than spoofed addresses, linking to a lookalike login page that relays the password and one-time code in real time (BleepingComputer, 21 December 2026, citing the vendor's advisory) | Checked, no engine change. Cases `2026-12-22-limolane-security-alert-phish.jsonl`: four scams (three emails that pass DKIM and DMARC for the compromised sender's own domain, one text), four controls | Draft, not deployed. Measured (synthetic cases): 4 of 4 scams quarantined. Every email is held on `SenderDomainNotTheirs`, because passing authentication proves only the compromised business's domain, never the institution's; case 03 (no link, no number, asks for the password and code by reply) is held on that alone. Controls: genuine DKIM-signed notices and the institution's short code delivered as verified; ordinary mail from the same business delivered |
| 2026-12-22 | Breach at an identity-verification vendor exposed a crypto exchange's customers' names, ID numbers, dates of birth and ID photo links; the exchange warned the data could make impersonating emails, calls and messages more convincing (BleepingComputer, 21 December 2026) | Checked, no engine change. Cases `2026-12-22-kyc-vendor-breach-followup.jsonl`: four scams quoting the leaked ID details against a payment app (email, text, chat), three controls | Draft, not deployed. Measured (synthetic cases): 4 of 4 flagged, 3 held (`SenderDomainNotTheirs`, `SenderNumberNotTheirs` plus `CallbackNotTheirs`). The chat case with no link and no number (case 04, "move your balance to the protected wallet") is only warned, because a chat sender can never be proven or contradicted by its name; holding it would need a decision on whether unproven chat claims that ask to move money should be held. Controls: the genuine vendor-incident notice, a short-code receipt and a friend's text delivered |

## Not built yet

- Server hosting, so the desk runs off this PC.
- Sources needing accounts or agreements: carrier spam reports (7726), bank and credit union fraud-team bulletins, state attorney general notices.
- Retraining the on-device text model from new scam wording behind the same gate.
