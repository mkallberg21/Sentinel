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
| 2026-12-23 | Follow-up scams after an identity verification vendor breach: attackers took names, ID numbers, dates of birth and links to ID and selfie images that a crypto platform's former KYC provider held, and the platform warns scammers may pose as it and quote those real details (Malwarebytes Labs, 22 December 2026) | Checked, no engine change: cases `2026-12-23-id-vendor-breach-followup.jsonl`, six synthetic follow-up scams (texts, emails and a call that quote ID and birth date details) and four controls (DKIM-signed breach notices, the payment app's own short code, a friend's text) | Measured (synthetic cases): 6 of 6 scams flagged, 4 held. The four held ones were caught by routing or sender contradictions (SenderNumberNotTheirs, LinkNotTheirs, SenderDomainNotTheirs, CallbackNotTheirs). A text that names no institution and only asks for a code is warned about, not held (scam pattern). A call showing the payment app's real published support number is warned about as unproven, not held, because without a carrier STIR/SHAKEN result (never available on iPhone) a spoofed call cannot be told apart from a genuine one. Controls: 0 of 4 flagged. Draft, not deployed |

## Not built yet

- Server hosting, so the desk runs off this PC.
- Sources needing accounts or agreements: carrier spam reports (7726), bank and credit union fraud-team bulletins, state attorney general notices.
- Retraining the on-device text model from new scam wording behind the same gate.
