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
| 2026-12-16 | Government imposters: fake FTC websites ending in .com, .org, .us or .online, and texts, emails and calls from "FTC agents" telling people to protect their money by transferring it (FTC consumer alert, 12 November 2026, read from the Internet Archive copy) | Cases `2026-12-16-government-imposter-safe-account.jsonl`: four synthetic scams from a fictional "Federal Consumer Office" (safe-account transfer with a callback number, an email with a claims link, a refund site asking for the bank login, a text asking for account number and password), three controls (a DKIM-signed Harbor security tip, a friend's text, a Harbor short-code text). No engine change | Draft, not deployed. Measured: 4 of 4 scams flagged, 3 held. The three that name Harbor are held on where they come from or send the member (SenderNumberNotTheirs, SenderDomainNotTheirs, LinkNotTheirs, CallbackNotTheirs); the refund-site case names no listed institution and is only warned about (scam pattern, no contradiction). Controls: 0 of 3 flagged. Not covered: the FTC itself is not in the US starter registry, so a text claiming to be the FTC cannot be contradicted by the agency's own numbers or domain |
| 2026-12-16 | Veterans benefits scams: lookalike VA hotline numbers, social media ads for fake veterans grants that collect direct deposit details and redirect payments, and mailers for a nonexistent "Veterans Savings Program" (FTC consumer alert, 16 November 2026, read from the Internet Archive copy) | Cases `2026-12-16-veteran-benefits-direct-deposit.jsonl`: four synthetic scams (a grant text asking for Harbor routing and account numbers, a Harbor lookalike sender number one digit off the real one with a direct deposit update link, an upfront-fee "rating increase" email, a "veterans desk" text asking for SSN and PIN), three controls (a DKIM-signed Harbor deposit notice, a Harbor short-code deposit text, a family text about a benefits appointment). No engine change | Draft, not deployed. Measured: 4 of 4 scams flagged, 2 held. The lookalike sender and the "veterans desk" text claim Harbor and are held (SenderNumberNotTheirs, LinkNotTheirs); the grant text and the upfront-fee email claim no listed institution and are only warned about. Controls: 0 of 3 flagged. Not covered: a member mistyping a hotline number on an outgoing call (Sentinel sees incoming contacts, not what the member dials), postal mailers, and VA itself, which is not in the US starter registry |

## Not built yet

- Server hosting, so the desk runs off this PC.
- Sources needing accounts or agreements: carrier spam reports (7726), bank and credit union fraud-team bulletins, state attorney general notices.
- Retraining the on-device text model from new scam wording behind the same gate.
