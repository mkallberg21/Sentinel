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
| 2026-12-17 | GhostBroker Android malware and DarkSwordBroker iOS malware, sideloaded by victims of the fake investment platform AuroraEx (romance baiting); after rooting, GhostBroker switches on accessibility, device admin and screen capture and streams the screen for remote control (BleepingComputer, 17 December 2026, reporting ESET research) | Cases `2026-12-17-sideload-investment-app.jsonl`: four lures, three controls. Before: the chat lure with an .apk link and the "turn on accessibility, allow screen sharing" message were delivered with no warning. New rule (`stage::DEVICE_TAKEOVER`, `engine.rs`): an unproven message that asks to install an .apk, allow unknown sources, or switch on accessibility or screen sharing is warned about; never applies to a proven sender. Worked example checks DT1 (two lures warned) and DT2 (controls: "install" alone delivered, a proven Harbor notice naming the same steps verified) | Draft, not deployed. Measured (synthetic cases): 4 of 4 lures flagged, up from 2 of 4: three warned, one (posing as Harbor) held on its sender number and link. Not covered: the malware itself once installed (device checks see accessibility services on Android only), iPhone sideloading, lures sent as images or voice. Known false alarm: a friend's chat about investing is warned about, before and after this change (no takeover phrase in it; cause not measured) |
| 2026-12-17 | Hostelworld breach (names, emails, phone numbers, booking dates and properties) followed since 12 December by WhatsApp messages quoting real bookings and asking guests to confirm by link and enter card details (BleepingComputer, 16 December 2026) | Checked, no change: cases `2026-12-17-booking-breach-followup.jsonl`, four scams, three controls | Draft, not deployed. Measured (synthetic cases): 4 of 4 flagged; the three booking-platform scams are only warned about (no contradictions), because no booking platform is in the registry, so nothing can contradict them; the follow-up posing as Harbor's fraud team is held (SenderNumberNotTheirs, CallbackNotTheirs). Controls: 0 of 3 flagged |
| 2026-12-18 | Spoofed bank-number calls: Resecurity tracks a group making calls show a bank's real number and expects a wave around Christmas (Malwarebytes Labs, 17 December 2026) | Checked, no change: a call is proven only by a carrier attestation A on the institution's number or its beacon; caller ID alone is never proof. Cases `2026-12-18-spoofed-bank-number-calls.jsonl`: five scams, three controls | Draft, not deployed (cases only). Measured (synthetic cases): all four spoofed calls warned, none shown as verified (one with `CarrierSaysSpoofed`, one on a caller name with `SenderNumberNotTheirs`, two with no contradiction because without a carrier result the number alone proves nothing); the text announcing the call held on `SenderNumberNotTheirs`; the carrier-attested Harbor call and Harbor's short-code alert verified. A call is warned, not held, by design (Balanced mode) |
| 2026-12-18 | Operator-run vishing kit for some 40 US and UK banks: pages shown only while a caller is live, plus reply YES or NO texts quoting the bank's genuine number (urlscan research, Help Net Security, 18 December 2026) | Engine: a text that names an institution and reads as one of the kit's four alert templates (pending charge, blocked sign-in attempt, changed password, outgoing transfer) is now a claim to be that institution rather than a mention. Deliberately not a new stage word: as a stage word, texts between friends with these phrases were warned (measured, then dropped). Worked example VK1 plus two controls. Cases `2026-12-18-operator-gated-vishing-kit.jsonl`: five scams, three controls | Draft, not deployed. Before: the link-free "outgoing transfer, reply NO" text was not recognised as a claim and was warned only by the on-device text model. After: held on `SenderNumberNotTheirs` in the fixture registry. Institutions that list no sending numbers (most real registry entries today) get a warning instead, since nothing proves the sender wrong |
| 2026-12-19 | Breach follow-ups. (1) Quest Diagnostics: names, contact details, dates of birth, Social Security numbers, test results and insurance member numbers of about 2.45 million patients (BleepingComputer, 18 December 2026, from the company's SEC Form 8-K). (2) Booking.com: identity documents, verification images and results exposed at an outside identity-verification provider; Booking.com warns of emails, calls and texts that ask for personal details or bank transfers and may quote real booking details (Malwarebytes Labs, 18 December 2026) | Cases `2026-12-19-lab-breach-followup.jsonl` (4 scams, 4 controls) and `2026-12-19-travel-id-breach-followup.jsonl` (4 scams, 3 controls). Engine: an email from a domain that carries an institution's name as a whole word (`summitcard-travel.example`) and names the institution in the text is a claim (`name-in-sender-domain`), so the sender domain contradicts it; before, such an email with no link and no number was read as a mention and warned only by the text model. Worked example LS1 with three controls; real-registry test with common-word controls | Draft, not deployed. Scams that do not claim a listed institution (a fake hotel chat, a fake travel site, a fake identity-monitoring offer from a lab) are warned about by the text model only |

## Not built yet

- Server hosting, so the desk runs off this PC.
- Sources needing accounts or agreements: carrier spam reports (7726), bank and credit union fraud-team bulletins, state attorney general notices.
- Retraining the on-device text model from new scam wording behind the same gate.
