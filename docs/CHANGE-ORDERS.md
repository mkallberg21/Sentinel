# Change orders

Optional work added to the milestone plan by change orders 1 to 16 (the agreement revised 24 December 2026). Each change order is authorized separately; none changes a milestone or the percentages in docs/MILESTONE-STATUS.md. Merged code is not an authorization: each change order is still authorized only on the signed Agreement page, and features waiting on an outside party stay behind release switches. Status words: **not started**, **building** (on a branch), **built** (merged, sign-off items checked), **waiting** (code done, an outside party is needed).

Every item here follows the same rules as the milestones: nothing about a member's messages, calls or browsing leaves the device unless the member sends it; no background services, polling or wake locks; no access granted without the member's choice; insurance and reimbursement only through a licensed insurer.

| # | Change order | Status | Sign-off items met | GAP (outside party) | Build date |
|---|---|---|---|---|---|
| CO-1 | New scam sites in minutes | not started | | phishing feed licences | 12 Feb 2027 |
| CO-2 | Gmail and Outlook on Android | built, in main (#89, #92): IMAP accounts with an app password; Outlook and Gmail sign-in in the core only | scripted-server tests (app password and XOAUTH2) | Microsoft and Google OAuth client ids; Google's Gmail security assessment (Gmail accounts only) | 5 Feb 2027 |
| CO-3 | Breach exposure check (email and phone) | built, in main (#86, #90): Android, iPhone and desktop; release switch off | prefix-only lookup tested against test data | a breach data licence allowing partial-hash email and phone lookups | 22 Jan 2027 |
| CO-4 | Account security check | built, in main (#81) | see below; Android on-device tests pass on an emulator | none | 22 Jan 2027 |
| CO-5 | Credit monitoring and data broker removal, by referral | built, in main (#87); hidden until a partner is set | | partner agreement | 15 Jan 2027 |
| CO-6 | Breach-aware protection | largely built before the change order: threat advisories (docs/ADVISORIES.md) | see below | production advisory key in a key store | 22 Jan 2027 |
| CO-7 | Silence reported scam numbers | built, in main (#82); release switch off | worked example N3 | IP attorney review before release | 15 Jan 2027 |
| CO-8 | Live caller labels on iPhone | not started | | Apple's approval of the lookup service | 5 Feb 2027 |
| CO-9 | Post-call review | built, in main (#85, #90); release switch off | answers join the chain (tested) | legal review before release | 29 Jan 2027 |
| CO-10 | Free tier and family plans | not started | | milestone 6 billing, store accounts, prices | 12 Feb 2027 |
| CO-11 | A person when it matters | partly built before the change order: panic help shows the institution's verified number from the signed registry (worked example SC2) | | support partner for direct customers | 15 Jan 2027 |
| CO-12 | Small business edition | design approved 15 December 2026; building: company directory and staff check (#34), device-key statements W3 (#94), staff routes W7 (#95), help desk page W8 | | a small business pilot customer | 12 Feb 2027 |
| CO-13 | Scam check inside the institution's own app | built, in main (#83, #84 sample bank) | yes-or-no answer tested; sample bank on-device test passes on an emulator | a pilot institution for its own app | 29 Jan 2027 |
| CO-14 | Independent proof of privacy | built, in main (#88): engineering half | Android builds match on this PC (two runs) | the audit firm; a second machine for the independent build | 5 Feb 2027 |
| CO-15 | Scam reimbursement and identity theft insurance (product side) | not started | | insurer contract and counsel review | 29 Jan 2027 |
| CO-16 | Verified contact guarantee (product side) | not started | | change order 15 insurer and counsel | 12 Feb 2027 |

## CO-4 Account security check

A checklist of seven questions the member answers about their bank, email and mobile carrier settings: two-step sign-in at the bank and on email, current email recovery details, bank alerts for sign-ins and payments, passwords used only there, a carrier PIN against SIM swaps, and the institution's real number saved in contacts. Each "no" or "not sure" shows why it matters and what to do; the two-step and password items are marked important and listed first.

- Shared rules: `crates/sentinel-shield/src/accounts.rs` (questions, report, refusal of unknown ids and answers); FFI `account_check_items`, `account_check_report`.
- Android: Account security check card (`AccountCheckCard.kt`), answers in the app's private preferences.
- iPhone: Account security check section (`AccountCheck.swift` in SentinelKit, `AccountCheckSection` in the app), answers in the app's own defaults; tests use their own defaults suite.
- Desktop: Account security check card; answers in `account-check.json` beside the engine state.

Privacy: nothing is read from the member's accounts, the check makes no network request on any platform, and the stored answers hold only the fixed question ids and yes, no or not-sure.

Sign-off item "the checklist runs on Android, iPhone and desktop with no network requests":

| Platform | State | Evidence |
|---|---|---|
| Shared core | tested | `cargo test -p sentinel-shield` (8 tests in `accounts`) |
| Android | built; instrumented tests pass on an Android 14 emulator (3 of 3, docs/evidence/android-emulator-run-2026-12-25.log; simulated device) | `AccountCheckOnDeviceTest` (answers persist, important gaps first, stored file holds only fixed ids and choices); real phone: GAP |
| iPhone | written, not yet compiled | `AccountCheckTests` (3 tests); iPhone code is verified only by CI, paused until 1 January 2027 |
| Desktop | built | desktop `cargo test` and clippy |
| No network requests | by construction | none of the new code calls the network; a traffic capture on each platform is part of the CO-14 traffic review |

## CO-6 Breach-aware protection

Threat advisories already do what change order 6 describes: when a verified breach at a registry institution is published, the watchtower signs an `institution:<id>` advisory lasting 90 days, and an unproven text or email claiming that institution with a story, pressure or a request is held rather than warned; a proven sender is never affected (worked example B1 to B5, `cargo test -p sentinel-watchtower`). Android, iPhone and desktop load the signed list from `GET /v1/advisories`. What remains is the production advisory key in a key store, listed in the production registry (milestone 3 and 6 hosting and key storage).

## CO-7 Silence reported scam numbers

An option for the member: a call from a number on the published reported-scam list (threshold intel, docs/SHOP-CHECK.md) rings silently instead of with a warning. The number is on the list or it is not; there is no reputation score, no behaviour analysis and no call audio. Silenced is never rejected: the call still reaches the call log and voicemail. A proven caller (for example a registry number with the carrier's STIR/SHAKEN A attestation) is never silenced, even if its number was reported. Texts from a reported number are still warned, not hidden.

- Engine: `Sentinel::silence_reported_calls` (off by default), applied after the reported-number warning; FFI `set_silence_reported_calls`.
- Android: a switch under the mode chips, saved in the app's private preferences and handed to the engine at start. Hidden and inactive while `ReleaseSwitches.SILENCE_REPORTED_CALLS` is false.
- iPhone: not in this change order (an iPhone app cannot silence a single call; the Call Directory can only block or label numbers).

| Sign-off item | State | Evidence |
|---|---|---|
| A published number is silenced and a registry number never is | met in the worked example; real Android phone: GAP until the next device run | `sentinel demo` N3: option off warns; option on silences a reported number's call; another number rings; a text is still only warned; a proven call from a reported registry number still rings |
| Release | waiting | IP attorney review, in particular against Hiya US10080112B2 in docs/COMPETITIVE-ANALYSIS.md (a personalized database of unwanted callers; Sentinel's published list is the same for every member and is not read by the system caller ID); then set `ReleaseSwitches.SILENCE_REPORTED_CALLS` to true |

## CO-13 Scam check inside the institution's own app

The institution's app asks before a payment: `transferCheck(payee)` on Android (`SentinelSdk`), `TransferCheck.ask` on iPhone (SentinelKit), FFI `transfer_check`. The answer is `{"caution": bool, "signals": [...]}` with signals from a fixed list (`payee-flagged`, `call-in-progress`, `remote-control-active`); integration guide in docs/SDK.md.

| Sign-off item | State | Evidence |
|---|---|---|
| The answer reveals nothing beyond yes or no | met in tests | `transfer_check_answers_yes_or_no_with_fixed_signals`: the whole answer compared byte for byte; an unknown snapshot field is refused |
| The check works in a sample banking app on both platforms | Android sample built (`android/sample-bank`), instrumented test passes on an Android 14 emulator (2 of 2, docs/evidence/android-emulator-run-2026-12-25.log; real phone: GAP); iPhone sample not built | `SampleBankOnDeviceTest`: a payee from a scam text pauses the payment with the plain reason, an ordinary payee is sent; iPhone tests (`TransferCheckTests`) run only on CI |
| Pilot institution's own app | waiting | a pilot institution |

## CO-3 Breach exposure check

The member taps Check me with an email address or phone number. It is normalised (lower-case email; phone digits with country code) and hashed with SHA-256 on the device; only the first 6 of 64 hex characters are sent, through the Sentinel service and the oblivious relay. The service answers every breached hash in that range, padded to 64 lines so the size reveals nothing, and the match and the advice happen on the device. Run only when the member taps; never in the background.

- Shared rules: `crates/sentinel-shield/src/exposure.rs`; FFI `exposure_prefix`, `exposure_check`.
- Service: `GET /v1/exposure/range/{prefix}` (`with_exposure_ranges`), enabled with `--exposure-test-file`. **Test data only** until a licensed source is signed; the hash format must then be matched to the provider's.
- Android: "Has my email or phone number leaked?" in Device safety, hidden while `ReleaseSwitches.EXPOSURE_CHECK` is false. iPhone (Device safety section, `DeviceSafety.exposureCheckReleased`) and desktop (Device safety card, `EXPOSURE_CHECK_RELEASED`): built, hidden the same way.

| Sign-off item | State | Evidence |
|---|---|---|
| Only the hash prefix leaves the device | met in tests; network capture on a phone: GAP (CO-14 traffic review) | `only_six_characters_leave_and_the_match_is_local` (shield); `exposure_range_is_padded_and_matched_on_the_device` (service: fixed 64-line answers, bad prefixes refused) |
| Known test accounts are found and unknown ones are not | met against test data | same tests: 3 breaches for the test email, 1 for the test phone, 0 for a control address |
| Licensed data source | waiting | a breach data licence that allows partial-hash email and phone lookups (VERIFY provider and terms) |

## CO-5 Credit monitoring and data broker removal, by referral

A card that opens the partner's own page. The member signs up with the partner directly; Sentinel adds nothing to the link (no identifier, no member-specific referral code) and never receives or stores a Social Security number, credit file or bank login.

- Android: `CreditPartner` and `CreditPartnerCard` (shown only when `NAME` and an `https://` `URL` are set).
- iPhone: `CreditPartner` in SentinelKit and an app section (shown only when set; a URL with a query string is refused so nothing can be appended).
- Desktop: not built (needs the opener plugin for external links in the desktop app).

| Sign-off item | State | Evidence |
|---|---|---|
| Link-out works on all three platforms | Android and iPhone built (iPhone compiled only on CI); desktop GAP | hidden until a partner is set |
| No identity data in Sentinel's traffic | by construction | the link is opened as configured; nothing is sent by Sentinel; network capture in the CO-14 traffic review |
| Partner agreement | waiting | Project ROBZ to sign a partner |

## CO-14 Independent proof of privacy (engineering side)

- **Traffic review plan** for the milestone 6 app security auditor: docs/audit/TRAFFIC-REVIEW.md (setup, planted values that must never appear, what each feature may send and to which route, report format).
- **Android reproducible build**: `scripts/repro-check-android.sh` builds the shared core for Android (arm64-v8a, release, build paths mapped to fixed names, symbols stripped) twice in separate target folders and compares SHA-256, then builds the unsigned release APK twice from clean Gradle outputs and compares it.

First run, 24 December 2026, on this PC (real):

| Artifact | Result |
|---|---|
| `libsentinel_ffi.so` (arm64-v8a) | same in both builds, `553fc090...01fdce2` |
| app release APK, unsigned | same in both builds, `01521e5d...6f0e5` |

What this does and does not show: both runs used the same checkout folder, the same toolchain and the same PC. The two-machine check (a second person builds from the same commit on another machine and compares) is the sign-off item and still to do; the x86_64 library in the APK came from a debug build and is not part of the comparison's claim. The signed store APK differs from the unsigned one only by its signature block, which the comparison has to strip (apksigner) once a signing key exists.

| Sign-off item | State | Evidence |
|---|---|---|
| The audit firm's report includes the traffic review | waiting | the plan is ready; the firm is hired by Project ROBZ |
| Two independent Android builds match byte for byte | same-machine runs match; second machine to do | `scripts/repro-check-android.sh` output above |

## CO-2 Inbox Check on Android

The Android app now has Inbox Check: the newest messages of an IMAP inbox, read-only (EXAMINE and BODY.PEEK, so nothing is marked read, moved or deleted), checked on the phone, showing only sender, date and verdict. The app opens the connection with Android's own TLS (host name checked) and hands it to the shared core (`sentinel_mail::scan_stream`, FFI `mail_scan_connection` over a `MailConnection` the app implements), so the IMAP client, every parser and the checks are the same code as desktop and iPhone, fuzzed and residue-tested there. It runs only when the member taps Check inbox. The app password is kept in the Android Keystore (`SecureStore`).

| Sign-off item | State | Evidence |
|---|---|---|
| A phishing email claiming a registry institution is flagged on an Android phone, and a genuine one passes | core path tested; phone run: GAP | `scan_over_a_stream_the_platform_opened` (scripted server, 7-byte reads, verdict carries neither subject nor body, read-only commands only); Android build and lint pass |
| No mail content leaves the device | by construction; capture in the CO-14 traffic review | the only connection is from the phone to the member's own mail server |
| Outlook accounts | sign-in built in the core (AUTHENTICATE XOAUTH2, test `xoauth2_sign_in_and_a_refused_token`); waiting | Microsoft sign-in (OAuth) needs a Microsoft Entra app registration (client id) owned by Project ROBZ; basic IMAP sign-in for Outlook.com is no longer accepted by Microsoft (VERIFY current policy) |
| Gmail accounts | waiting | Google sign-in needs a client id and Google's restricted-scope security assessment (already listed outside the fixed price) |

## CO-9 Post-call review

After a call has ended, the member can answer three yes or no questions: were you asked to move money, to read out a code, to keep the call secret? There is no audio, no transcript and nothing during the call; Sentinel never listens. The answers join the scam chain as a call event from that number, written as fixed phrases chosen by the code (never the member's own words), so a later text, link or payment from the same scam is linked to the call. The result gives plain advice and, when the call claimed a registry institution, its real number.

- FFI `post_call_review(number, {"money", "code", "secret"})`, answer `{"concern", "asked", "institution", "safe_route", "advice"}`; unknown answer fields are refused, so no free text can enter.
- Android: Review a call card, hidden while `ReleaseSwitches.POST_CALL_REVIEW` is false.
- iPhone: `PostCallReview.review` in SentinelKit and a Review a call section in the app, hidden while `released` is false.

| Sign-off item | State | Evidence |
|---|---|---|
| Works on Android and iPhone | Android built, not run on a device; iPhone tests (`PostCallReviewTests`) run only on CI | `post_call_review_joins_the_chain_without_the_members_words`: concern, real number for a Harbor call, a payment to a reviewed scam number is then flagged, all-no is no concern, unknown fields refused |
| Legal review completed before release | waiting | then turn on the release switches |

Patent guardrail: nothing is analysed during the call (Gen Digital US10455085B1 analyses call contents during the call); the review happens only after the call and uses the member's taps, not the call.

## CO-12 Small business edition (workforce Phase 1)

Built on the workforce edition design (docs/workforce/PHASE0-DESIGN.md, decisions approved 15 December 2026) and its Phase 1 plan (docs/workforce/PHASE1-PLAN.md). Work items done so far, in the plan's order:

| Item | State | Evidence |
|---|---|---|
| W1 Company directory format | built (#34) | `sentinel_trust::directory` tests; `sentinel directory keygen, sign, verify` |
| W2 Engine with directories | built (staff check #34; engine branch `workforce-w2-engine`) | the engine holds company directories loaded against the device-management pin and the public registry (`load_directory`; FFI `load_directory`, `apply_directory_stop`, `directories`), checks every item inside the erasure gate, and reports `staff` in the outcome; a contradicted directory claim or any bank-detail change is at least a warning (held in Fortress), a verified directory contact never relaxes the institution check; the app summary shows "Warning: this is not Acme IT Help Desk. Contact them at" the directory number, or "Verified: Acme IT Help Desk", never the sender's number; per-tenant serial and directory stops kept in the durable state (rollback refused across a restart; older saved state still loads). Tests `workforce_engine` (4) and `a_company_directory_through_the_ffi_surface`. Not yet: worked-example W cases in `sentinel demo`; the apps reading the pin from managed configuration (W10) |
| W3 Device-bound key, core side | built, in main (#94) | `sentinel_trust::devicekey`: 5 tests covering the help-desk acceptance cases of design 6.2 at the format level (SIM-swapped device with no key, wrong employee, revoked key, replay, expiry, lifetime over 5 minutes, wrong receiver, altered code, remote access reported), closed payment and risk forms, unknown fields refused on every statement, platform DER signatures |
| W7 Staff routes on the beacon service | built, in main (#95) | `/v1/staff/...` routes (OpenAPI 1.9.0), scopes `helpdesk`, `payments`, `risk`, off unless run with `--staff-tenant`; `tests/staff.rs`: every help-desk acceptance case of design 6.2 end to end (no enrolled device, SIM-swapped device, wrong code, expired code, someone called me, replay, remote access active, another employee's device, revoked key, genuine approval), IT codes single use and bound to the employee, software keys refused, a new device retires the old key with a security event, payment checks with distinct approvers, risk claims with no live claim never reported as no risk, device keys kept across a restart |
| W8 Help desk page and clients | built, in main (#96) | `GET /v1/staff/console` (OpenAPI 1.10.0): start a check, read the code, see the result and reason in plain words, issue an enrollment code, revoke a phone; key kept in the browser tab only; content security policy allows only its own script and style and calls to this service, no inline code (test `help_desk_page_is_served_locked_down`). Clients: Python `verify_caller`, `staff_check_status`, `it_code`, `revoke_device`, `payment_case`, `staff_risk` and the JavaScript equivalents, checked against the running service by scripts/test-institution-clients.py |
| W14 Admin tool | built, in main (#97) | `sentinel directory keygen, add, remove, sign, verify, emergency-keygen, stop`: entries checked against the format before they are written, duplicates need --replace; the directory emergency stop (`SignedDirectoryStop`, design WT-8) revokes keys without a new directory, refused for another tenant, a key that is not an emergency key, an entry's own key, a changed body, an empty list, or an institution stop relabelled; tests `emergency_stop_revokes_and_only_takes_trust_away` and `directory_admin_add_remove_and_emergency_stop`. Devices do not yet fetch directory stops (with W2 and W10) |
| W15 Monthly reports | built, in main (#98) | `GET /v1/staff/report` (scope `report`, OpenAPI 1.11.0): per completed calendar month, counters from a fixed list (help-desk checks and outcomes, enrollments, payment checks, risk claims, refused statements), no employee id, device key or code, counts of 1 to 4 reported as 0 and named (floor fixed at 5); weekly only at 200 staff or more (the service refuses to start otherwise). Tests `monthly_report_counts_without_people`, `weekly_reports_need_200_staff`, `staff_report` unit tests. GAP: impersonation attempts and scam-in-progress events seen on employees' devices need a device count format (with W11); counts are kept in memory, so a restart loses the current period |
| W16 Report to security | built, core and service, in main (#99) | signed `report` statement (category and verdict from closed lists, the minute it arrived, the directory contact it claimed; no free text) and `report_preview`, which lists every field before the employee taps Send (a test checks no sent field is left out); `POST /v1/staff/security-report` takes an attachment only when the signed report names its size and SHA-256 (64 KB at most; mismatches refused); the security team's queue (`GET /v1/staff/security-reports`, scope `risk`) never carries attachment content, which is read separately and audited under the reporting employee; attachments are kept in memory only, at most 30 days, wiped when dropped. Test `report_to_security_with_and_without_an_attachment`. App screens: with W9 |
| W11 Risk signals and claim | built, core and connection layer, in main (#105) | `sentinel_core::staff_risk`: the signals of design 9.2 from closed events (call started or ended, contradicted item, remote access or screen share, remote tool installed within 15 minutes of an unverified call, scam link, posture, help-desk check failed or verified); level and one category only, no content, number, link or app name; windows checked when an event or a sign-in arrives, never by a timer; a verified call raises nothing (the real help desk may share a screen); a verified help-desk action clears; a claim is minted only when the level or category changed, valid for the staff service's 5-minute limit. The engine raises it on a contradicted item when a company directory is loaded, and on remote access during a call; kept in the durable state so an app restart does not clear a high signal. FFI `staff_risk_event`, `staff_risk_current`, `staff_risk_claim`, `staff_statement_seal` (DER from the platform key store). Tests: `staff_risk` unit tests (4), `a_contradicted_item_raises_the_staff_risk_and_a_restart_keeps_it`, `staff_risk_through_the_ffi_surface` (a DER-signed claim passes the staff service's checks). Not yet: the apps calling it from their call-state, scan and link callbacks, and posting claims (with W4 and W9, which need the device key on a real phone) |
| W12 Shared Signals transmitter | built, in main (#107) | `sentinel-beacon-svc/src/ssf.rs`: a verified change of an employee's risk level becomes one Security Event Token (RFC 8417, ES256, `typ` secevent+jwt) with one CAEP risk-level-change event (current and previous level LOW, MEDIUM or HIGH, category from the closed list, `iss_sub` subject from the company's identity provider); nothing about devices, calls or messages. Delivered by poll only (RFC 8936, `POST /v1/staff/ssf/poll`, scope `risk`, answered at once, acknowledged tokens dropped); metadata at `/.well-known/ssf-configuration` and the key at `/v1/staff/ssf/jwks`; CLI `--staff-ssf-issuer`, `--staff-ssf-audience`, `--staff-ssf-subject-issuer`, `--staff-ssf-key-file`; OpenAPI 1.13.0. Test `risk_level_changes_reach_a_shared_signals_receiver`: a reference receiver verifies each token with the published key and sees exactly the two level changes. **VERIFY** the event URI, field names and level values against the final CAEP and SSF specifications; tested against our reference receiver only, not Okta or Entra. Not built: push delivery (RFC 8935) and the SSF stream-management API |
| W18 Docs and registers | built, in main (#108) | docs/workforce/EMPLOYEE-NOTICE.md (draft for company counsel, each sentence mapped to code or a test, promises not yet built kept out, VERIFY items for state notice rules and retention), docs/workforce/STAFF-PILOT.md (setup with the real commands and flags, phases, checks, measures, exit), THREAT-MODEL workforce paragraph brought up to W16, CLAIMS-MAP row, five staff-side rows in the BREACH-CONTAINMENT blast-radius table. No new findings from the workforce work. Counsel review of the notice: not done |
| W10 Managed configuration | Android reading built, in main (#109) | `ManagedConfig.kt` and `res/xml/app_restrictions.xml`: the company directory, its pin and an emergency stop come from the managed configuration a company's device management sets (Android app restrictions); read at app start and when Android says it changed (a broadcast delivered only while the app runs: no background work, no polling); a directory that does not verify against the pin and the public registry is refused with its reason on the status card, and the engine keeps what it had. Test `ManagedConfigOnDeviceTest` (2 of 2 on the Android 14 emulator, simulated device, 25 December 2026): loaded from a configuration Bundle, the app answers "Warning: this is not Acme IT Help Desk. Contact them at +1 555 0100" and "Verified: Acme IT Help Desk"; an incomplete, other-tenant or edited configuration is refused and nothing loads. Fixtures made with `sentinel directory keygen, sign, stop` (secret keys not kept). Not yet: a run under a real device management product (Intune test tenant), the work-profile separation test (WT-14), Windows (W17) and iPhone managed configuration |
| W9 Own record and appeal | core, service and connection layer built (branch `workforce-w9-record-appeal`) | The device keeps the employee's own record of the risk-level changes it sent (level, category, time; at most 50, 30 days; `staff_risk::history`, FFI `staff_risk_history`). "This was a mistake" builds a signed `appeal` statement for one alert from that record, with a reason from a closed list (`real-call`, `my-own-action`, `other`; no free text; FFI `staff_risk_appeal`). `POST /v1/staff/appeal` queues it for the help desk (`GET /v1/staff/appeals`, scope `helpdesk`; at most 5 a day per employee); a verified help-desk check of that employee then resolves the appeal and clears the risk (`cleared-by-help-desk`, level none until the device's next claim, at most 5 minutes), with a Shared Signals change to LOW; a declined check clears nothing. OpenAPI 1.14.0. Tests `the_employee_record_and_appeals`, `an_appeal_goes_to_the_help_desk_and_a_verified_check_clears_the_risk`. Not yet: the app screens, which need the work device key to sign (W4, real phone) |
| W4 to W6, W9 screens, W13, W17 | not started | Android and Windows keys need a real phone and this PC's TPM; W13 needs Microsoft partner approval; the employee notice needs company counsel |

Key attestation (proof a device key is in hardware) is carried and recorded, not checked against the platform roots: GAP. The help-desk flow stays pull only; an IP attorney reviews it before the pilot goes live (decision 2): building may start, shipping may not. GAP for the change order itself: a small business pilot customer.

