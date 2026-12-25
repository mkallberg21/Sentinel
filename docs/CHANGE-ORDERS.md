# Change orders

Optional work added to the milestone plan by change orders 1 to 16 (the agreement revised 24 December 2026). Each change order is authorized separately; none changes a milestone or the percentages in docs/MILESTONE-STATUS.md. Status words: **not started**, **building** (on a branch), **built** (merged, sign-off items checked), **waiting** (code done, an outside party is needed).

Every item here follows the same rules as the milestones: nothing about a member's messages, calls or browsing leaves the device unless the member sends it; no background services, polling or wake locks; no access granted without the member's choice; insurance and reimbursement only through a licensed insurer.

| # | Change order | Status | Sign-off items met | GAP (outside party) | Build date |
|---|---|---|---|---|---|
| CO-1 | New scam sites in minutes | not started | | phishing feed licences | 12 Feb 2027 |
| CO-2 | Gmail and Outlook on Android | not started | | Google's Gmail security assessment (Gmail accounts only) | 5 Feb 2027 |
| CO-3 | Breach exposure check (email and phone) | not started | | a breach data licence allowing partial-hash email and phone lookups | 22 Jan 2027 |
| CO-4 | Account security check | building (branch `co-4-account-check`) | see below | none | 22 Jan 2027 |
| CO-5 | Credit monitoring and data broker removal, by referral | not started | | partner agreement | 15 Jan 2027 |
| CO-6 | Breach-aware protection | largely built before the change order: threat advisories (docs/ADVISORIES.md) | see below | production advisory key in a key store | 22 Jan 2027 |
| CO-7 | Silence reported scam numbers | not started | | IP attorney review before release | 15 Jan 2027 |
| CO-8 | Live caller labels on iPhone | not started | | Apple's approval of the lookup service | 5 Feb 2027 |
| CO-9 | Post-call review | not started | | legal review before release | 29 Jan 2027 |
| CO-10 | Free tier and family plans | not started | | milestone 6 billing, store accounts, prices | 12 Feb 2027 |
| CO-11 | A person when it matters | partly built before the change order: panic help shows the institution's verified number from the signed registry (worked example SC2) | | support partner for direct customers | 15 Jan 2027 |
| CO-12 | Small business edition | design only (branch `workforce-design`) | | a small business pilot customer | 12 Feb 2027 |
| CO-13 | Scam check inside the institution's own app | not started | | a pilot institution for its own app | 29 Jan 2027 |
| CO-14 | Independent proof of privacy | not started | | the audit firm | 5 Feb 2027 |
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
| Android | built; instrumented tests compile | `AccountCheckOnDeviceTest` (answers persist, important gaps first, stored file holds only fixed ids and choices); run on an emulator or phone: GAP until the next device run |
| iPhone | written, not yet compiled | `AccountCheckTests` (3 tests); iPhone code is verified only by CI, paused until 1 January 2027 |
| Desktop | built | desktop `cargo test` and clippy |
| No network requests | by construction | none of the new code calls the network; a traffic capture on each platform is part of the CO-14 traffic review |

## CO-6 Breach-aware protection

Threat advisories already do what change order 6 describes: when a verified breach at a registry institution is published, the watchtower signs an `institution:<id>` advisory lasting 90 days, and an unproven text or email claiming that institution with a story, pressure or a request is held rather than warned; a proven sender is never affected (worked example B1 to B5, `cargo test -p sentinel-watchtower`). Android, iPhone and desktop load the signed list from `GET /v1/advisories`. What remains is the production advisory key in a key store, listed in the production registry (milestone 3 and 6 hosting and key storage).
