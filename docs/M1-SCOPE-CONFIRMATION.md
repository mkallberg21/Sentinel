# Milestone 1: scope confirmation for milestones 2 to 5

Sign-off item 4 of the Milestone Agreement: "The milestone 2 to 5 scope is confirmed in writing, including anything moved because a test failed."

This document lists, for each later milestone, what stays as agreed, what changes because of the milestone 1 feasibility tests (docs/M1-FEASIBILITY-REPORT.md), and the targets that later sign-off items refer to. It is a proposal from K6 Labs for Project ROBZ to accept. Items marked *provisional* depend on a device test still pending; if that test comes out differently, this document is updated and re-sent before the affected milestone starts.

## Changes at a glance

| Milestone | Change | Reason | Effect on sign-off |
|---|---|---|---|
| 2 | **Default dialer dropped.** Calls are covered by the call screening role, which needs no restricted permission | V5: Play policy; call screening does the job | None (the dialer was not a sign-off item) |
| 2 | **Play build reads texts only as the default SMS app.** The `RECEIVE_SMS` receiver stays in development and sideloaded pilot builds only | V5: Play allows SMS permissions only for the default SMS handler | Play submission is for the default SMS and call screening roles, as agreed |
| 2 | **Scam library targets set** (below) | Required by milestone 2 sign-off item 4 | Defines "below the targets" |
| 2 | **Real-world samples added to the scam library** from public collections whose licences allow it, alongside the synthetic sets | The agreement asks for real-world samples; today's library is synthetic (finding F-3) | None |
| 2 | **Phones lock 56 KB of memory, not 4 MB.** An item bigger than the locked arena is held, never checked in unlocked memory | E2: Android caps locked memory at 64 KB per app | Texts and calls fit; the Android app does not take full emails (the mail client is desktop and iPhone) |
| 4 | **Link protection path: DNS-only VPN (packet tunnel) plus the Safari extension.** The DNS proxy is dropped | V2: a DNS proxy needs a supervised device | "the DNS or VPN path chosen in milestone 1" is the packet tunnel |
| 4 | **No automatic CONFIRMED at ring time on iOS.** Verify caller is a tap, as the design said | V3: Live Caller ID Lookup carries only the number, never the per-customer secret | None (milestone 4 asks for Verify caller) |
| 4 | **Live Caller ID Lookup moved to optional, after Apple approves our endpoint**: automatic labels for registry institutions' numbers and reported scam numbers | V3: Apple must validate the endpoint; no fixed timeline | Not a sign-off item; added if approval arrives in time |
| 4 | **Texts and calls do not feed the cross-channel chain on iOS.** Shown in the app and the documentation | V1: the message filter cannot write to shared storage; the call directory sees no calls | This is exactly milestone 4 sign-off item 3 |
| 4 | **The call directory also labels reported scam numbers** from the threshold intel list (milestone 5), passed through the App Group | V1: the extension can read what the app writes | None |
| 5 | **Voice target set** (below); voice checks stay desktop only | Phones do not let apps hear call audio | Defines "meet the target" |
| 5 | **Voice challenge on phones is a prompt only** (the phrase and the family code word), with no voice scoring | As above | None |

Nothing else moves. In particular, call screening on Android works inside its 5-second limit with the beacon check (V4), so milestone 3's automatic CONFIRMED and NOT CONFIRMED on Android stays as agreed.

## Milestone 2: shared core, Android and desktop

| Element | Scope | Status today |
|---|---|---|
| Shared core S1 to S4, S6 to S8 | As agreed | Built; 62-check worked example passes on Windows, Linux, macOS, Android emulator, iOS Simulator |
| Bindings | As agreed | Built |
| Android app | Call screening; **default SMS app option**; local VPN link checks; QR scanner; warnings with safe routes; Balanced and Fortress | All built except the default SMS app option |
| Desktop app | Mail client (Outlook and IMAP); browser extension (Chrome, Edge, Firefox); local DNS link checks; QR from screen | IMAP and browser extension built; QR from screen built (Windows, macOS); Outlook sign-in and local DNS link checks not built |
| Share-to-check | Text, email, link or screenshot | Text and link built; **screenshots** not built |
| Institution registry | Starter signed registry and update channel | 8 institutions with sourced numbers (5 banks, IRS, USPS, Cash App); signing tool and update channel built; more institutions need a person to read their contact pages |
| Test suite | Real-world and synthetic samples, rates on every change | Synthetic library runs in CI; real-world samples to add |
| Google Play submission | Default SMS and call screening | Needs a Play developer account |

**Scam library targets** (milestone 2 sign-off item 4), measured on a held-out set not used for tuning, with real-world samples included:

| Measure | Target | Measured today |
|---|---|---|
| Missed scams that claim an institution | at most 15% | 8% and 5% on the synthetic held-out sets (12 of 13, 19 of 20 caught). Real phishing texts never trained on: 12% missed (242 of 276 flagged), though few of them name a US registry institution |
| Legitimate messages **held** (not delivered) | at most 1% | **0%**: 0 of 2,351 real texts; 0 of 11 and 0 of 20 synthetic |
| Legitimate messages warned about or held | at most 5% | **0.3%** on real texts (8 of 2,351); 0% and 5% synthetic |

Real texts: the half of the SMS Spam Collection (UCI, CC BY 4.0) never used in training, through the whole engine with the real US starter registry (`cargo run -p sentinel-core --example real_sms`; docs/real-sms-report.json; docs/MODEL.md). Synthetic sets: `cargo run -p sentinel-core --example rates`. The two legitimate messages that used to be held (both naming the payment app Lakeside Pay) are fixed: words in an institution's name no longer count as scam stages, and a contradicted claim with nothing to act on is warned about, not held. Still needed for milestone 2 sign-off: real texts impersonating US institutions in the registry, to measure the claim check on real traffic; the real phishing set (docs/real-smishing-report.json) measures the scam detector, and the synthetic catch rates are modeled.

## Milestone 3: contact beacon and institution toolkit

Scope as agreed. Status: beacon publisher, enrollment and unenroll, toolkit (per-system keys, rate limits, audit log, Python and JavaScript clients), Sender Pass issuer, oblivious relay for beacons and the registry, automatic check at ring time on Android, Verify caller on desktop, Android and iPhone, offline revocation: all built and tested. Open: the pilot institution's security package, and production hosting of the relay by a separate company.

**Decision needed from Project ROBZ:** the pilot institution, or a K6-hosted test institution, for sign-off item 1 (the agreement allows the latter if the pilot is not ready by week 7).

## Milestone 4: iOS app

| Element | Scope after milestone 1 | Status today |
|---|---|---|
| Text filter extension | As agreed: S2 to S4 offline on texts from unknown senders | Built, Simulator-tested |
| Call directory extension | Institution numbers and **reported scam numbers** | Institution numbers built |
| Link protection | Safari extension plus **DNS-only packet tunnel** | Safari extension built; packet tunnel not built (Android version built) |
| Mail client | As agreed; tracking pixel removal included | IMAP built; Outlook sign-in and pixel removal not built |
| Verify caller and share-to-check | As agreed | Built |
| App Store submission | As agreed | Needs an Apple developer account |
| Live Caller ID Lookup | **Optional**, after Apple approval | Not started |

## Milestone 5: guardian, threshold intel, VoIP voice

| Element | Scope | Status today |
|---|---|---|
| Guardian mode (S9) | As agreed, including zero-knowledge proofs of block counts | Pairing and content-free alerts built on all apps; **zero-knowledge proofs not built** |
| Threshold intel (S10) | As agreed; now covers scam numbers as well as stores | Built and tested |
| Voice detection | Desktop calls, as agreed | Model v3 built and measured (50% caught at 0.25% false alarms, clean, unseen attacks); below target |
| Fortress mode and voice challenge | As agreed; on phones the challenge is a prompt | Built |

**Voice target** (milestone 5 sign-off item 3), proposed now so it is set "at the start of the milestone": on the held-out ASVspoof 2019 evaluation set (attacks not seen in training), **at least 80% of synthetic speech caught with at most 2% of real speech flagged, on clean audio**, with phone-band and VoIP-codec results reported alongside. Today's model catches 45% at 0.55% false alarms (docs/VOICE.md), so this target needs the stronger model the plan budgets for (a rented GPU).

## Accepted by

| | Name | Signature | Date |
|---|---|---|---|
| K6 Labs: submitted | | | |
| Project ROBZ: accepted | | Signed (signed copy held by Project ROBZ) | 2026-12-11 |
