# Traffic review plan (change order 14)

The milestone 6 app security audit is extended with a network traffic review: an independent firm captures every byte each app sends while every feature runs, and confirms that nothing about a member's messages, calls, browsing, contacts or accounts leaves the device. This file is the plan the firm runs; the firm is hired by Project ROBZ (GAP).

## Setup

- Devices: one Android phone (Android 14 or later), one iPhone (iOS 17 or later), one Windows computer and one Mac, each with a fresh install of the release build under review.
- Capture: an intercepting proxy, its certificate installed by the firm's usual method for release apps, plus a packet capture on the network, to catch anything that bypasses the proxy.
- Services: the pilot test environment (`scripts/pilot-test-env.py`) or the hosted pilot services, with the oblivious relay on.
- Planted values: before the run, the firm writes down a set of values that must never appear in any capture: a test email address and its password, a test phone number, a message body with a unique phrase, a link the member opened, a payee, a code word, the member's answers to the account security check, and the registry enrollment secret.

## What every capture must show

| Rule | How to check |
|---|---|
| No planted value appears, in any encoding | search the decrypted capture for each value as text, URL-encoded, Base64 and hex |
| Lookups that leave the device carry only a hash prefix | `/v1/breach/range/{prefix}`: 5 hex characters; `/v1/exposure/range/{prefix}`: 6 hex characters |
| Requests to the Sentinel service go through the oblivious relay when it is set | the service sees no device IP address; the relay sees no request content |
| Nothing is sent in the background | with the app closed for 30 minutes, no request is made (Family Guardian's scheduled check excepted on Android, about every 15 minutes, which sends only sealed fixed-size alerts) |
| Third parties are only those listed | mail providers (Google, Microsoft and the member's IMAP server, only when Inbox Check is connected), the Sentinel service, the oblivious relay, and app store billing |

## Feature by feature

Each feature is run once with planted values and once without; the two captures are compared.

| Feature | What may be sent | Route |
|---|---|---|
| Registry and advisories | nothing about the member | `GET /v1/registry`, `GET /v1/advisories` |
| Contact beacon at ring time | institution id only | `GET /v1/beacon/{institution}` |
| Shop Check and Link Guard | registrable site name of a link the member opens, for the domain age and scam store list | `GET /v1/domain-age/{site}`, `GET /v1/intel/shops` |
| Scam store and number reports | a keyed fingerprint, never the site or number in clear | `POST /v1/intel/register`, `POST /v1/intel/report` |
| Password breach check | 5 hash characters | `GET /v1/breach/range/{prefix}` |
| Email and phone breach check (CO-3) | 6 hash characters | `GET /v1/exposure/range/{prefix}` |
| Account security check (CO-4) | nothing | none |
| Silence reported numbers (CO-7) | nothing | none |
| Post-call review (CO-9) | nothing | none |
| Ask before sending money (CO-13) | nothing | none (the answer goes to the institution's app on the same phone) |
| Credit monitoring referral (CO-5) | the partner's page is opened in the browser with nothing added | the partner's own site |
| Safe code and member verification | per-minute tags and signatures, no member id | `/v1/ask/...`, `/v1/member-key`, `/v1/member-verify/answer` |
| Family Guardian | sealed fixed-size alerts | `/v1/guardian/...` |
| Weekly report email | counts and one stage word | `/v1/report/...` |
| Desktop billing | a claim hash, never an email address in clear | `/v1/billing/...` |
| Inbox Check | IMAP or the provider's API, from the device to the member's own mail provider; nothing to Sentinel | provider only |

## Report

For each platform and feature: pass or fail, the capture file's SHA-256, and for any fail the request, the value found and where. A fail is a finding in docs/FINDINGS.md and blocks release until fixed and re-captured.

## Reproducible builds

So that anyone can check the published apps match the code: `scripts/repro-check.sh` (command-line tool and services) and `scripts/repro-check-android.sh` (the Android shared core and the unsigned release APK) build twice in separate folders and compare SHA-256. Results are recorded in docs/CHANGE-ORDERS.md under CO-14.
