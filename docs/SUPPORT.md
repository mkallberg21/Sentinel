# Support

How K6 Labs supports people using Sentinel, and the institutions that offer it. It is based on
what the apps and services do today. Hours, staffing, the support channel and the help-desk tool
are not chosen yet (GAP, below).

## 1. What support can and cannot see

Sentinel keeps nothing about a person's messages or calls off the device, and the apps keep no
history beyond the on-screen labels (docs/PRIVACY-POLICY.md). So support has **no account, no
history and no logs about a person** to look up. Everything comes from what the person chooses
to tell or show.

| Support can use | Where it comes from |
|---|---|
| Support details: app version, platform, protection mode, institution list release and dates, linked institutions, company directories, revoked-key count, on/off settings | The person taps **Show support details** (Android: Getting help card; desktop: Getting help section), reads them, and copies them into the support channel. Built from a fixed list by the shared core (`sentinel_core::support`); a test checks that a message's sender, number and words never appear |
| Whether the service is up, the registry fresh and every beacon fresh | `scripts/ops/monitor.py` and the service health checks (docs/OPERATIONS.md, Monitoring) |
| A hosted institution's counts and security events | That institution's own export and security feed (docs/INSTITUTION-EXPORT.md); not member data |

Support never has, and must never ask for: a message's text or a screenshot of it, a phone
number or email address that contacted the person, a one-time code, a password, a Sentinel safe
code, or a guardian pairing code.

## 2. Rules for every support conversation

1. **Never ask for a code, a password or a message.** Sentinel exists because scammers pose as
   support. The apps tell people support will never ask; any agent who asks breaks that promise.
2. **Never contact the person first by phone or text.** Support answers in the channel the person
   used. A scammer calling as "Sentinel support" is then always wrong, and the apps can say so.
3. **Never tell someone a warning is wrong.** Support explains what the warning means and points
   to the number in the app or on the person's card. Only the institution can say whether it
   contacted them.
4. **No remote access.** Support never asks a person to install or open a remote-access tool; the
   app flags those tools during calls.
5. **Money moved, or a code was given out:** send the person to their institution's real number
   (shown in the app's panic help) first, then carry on.

## 3. Common questions

| Situation | First answer | If that does not solve it |
|---|---|---|
| "A call I expected showed NOT CONFIRMED" | Explain: the institution has not recorded that call, so Sentinel cannot confirm it. Call back on the number in the app | Pass to the institution's contact (pilot runbook section 5): its dialer may not record contacts |
| "Sentinel showed CONFIRMED for a scam" | Security incident at once (docs/pilot-package/k6-policy-drafts/INCIDENT-RESPONSE.md). Do not argue with the person | The host's kill switch stops CONFIRMED results while it is looked at |
| "I get no warnings at all" | Ask for support details: is call screening on, are text checks allowed, are notifications on | Android: the person grants the missing role or permission from the app's home screen |
| "The app says the institution list is out of date or EXPIRED" | Ask for support details: the release and its dates. Check the service is serving the current release | Registry update steps (docs/REGISTRY-RELEASES.md) |
| "I want to stop using Sentinel with my bank" | Unenroll in the app (Android, iPhone and desktop each have it) | Nothing is kept by K6 Labs to delete |
| "My guardian alerts stopped" | Ask whether both phones are still paired; the relay keeps alerts for 14 days | Pair again; the relay keeps queued alerts across restarts (docs/OPERATIONS.md) |
| Billing (desktop) | Manage or cancel link in the app | Stripe customer portal (docs/BILLING.md) |

## 4. Escalation

| Level | Who | When |
|---|---|---|
| 1 | Support agent | Questions above |
| 2 | On-call engineer | Service down, registry or beacon stale, a bug with support details attached |
| 3 | Security lead | CONFIRMED shown for a scam, a key suspected stolen, a vulnerability report (SECURITY.md) |

The incident steps are in docs/OPERATIONS.md (Incident steps) and docs/BREACH-CONTAINMENT.md.

## 5. Not done yet (GAP)

| Item | What closes it |
|---|---|
| Support channel, hours and staff | Project ROBZ chooses them (the pilot runbook leaves this as a pilot decision) |
| Help-desk tool | Chosen with the channel; it must not be set to collect message screenshots |
| Support address in the store listings | `support@k6labs.com` is a placeholder in docs/GOOGLE-PLAY-LISTING.md |
| Support details on iPhone | Written (`SupportDetailsSection` in apple/App/Sources/SentinelApp.swift, against the generated Swift binding); compiled and run once GitHub Actions returns on 1 January 2027 |
| Agent training using this page | When the staff are chosen |
