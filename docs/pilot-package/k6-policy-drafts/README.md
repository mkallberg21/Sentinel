# K6 Labs policy drafts for the pilot security review

**Status: DRAFT, not adopted.** These are drafts for K6 Labs to review, change and adopt. Until K6 Labs signs a document here, the matching answers in `../SECURITY-QUESTIONNAIRE.md` stay "K6 Labs to supply", and nothing in this folder may be given to an institution as K6 Labs' policy.

Every control a draft describes points at code, a test or a runbook that exists in this repository. Choices only K6 Labs can make (names, notification times, recovery targets, providers) are marked **[K6 decision]** with options. Where the drafts gave a suggestion, the suggested value is now written in and marked "suggested value, adopted when K6 Labs merges": proposed, not decided, until K6 Labs merges the change that wrote it. Names and providers are still blank. Regulatory statements are marked **VERIFY** until K6 Labs' counsel confirms them.

| Draft | Answers, once adopted | Decisions it needs |
|---|---|---|
| [INCIDENT-RESPONSE.md](INCIDENT-RESPONSE.md) | G1 (incident response plan and notification time) | Named incident lead and deputy; notification time to institutions; contact channel |
| [CONTINUITY.md](CONTINUITY.md) | G2 (business continuity and disaster recovery) | Recovery time and data loss targets; backup provider; test schedule |
| [ACCESS-CONTROL.md](ACCESS-CONTROL.md) | C4 (vendor staff access), C5 (multi-factor authentication) | Named administrators; identity provider; review cadence |
| [SUBPROCESSORS.md](SUBPROCESSORS.md) | G4 (subprocessors), A8 (where data is stored) | Host, region, oblivious relay operator, email provider |

Not drafted here, because no document can answer them: G5 (insurance, SOC 2, ISO 27001: K6 Labs holds none of these today, **GAP**; a SOC 2 Type I readiness assessment is the usual first step), G6 and A7 (contract terms for audit rights and data use, for K6 Labs' counsel).

## Adopting a draft

1. K6 Labs fills every **[K6 decision]**, resolves every **VERIFY**, and removes the DRAFT line.
2. A K6 Labs officer signs it (date and name in a signature row at the end).
3. In the same change, the questionnaire answer it covers points at the adopted document instead of "K6 Labs to supply".
