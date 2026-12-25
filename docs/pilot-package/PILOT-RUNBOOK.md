# Pilot runbook

How a pilot with one credit union runs, from the first security conversation to the decision after it. Written before any pilot institution has signed; every date, name and number marked **[pilot decision]** is agreed with the institution. Everything a member's phone does stays as described in docs/THREAT-MODEL.md: no message content, call audio or browsing leaves the phone, and the institution sees only what its own beacon service already records.

## 1. Before the pilot

| Step | Who | What | Material |
|---|---|---|---|
| 1. Security review | Institution's information security and vendor management | Questionnaire, architecture, data flows, test environment | docs/pilot-package/ (README, SECURITY-QUESTIONNAIRE, ARCHITECTURE, TEST-ENVIRONMENT); docs/audit/ (independent audit reports once they exist) |
| 2. Hands-on test | Institution's security team | Run the one-command test environment and the device tests on their own machine | `python scripts/pilot-test-env.py` (11 checks); docs/pilot-package/TEST-ENVIRONMENT.md |
| 3. Agreement | Both | Pilot terms, data processing terms, success measures (section 4), exit (section 6) | Counsel on both sides (VERIFY: what the institution's regulator expects in a third-party agreement) |
| 4. Hosting | K6 Labs, and a separate oblivious relay operator | Service hosted by K6 Labs and the oblivious relay by another company (docs/OBLIVIOUS-RELAY.md), monitoring on (`scripts/ops/monitor.py`), backups tested (`scripts/ops/drills.py backup-restore`) | docs/OPERATIONS.md |
| 5. Institution service | Institution IT | Beacon service inside the institution's network, signing key in its HSM, API keys per system with the narrowest scopes, audit log shipped to its monitoring | docs/BEACON-SERVICE.md, docs/KEY-CEREMONY.md, docs/INSTITUTION-EXPORT.md |
| 6. Registry | K6 Labs | A registry release listing the institution's real numbers, domains, keys and beacon address, signed in the key ceremony | docs/REGISTRY-RELEASES.md |
| 7. Staff readiness | Institution contact centre and fraud team | How CONFIRMED and NOT CONFIRMED look, safe codes, what to tell a member who calls about a warning, the kill switch | Section 5; docs/SAFE-CODE.md; docs/BREACH-CONTAINMENT.md |
| 8. Drill | Both | One incident drill before members join: key compromise and kill switch (`scripts/ops/drills.py incident`), plus a tabletop of the scenarios in docs/audit/TABLETOP-EXERCISE.md | |

## 2. Phases

| Phase | Who uses it | Length | Leaves the phase when |
|---|---|---|---|
| A. Staff only | Institution staff on their own phones, enrolled as members **[pilot decision: how many]** | **[pilot decision]** | No open finding above low severity; staff can explain each result |
| B. Small member group | Members who opt in after an invitation from the institution **[pilot decision: size and selection]** | **[pilot decision]** | Section 4 measures reviewed together |
| C. Wider group | **[pilot decision]** | **[pilot decision]** | The decision in section 6 |

Members opt in. Nobody is enrolled without their own action in the app, and unenrolling is one step in the app.

## 3. Weekly rhythm during the pilot

- The institution pulls its daily export (`GET /v1/report`, fixed counters only, small counts suppressed: docs/INSTITUTION-EXPORT.md) into its own monitoring.
- K6 Labs reviews monitoring alerts, service health, and any security events the institution chooses to share.
- One weekly call: measures (section 4), member feedback the institution's staff heard, findings, changes planned. Every change to the apps or services in the pilot goes through the usual gate and review ("agents propose, people merge").

## 4. What is measured, and where each number comes from

Only numbers that exist without collecting anything new from members' phones:

| Measure | Source |
|---|---|
| Members enrolled and unenrolled | Institution export: `enrollments`, `unenrollments` |
| Contacts the institution recorded, by channel | Institution export: `contacts_call`, `contacts_sms`, `contacts_email` |
| Safe codes and Sender Passes issued | Institution export: `safe_codes_issued`, `passes_issued` |
| Member alerts ("is this you?", "I think I was scammed") | Institution export: `alerts_is_this_you`, `alerts_think_scammed` |
| Security events (limits, pauses, unknown keys) | Institution export: `security_*` |
| Fraud and impersonation cases among pilot members, compared with the institution's own baseline | The institution's own case system, reported by the institution in aggregate **[pilot decision: definition and baseline]** |
| Contact-centre calls about Sentinel results | The institution's own call records, in aggregate |
| Member experience | An optional survey the institution sends **[pilot decision]** |
| Service uptime and errors | Monitoring (`scripts/ops/monitor.py`) |

Not measured: anything on a member's phone (what was checked, what was warned, what was held). Counting that would need a separate privacy design and the owner's approval first (docs/INSTITUTION-EXPORT.md, Not built yet).

## 5. Support

| Situation | Who | First answer |
|---|---|---|
| A member asks whether a warning is real | Institution contact centre | Call back on the number in the app or on the card; never on a number from the message |
| A member reports a call that showed NOT CONFIRMED but was really from the institution | Institution contact centre, then K6 Labs | Check whether the institution's dialer recorded the contact (its system must call `/v1/contacts` when it dials); a missing record is the usual cause |
| A member says the app showed CONFIRMED for a scam | K6 Labs, at once | Treat as a security incident (docs/pilot-package/k6-policy-drafts/INCIDENT-RESPONSE.md); the kill switch stops all CONFIRMED results while it is looked at |
| The app is not working | K6 Labs support **[pilot decision: channel and hours]** | docs/SUPPORT.md: ask for the support details the person copies from the app; never for a code, a password or a message |
| A security researcher reports a problem | K6 Labs | SECURITY.md |

## 6. End of the pilot

| Decision | What happens |
|---|---|
| Continue to launch | Phase C becomes production; registry and service stay as they are |
| Extend | Agreed changes, new dates |
| Stop | The institution unpublishes its beacon and K6 Labs removes the institution from the next registry release; apps then stop offering CONFIRMED for it. Members are told by the institution and can uninstall; K6 Labs never held anything about them to keep. The institution keeps or deletes its own beacon-service data under its own retention rules |

A short pilot report (measures from section 4, findings and fixes, member feedback) closes the pilot and is the milestone 6 pilot evidence.
