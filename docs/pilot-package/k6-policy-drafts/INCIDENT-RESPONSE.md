# Incident response plan (DRAFT for K6 Labs)

**Status: DRAFT, not adopted.** See `README.md` in this folder.

Scope: the services K6 Labs runs for Sentinel (the Sentinel service, hosted beacon services for institutions that do not run their own, and the registry signing process), and the Sentinel apps K6 Labs publishes. An institution that runs its own beacon service follows its own plan for that service; section 6 lists what K6 Labs does for it.

## 1. Roles

| Role | Who | Duties |
|---|---|---|
| Incident lead | **[K6 decision]** name and deputy | Declares the incident and its severity, runs the steps below, decides on notifications |
| Technical responder | **[K6 decision]** | Runs the containment steps on the hosts |
| Registry key holder | **[K6 decision]** two named people | Signs registry releases and stop notices on the offline signing machine (`docs/REGISTRY-RELEASES.md`) |
| Communications | **[K6 decision]** | Notifies institutions; never contacts an institution's members directly (breach disclosure to members is the institution's) |

## 2. Severity

| Level | Examples | Response starts within |
|---|---|---|
| 1 Critical | Registry root key or an institution signing key may be exposed; phones could show CONFIRMED for a call the institution did not make | **1 hour, at any time** (suggested value, adopted when K6 Labs merges) |
| 2 High | A service host is compromised; the oblivious relay secret or gateway key leaked; member secrets or phone lookup data at a hosted beacon service may be copied | **4 hours** (suggested value, adopted when K6 Labs merges) |
| 3 Moderate | A service is down; a security event spike (`unknown_key`, `rate_limited`, `member_limit`) without signs of compromise | Next business day |

Sentinel is built so that a breach takes trust away rather than adding it: when anything is down or revoked, phones show "cannot confirm", never CONFIRMED (`docs/RESILIENCE.md`, `crates/sentinel-core/tests/offline.rs`). This is why containment is fast and why most steps below are safe to take early.

## 3. Detection

- Security events from each beacon service: one JSON line per event, no member data (`docs/BREACH-CONTAINMENT.md` section 3.2), forwarded to **[K6 decision]** monitoring.
- The spike pause (over 20,000 contacts in a minute) pauses a beacon service by itself and writes `spike_pause`.
- Member reports through support (docs/SUPPORT.md): "Sentinel showed CONFIRMED for a scam" goes to the incident lead at once.
- Health checks on every role (`GET /healthz`). Outside check: `scripts/ops/monitor.py` (health, TLS certificates, registry signature and expiry, relay key, beacon freshness; posts failures to a webhook). **GAP**: a host to run it from, the alerting tool and the on-call rota come with the hosting choice (`docs/OPERATIONS.md`).
- Reports from institutions and from the public (`SECURITY.md`).

## 4. Response steps

Steps follow the runbooks already in the repository; the plan adds who decides and who is told.

1. **Declare.** The incident lead records the time, the severity and what is known, in **[K6 decision]** (an incident log that is not on the affected host).
2. **Contain.** For a beacon service: pause it (`POST /v1/pause` or the pause file). For a signing key: sign a stop notice with the emergency key and post it (`POST /v1/stop`); every enrolled phone revokes the key at its next download, about a minute. For the relay secret or gateway key: the steps in `docs/OPERATIONS.md` (Incident steps). Runbook: `docs/BREACH-CONTAINMENT.md` section 4.
3. **Notify institutions** affected or possibly affected (section 5).
4. **Rotate** the exposed keys and secrets (`docs/BREACH-CONTAINMENT.md` section 4, step 3) and publish a new registry release if a signing key changes.
5. **Recover** and resume (delete the pause file on the host; the `resumed` event is written).
6. **Review** within **10 business days** (suggested value, adopted when K6 Labs merges): timeline from the audit log (`--verify-audit`) and the security log, cause, what changes; a finding in `docs/FINDINGS.md` if the cause is in Sentinel's code.

## 5. Notifying institutions

- **Time:** K6 Labs notifies each affected institution within **24 hours** (suggested value, adopted when K6 Labs merges) of declaring a severity 1 or 2 incident (options were 24 hours, 36 hours, or "without undue delay and within 72 hours"; 24 hours is suggested because a federally insured credit union has 72 hours to report a reportable cyber incident to NCUA once it reasonably believes one happened, including one at a third party, and the institution needs time to decide: **VERIFY** with counsel against 12 CFR 748.1(c) and each institution's contract).
- **Why the time matters:** a federally insured credit union must notify the NCUA within 72 hours of reasonably believing a reportable cyber incident occurred, including one at a third-party service provider (12 CFR 748.1(c), in force since 1 September 2023). **VERIFY** with counsel, and confirm whether state-chartered institutions have other deadlines. A vendor deadline well inside 72 hours leaves the institution time to assess and report.
- **Channel:** **[K6 decision]** the institution's named security contact, by phone and in writing.
- **Content:** what happened, when, which of its services and keys are affected, what K6 Labs has done (pause, stop notice, rotation), what the institution should do, and the next update time. Never member data.

## 6. Institutions that run their own beacon service

K6 Labs provides on request: a stop notice signed with the Sentinel operator's emergency key, when the institution cannot sign one in time; a new registry release listing the institution's new signing key; and help reading its audit and security logs. The institution leads its own incident.

## 7. Testing this plan

A tabletop exercise of a severity 1 incident **before the pilot and then twice a year** (suggested value, adopted when K6 Labs merges), using the breach test as the script (`crates/sentinel-relay-svc/tests/breach.rs`: stolen key, stop notice, phones show cannot confirm).
