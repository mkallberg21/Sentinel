# Staff pilot runbook (workforce edition)

How a pilot of Sentinel for a credit union's own staff runs, from setup to the decision after it.
Written from what is built on main (after #107). Every name, date and number marked
**[pilot decision]** is agreed with the credit union; nothing here has been run with a real
company yet.

The member pilot has its own runbook (docs/pilot-package/PILOT-RUNBOOK.md). The staff service
is a separate tenant with its own keys on the beacon service the institution already runs
(decision D2), so a problem in one does not reach the other (threat model WT-13).

## 1. What the pilot can and cannot test today

| Part | State | Where |
|---|---|---|
| Signed company directory, admin tool, emergency stop | Built | `sentinel directory keygen, add, remove, sign, verify, emergency-keygen, stop` (W14) |
| Directory contacts checked on every item on the phone | Built in the engine and the app connection layer | W2, `tests/workforce_engine.rs` |
| Help-desk verification (pull approval), payment checks, risk claims, reports to security, monthly reports | Built in the staff service | `sentinel-beacon-svc/src/staff.rs`, `tests/staff.rs` |
| Risk signals on the phone; Shared Signals to the sign-in system | Built in the core and the service | W11, W12 |
| Company directory from managed configuration (Android) | Built; tested on the emulator with a configuration Bundle, not yet under a device management product | W10, `ManagedConfig.kt`, `ManagedConfigOnDeviceTest` |
| Employee app screens, device key in secure hardware, work profile | **Not built** | W4, W5, W9, W10's work-profile part: need a real phone (and the Mac build for iPhone) |
| Microsoft Entra conditional access | **Not built** | W13: Microsoft partner approval |
| Windows install through Intune | **Not built** | W17: code-signing certificate |

**So a pilot today can run the service side with test devices and the reference receiver, not
with employees.** Phase A below can start now; phases B and C wait for W4, W5, W9 and W10.

## 2. Setup

1. **Directory keys** (on an offline machine, kept by two named people **[pilot decision]**):
   `sentinel directory keygen --out dir.key` and `sentinel directory emergency-keygen --out stop.key`.
2. **Directory**: write the source file (help desk, executives, finance, key vendors, each with a
   safe route), add entries with `sentinel directory add`, sign with `sentinel directory sign`,
   check with `sentinel directory verify` against the public registry. A directory that claims
   a public institution's name, domain or number is refused.
3. **Staff service**: the institution's beacon service with
   `--staff-tenant <id> --staff-audience <service id> --staff-count <staff>`; weekly reports
   only with `--staff-weekly-reports` and 200 staff or more (the service refuses otherwise).
   Systems file: one key per system and scope, for example the help desk (`helpdesk`),
   finance (`payments`), the security team (`risk`) and the monitoring tool (`report`).
4. **Shared Signals** (optional): `--staff-ssf-issuer`, `--staff-ssf-audience`,
   `--staff-ssf-subject-issuer`, `--staff-ssf-key-file`; the receiver polls
   `POST /v1/staff/ssf/poll` with the `risk` key. **VERIFY** the event format against the
   receiver product before relying on it.
5. **Employee notice**: docs/workforce/EMPLOYEE-NOTICE.md, reviewed by the company's counsel,
   given to every pilot employee before their device is enrolled.

## 3. Phases

| Phase | Who | Entry | Exit |
|---|---|---|---|
| A. Service only | K6 Labs and the credit union's IT and security teams, test devices | Setup done; directory verified | Every check in section 4 seen once; the security and help-desk teams can explain each result |
| B. IT staff | **[pilot decision: how many]** IT staff on enrolled work phones | W4, W5, W9 and W10 built and run on real phones; notice given | No open finding above low severity; false-positive budget met (section 5) |
| C. Wider staff | **[pilot decision]** | Phase B exit | The decision in section 6 |

## 4. Checks for phase A

| Check | Expected |
|---|---|
| A fake help-desk text from an unlisted number | "Warning: this is not <company> IT Help Desk. Contact them at <directory number>" |
| The real help desk calling from its listed number with full carrier attestation | "Verified: <company> IT Help Desk" |
| A vendor's real domain asking to change bank details | Never verified; "Caution: confirm any bank detail change..." |
| Help-desk check, employee answers "someone called me" | The check fails and a security event is written |
| A payment check against a directory entry | Recorded with the verifying devices |
| A risk level change | One token at the Shared Signals poll; nothing else about the device |
| A report to security without and with an attachment | Queue shows no attachment content; opening it is audited |
| Monthly report | Counts from the fixed list, 1 to 4 shown as 0, current month left out |
| Directory emergency stop | The listed keys are refused on devices from then on, also after a restart |

## 5. What is measured

| Measure | Source |
|---|---|
| Help-desk checks started and their outcomes | Monthly report (`GET /v1/staff/report`) |
| High-risk pauses, and how many the employee successfully disputed | Monthly report plus the help desk's own record. **False-positive budget [pilot decision]**, written down before the pilot, for example at most 1 disputed high-risk pause per 50 employees per month (PHASE0-DESIGN.md 9.6) |
| Reports to security | Monthly report count; the security team's own review |
| Impersonation attempts seen on employees' phones | **GAP**: needs a device count format (with W11's app wiring); not measured |

## 6. End of the pilot

| Decision | What happens |
|---|---|
| Continue | Phase C becomes production |
| Extend | Agreed changes and dates |
| Stop | Remove the staff tenant flags and sign a final directory stop for its keys; devices then stop vouching for directory contacts. K6 Labs holds nothing about employees to keep. The credit union keeps or deletes the staff service's audit log under its own rules |

## 7. Not done yet

- Employee screens, own-record view and one-tap appeal (W9). The notice must not promise them
  until built.
- Phone runs of everything in section 4 (needs W4, W5, W9, W10 and real phones).
- A real identity provider receiving the Shared Signals (W12 tested against our reference
  receiver only; W13 for Entra).
