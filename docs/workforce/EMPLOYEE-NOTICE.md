# Employee notice for the workforce edition (DRAFT for company counsel)

**Status: DRAFT, not adopted.** Each company that deploys Sentinel to staff gives its employees a
notice in its own name. This is the starting text, written from what the code does today
(main, after #107). The company's counsel must review it before any employee sees it, including
whether the company's states require a specific electronic-monitoring notice or consent
(**VERIFY** with counsel; some states have their own notice rules for employers that monitor
electronic communications). Nothing here is legal advice.

It replaces the earlier draft in PHASE0-DESIGN.md section 4.2. That draft promised two things
that are not built yet: an in-app record of every risk alert about the employee, and a one-tap
appeal. They are listed under "Not built yet" below and must stay out of the notice until they
exist.

## The notice

> **What Sentinel does on your work device.** Sentinel checks whether calls, texts and emails
> that claim to come from our help desk, our executives, our finance team or our vendors
> really do. It checks on your device. The words of your messages and emails, your calls,
> the sites you visit and your personal apps are never sent to us or to anyone else.
>
> **What we, your employer, can see.**
> - Monthly totals across the company, such as how many help-desk checks were started and how
>   they ended. A total from 1 to 4 is shown as 0, so a small team's single event does not
>   show.
> - When you choose to verify yourself to the help desk: whether you approved, declined or
>   said someone else called you, with the time.
> - Payment checks: whether a payment or bank-detail change was verified, and by which work
>   devices.
> - Short-lived risk alerts from your work device. They name you, a level (none, elevated or
>   high) and one kind of risk from a fixed list (for example "remote access during an
>   unverified call"). They never say who contacted you, what was said, or which app. Each
>   alert lasts at most 5 minutes; your device sends a new one only when the level changes or
>   when you sign in to a protected app.
> - Anything you choose to report to security. Before you send a report, your device shows you
>   everything it will send. A copy of a message is sent only if you attach it yourself, as a
>   separate step; every time security opens it, that is logged.
>
> **What we cannot see.** What any message or call said, who you talk to, what sites you
> visit, which apps you have, and anything in your personal profile or personal apps.
>
> **On your own phone.** Sentinel for work runs only in the work profile or the managed work
> app. It does not look at the personal side of your phone.

## Where each sentence comes from

| Notice says | Code or test that makes it true |
|---|---|
| Checks happen on the device; message words, calls, browsing and personal apps never leave it | No route or format carries content: `deny_unknown_fields` statements with no text field (`sentinel_trust::devicekey`, test `no_field_can_carry_content`); threat model WT-9 |
| Monthly totals, 1 to 4 shown as 0 | `sentinel-beacon-svc/src/staff_report.rs` (fixed counter list, floor of 5, weekly only at 200 staff or more); tests `monthly_report_counts_without_people`, `weekly_reports_need_200_staff` |
| Help-desk verification result and time | `staff.rs` challenge and approval routes; tests `help_desk_verification_acceptance_cases` |
| Payment checks and which devices | `staff.rs` payment routes; test `payment_checks_and_risk_claims` |
| Risk alerts: name, level, one category, 5 minutes, new one only on change or sign-in | `sentinel_core::staff_risk` (closed events, no content), `devicekey::MAX_LIFETIME_SECS`; tests `staff_risk::tests::*`, `a_contradicted_item_raises_the_staff_risk_and_a_restart_keeps_it` |
| Reports: shown first, attachment only by a separate step, each opening logged | `devicekey::report_preview` (a test checks no sent field is left out), `post_security_report` (attachment bound by hash), `get_report_attachment` (audit record per read); test `report_to_security_with_and_without_an_attachment` |
| Risk changes may go to the sign-in system | Shared Signals transmitter (`ssf.rs`): level, previous level and category only; test `risk_level_changes_reach_a_shared_signals_receiver` |
| Work profile only on a personal phone | **GAP.** The separation is the design (PHASE0-DESIGN.md section 7, WT-14) but the work-profile build and its test are not done (W10). Keep this sentence out of the notice until it is |

## Not built yet (keep out of the notice until built)

| Promise | What it needs |
|---|---|
| "You can see every risk alert about you in the app" | The record is kept on the device (`staff_risk::history`); the app screen showing it needs the work device key (W4) and W9's screens |
| "Appeal any decision with one tap" | The appeal and its route are built (`POST /v1/staff/appeal`, resolved by a verified help-desk check); the screen needs W4 and W9, plus the company's appeal process |
| Work-profile-only operation on personal phones | W10's work-profile part and its test that work mode refuses personal sources (the managed-configuration reading is built; the separation test is not) |

## For counsel

- Retention: risk claims, challenges and payment checks are kept in the service's memory only;
  a restart forgets them. Device keys are saved. Reports to security are kept in memory for at
  most 30 days. Monthly counts are kept 13 months. **VERIFY** these against the company's own
  retention policy and any law that applies.
- The risk alert names the employee on purpose: conditional access only works if the sign-in
  system knows whose device is at risk (PHASE0-DESIGN.md 4.1). Counsel should decide whether
  this needs consent rather than notice where the company operates (**VERIFY**).
- Never describe Sentinel to employees as monitoring software, an MDM, an EDR or an email
  gateway; it is none of these (owner rule).
