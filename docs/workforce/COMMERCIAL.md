# Sentinel Workforce Edition: packaging, prices and pilot metrics

Draft 0.1, 15 December 2026. Prices are **proposals**. Every competitor figure is marked as read from a vendor's public page on 15 December 2026, or as **VERIFY**. Respecting the standing rule for the member product, there is no loss reimbursement, insurance or guarantee in any package. The value is the product itself.

## 1. Packaging

| Package | Phase | Who buys | What is in it |
|---|---|---|---|
| **Staff protection add-on** | P1 | A credit union or bank already buying member protection | Company directory, verified internal contacts, help-desk caller verification, payment and bank-detail checks, scam in progress with incident signals, monthly reports, conditional access through the institution's identity provider when available |
| **Business plan** | P2 | Companies of 25 to 2,000 staff, starting with healthcare, legal and accounting | Same as the add-on, hosted, with the web console, SSO and SCIM, device management packages and SIEM export |
| **Business plus** | P2 | Companies with high-value payments or remote executives | Adds verified meeting participants and ticket-tool and accounts-payable connectors |
| **MSP edition** | P2 | Managed IT service providers | Multi-client console, wholesale price, white-label help-desk page |

## 2. Proposed prices and rationale

| Package | Proposed price | Rationale |
|---|---|---|
| Staff add-on, pilot | **Included at no charge** for the pilot term | The pilot's purpose is outcome evidence. Charging for staff seats would slow the member contract |
| Staff add-on, after the pilot | **$5 per employee per month**, minimum $200 per month | A credit union of 60 staff pays $300 a month, small beside one prevented help-desk takeover or vendor payment fraud. It sits between the identity and endpoint tools it works beside (anchors below) |
| Business plan | **$6 per employee per month**, annual | Priced near the identity layer it adds to, not as a replacement for any of the tools listed below |
| Business plus | **$9 per employee per month**, annual | Meeting verification and connectors are the features a deepfake-wire buyer asks for |
| MSP edition | **$3.50 per seat per month wholesale**, MSP sets its own price | Leaves the MSP room for its margin at a resale price near the business plan (VERIFY typical MSP security margins) |

**Anchors read from vendor pages on 15 December 2026** (US list prices, per user per month, paid yearly):
- Microsoft Entra ID P1: $7.00.
- Microsoft Entra ID P2: $10.00.
- Microsoft Entra Suite: $12.00.
- Microsoft Defender for Business: $3.00.
- Microsoft 365 Business Premium: $22.00.

**VERIFY before any price goes to a customer** (no public price found, or not checked):
- Help-desk identity verification products (for example Nametag);
- mobile threat defense (for example Lookout, Zimperium);
- email security with impersonation protection (for example Abnormal);
- call authentication and deepfake detection (for example Pindrop, Reality Defender).

These companies are named as examples of each category, not as checked competitors.

## 3. Pilot metrics (credit union staff rollout)

Every result is labelled **real** (from the pilot) or **simulated** (from planned test calls or messages the credit union's security team sends with a known count). Targets are written now, before the pilot, and are not changed after it starts.

| Metric | How it is measured | Target | Label |
|---|---|---|---|
| Enrollment | Enrolled staff devices divided by staff in scope, week 4 | At least 90% | Real |
| Help-desk resets verified | Password, MFA and device resets with an approved Sentinel check, divided by all such resets in the help desk's own log | At least 95% from week 3 | Real |
| Simulated help-desk impersonation stopped | Planned calls to the help desk by the security team posing as staff without the device; share ending not approved | 100% | Simulated |
| Simulated impersonation caught on staff devices | Planned "IT help desk", executive and vendor calls, texts and emails to consenting staff; share shown as not confirmed or contradicted | At least 90% of those on channels Sentinel can see; misses listed by channel | Simulated |
| Real impersonation attempts caught | Count of contradicted contacts claiming directory roles, from monthly reports | Reported as found; no target (unknown base rate) | Real |
| Payment changes verified | Vendor bank-detail changes and payments above threshold with a receipt, divided by all such changes in the AP log | At least 95% | Real |
| False alarms | Genuine internal contacts shown as not confirmed or contradicted, from appeals and a monthly staff survey question | At most 1 per 50 staff per month | Real |
| Conditional-access pauses overturned on appeal | Appeals upheld, divided by pauses | At most 20% (only if conditional access is live) | Real |
| Time to verify at the help desk | Median seconds from code read out to approval, from the service log | At most 60 seconds | Real |
| Employee satisfaction | Survey before and after (1 to 5): "I can tell when a call or message really comes from our IT or finance team" and "Sentinel respects my privacy" | At least 4.0 on both at the end, and higher than before on the first | Real |

**Success, for moving to Phase 2:**
- help-desk resets verified, simulated help-desk impersonation stopped and payment changes verified all meet target;
- false alarms are within budget;
- satisfaction is at least 4.0 on privacy.

Anything missed is reported as missed, with the reason.
