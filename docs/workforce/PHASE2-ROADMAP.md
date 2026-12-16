# Sentinel Workforce Edition: Phase 2 roadmap

Draft 0.1, 15 December 2026. Phase 2 starts after the credit union staff pilot meets its success criteria (`COMMERCIAL.md` section 3). It covers the general business release, starting with regulated industries (healthcare, legal, accounting) and managed IT service providers (MSPs). Estimates are build days and are judgments. Dependencies name what must exist first.

| # | Item | Depends on | Outside needs | Estimate |
|---|---|---|---|---|
| R1 | **Hosted multi-tenant staff service**: per-tenant keys, audit logs, kill switch, rate limits; tenant isolation tests; blast-radius row per tenant | P1 staff routes (W7) | Hosting; SOC 2 scope (R12) | 10 |
| R2 | **Signed audit checkpoints** (closes F-13 for access decisions): log checkpoints signed by a key the operator does not hold, or anchored in the transparency log | Transparency log (verified-contact branch) | A witness operator | 4 |
| R3 | **Web admin console**: enrollment status, directory editing with two-person signing, policy, monthly reports, incident feed | R1 | None | 12 |
| R4 | **SSO for the console** (SAML and OIDC) and **SCIM provisioning** (joiners get enrollment, leavers' device keys revoked within minutes) | R3 | IdP test tenants | 6 |
| R5 | **Okta and Google Workspace** conditional access: Okta through shared signals, Google through its device trust partner path | P1 SSF transmitter (W12) | Partner programs (VERIFY) | 5 each |
| R6 | **Published device management packages**: Intune and Jamf profiles and guides, macOS work mode, silent install everywhere the OS allows | P1 managed configuration (W10) | Apple developer account; Jamf test instance | 6 |
| R7 | **SIEM and XDR exports**: incident signals and monthly counts to Microsoft Sentinel, Splunk, CrowdStrike Falcon (VERIFY each ingestion API) | Institution-export branch; R1 | Vendor sandboxes | 5 |
| R8 | **Ticket-tool integrations**: "verify caller" from inside ServiceNow, Jira Service Management, Zendesk or Freshservice (VERIFY APIs; pick from customer demand) | P1 help-desk routes | Developer instances | 4 each |
| R9 | **Accounts-payable and payment connectors**: receipt required before a vendor bank change or a payment above threshold in common AP tools (VERIFY which) | P1 payment routes | Partner sandboxes | 4 each |
| R10 | **Verified meeting participants**: badge signed by the device key for a meeting id; add-ins for Teams, Zoom and Meet (VERIFY each SDK); flag an unverified participant using a directory name | Device-bound keys on desktop and phones (P1) | Marketplace listings | 15 |
| R11 | **Chat inside Slack and Teams on desktop**: verified internal sender from the chat platform's API (VERIFY), not from screen reading | R1 | Marketplace apps | 8 |
| R12 | **Trust and compliance**: SOC 2 readiness plan, then Type I and Type II audit of the hosted service; security whitepaper; data processing agreement; employee notice template; vendor questionnaire answer set from the code | R1, R2 | Audit firm, counsel, budget | 8 of writing, then audit months |
| R13 | **MSP edition**: one console for many client tenants, MSP-scoped admin roles, wholesale billing, white-label help-desk page | R1, R3, R4 | MSP design partners | 10 |
| R14 | **Push "the help desk is waiting" notice** (no challenge in it) | Push accounts; patent attorney clearance | Firebase, Apple push | 3 |
| R15 | **Deepfake detection as a secondary signal** in meetings: shown only with its measured blind-test figures | Voice plan (`docs/VOICE.md`) meeting its adoption rule | GPU, licensed data | Separate plan |

**Total:** about 130 build days, before the per-integration items multiply (R5, R8, R9) and outside lead times (partner programs, audit, marketplaces).

**Order** (each step gives the next buyer type something to evaluate):
1. R1, R2, R3, R4: the multi-tenant base any business needs.
2. R6, R7, R5: deployable and reportable in a regulated company's existing stack.
3. R12 started in parallel with step 1, because the audit window is months long.
4. R13: the MSP channel.
5. R8, R9, R10, R11: by customer demand.
6. R14, R15: when their outside conditions are met.

**Regulated-industry notes** (VERIFY with counsel before marketing):
- **Healthcare:** the design keeps message content on the device, so the hosted service should not receive protected health information. A business associate agreement may still be requested, so have counsel confirm.
- **Legal:** client confidentiality fits the same content boundary.
- **Accounting:** vendor-payment verification (R9) is the lead feature.
