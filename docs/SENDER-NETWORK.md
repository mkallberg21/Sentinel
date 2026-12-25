# Verified-sender network

Status: built in the registry format (`InstitutionKind` accepts any organization kind, `crates/sentinel-trust/src/registry.rs`) and in the Sentinel service (`crates/sentinel-relay-svc/src/senders.rs`, nine routes, started with `--senders-file`), with an end-to-end test (`crates/sentinel-relay-svc/tests/senders.rs`). Not built yet: an SMS or voice provider account for number codes, billing, a web page for applicants, device-side counts, and the operator's review screen (the operator uses the API). No real organization has enrolled.

## What it is

Until now the signed registry listed banks, credit unions, card issuers, payment apps, insurers and government services, added by the operator by hand. Scams impersonate many more organizations: power companies, hospitals, delivery firms, retailers, phone companies. The network lets any organization that calls, texts or emails consumers enroll itself, prove what is really theirs, and be listed in the next signed registry release. From then on every Sentinel device treats its name the way it treats a bank's: its own proven mail, carrier-attested calls and Sender Passes verify, and anything else using its name is NOT CONFIRMED or contradicted, with the safe route from the registry.

Consumers verify for free. The organization pays (section 4 of docs/ACQUIRER-PLAN.md).

## Registry format change

`kind` was a closed list. An app that met a kind it did not know refused the whole registry, so a new kind was a format change. Kinds are now lower-case words; this build knows `utility`, `healthcare`, `retailer`, `telecom`, `delivery` and `technology` as well as the financial kinds and `government`, and keeps any other well-formed word exactly as written, so the signature still verifies and later kinds never break an installed app. Existing signed releases verify unchanged (`format_vectors`). No app with the closed list has been released, so nothing in the field is affected. The weekly report's "posed as" counts include only financial and government kinds; businesses have no row yet (GAP).

## Onboarding

| Step | Route | Automatic check |
|---|---|---|
| Apply | `POST /v1/senders` | Names plain text, 1 to 5 domains, up to 10 numbers in E.164, safe route on `https://`. Returns an applicant token (stored only as a hash) and a proof token per domain. 100 applications an hour in total |
| Prove domains | `POST /v1/senders/{id}/check-domains` | Fetches `https://<domain>/.well-known/sentinel-verify.txt` (no redirects, 4 KB at most) and looks for the domain's token |
| Prove numbers | `POST /v1/senders/{id}/send-codes`, `/prove-number` | Six digits sent to each number by text or voice, valid 15 minutes, 5 tries, 3 sends a day per number |
| Status | `GET /v1/senders/{id}` | Every check and the tier |

Checks and tiers:

| Check | Pass when |
|---|---|
| `domains-proven` | Every domain served its token |
| `numbers-proven` | Every number's code was entered |
| `domain-age` | Every domain was registered at least 90 days ago (RDAP); unknown is pending |
| `safe-route-on-domain` | The safe route's address is on a proven domain |
| `name-collision` | No name or alias uses the name of a listed organization or another listed sender, unless it shares that organization's domain (the same organization) or the operator decided otherwise |
| `identity` | The Legal Entity Identifier's legal name (GLEIF, active entities only) matches, or the operator checked documents |

| Tier | Meaning | On devices |
|---|---|---|
| 0 | Applied | No |
| 1 | Controls its domains and numbers | No: control of a domain is not identity, and lookalike domains are cheap |
| 2 | Tier 1 and every check passes | Listed in the next registry release |
| Institution grade | Signed contract, contact beacon, keys in an HSM | Added by the operator, as for banks |

## Revocation and abuse

- `GET /v1/senders/export` re-fetches every listed sender's domain proofs and leaves out any that stopped serving them (`domain-lost`: a sold or lapsed domain), and suspends them.
- The operator suspends with a reason code (`abuse-reports`, `identity-mismatch`, `domain-lost`, `owner-request`) through `POST /v1/senders/{id}/suspend`; the next registry release leaves the sender out, and the existing emergency stop notice covers anything that cannot wait for a release.
- Consumer reports of a listed sender's messages arrive through the existing scam-report path (threshold intel). Automatic suspension from those reports is not built (GAP); the operator acts on them.

## Acceptance test

"A non-bank test organization (a utility) enrolls self-serve in under a day, and its spoofed texts show NOT CONFIRMED" (`a_utility_enrolls_itself_and_its_spoofs_are_not_confirmed`): Lakeshore Power (fictional) applies, serves its token, proves its number (one wrong code first), passes the LEI check, reaches tier 2, is exported by the operator and signed into a registry together with the starter registry. On a phone: three spoofed texts using its name or alias from another number are not verified and not delivered plainly, each with the registry's safe route; its own email with a Sender Pass is verified; a friend's text mentioning the town is not warned. The machine time of the whole onboarding is printed; the applicant's own steps (publishing a file on their web server, reading a text) and the operator's export and signing are not measured (modeled as minutes to hours, which is how "under a day" is met). The test uses fakes for the web, the text provider, RDAP and GLEIF. A run against a real domain and a real text provider is a GAP.

Also tested: a lookalike domain registered last week stays at tier 1 (`domain-age` fails); "Chase Energy" stays at tier 1 even after an identity review (`name-collision` with Chase in the starter registry); a domain that never served its token stays at tier 0; a listed sender that stops serving its proof drops out of the next export; malformed applications are refused.

## Network metrics

| Metric | Source | Status |
|---|---|---|
| Senders enrolled, by tier and kind; median time from application to listing | `GET /v1/network/metrics` | Built |
| Verified contacts per day | Institution beacon services' own counts (`GET /v1/report`, institution-export branch) | Built on a branch, institution-side only |
| Devices verifying | Registry downloads per day at the Sentinel service, counted without any device identifier | GAP |
| Share of a sender's traffic verified | The sender's own sending volume against contacts recorded or passes issued | GAP: needs the sender to report volume |
