# Pilot institution package

What a pilot institution's security team needs to review Sentinel's contact beacon before the pilot (milestone 3: "security questionnaire answers, architecture and data-flow diagrams, and a test environment for their review").

| Document | What it covers |
|---|---|
| [ARCHITECTURE.md](ARCHITECTURE.md) | What the institution runs, the components, the enrollment and contact data flows (diagrams), what each party learns, the data inventory, the cryptography, and what is not production-ready |
| [SECURITY-QUESTIONNAIRE.md](SECURITY-QUESTIONNAIRE.md) | Answers to the usual bank vendor questions (data, encryption, access, logging, development, privacy, continuity). Answers that are company policies are marked "K6 Labs to supply" and left open |
| [TEST-ENVIRONMENT.md](TEST-ENVIRONMENT.md) | A one-command environment (institution, Sentinel service, oblivious relay, two devices) that shows a real call CONFIRMED and a spoofed call NOT CONFIRMED, and what the institution can and cannot see. Runs in CI on every push |

Also for the reviewer: `docs/THREAT-MODEL.md` (threats T-4, T-7, T-10, T-11, T-20 to T-23 concern the institution), `docs/FORMATS.md` sections 5 and 6 (Sender Pass and beacon formats), `docs/BEACON-SERVICE.md` (API), `docs/FINDINGS.md` (F-4, the chance of a false CONFIRMED), and the client libraries in `clients/`.

## Still needed before it goes to an institution

1. The answers marked "K6 Labs to supply": incident response, continuity plan, staff access, certifications, subprocessors, contract terms. Drafts of the first four, built from the controls in this repository, are in `k6-policy-drafts/` for K6 Labs to review and adopt; they are not K6 Labs policy until signed.
2. Hosting chosen, so the test environment can be reached by the institution and the data-location answers can be given.
3. An independent oblivious relay operator.
4. The institution's own questionnaire, answered from these documents.
