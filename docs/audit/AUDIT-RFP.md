# Request for proposal: independent security audits of Sentinel

CONFIDENTIAL. From Project ROBZ, for Sentinel by K6 Labs. Contact: David Helgerson, dhelgerson@projectrobz.com.

Project ROBZ asks for proposals for two independent reviews of Sentinel before its first pilot with a US credit union. A firm may propose for one or both.

## 1. What Sentinel is

Sentinel protects members of banks and credit unions from impersonation scams. It runs on the member's own phone or computer and checks calls, texts, email, chat and links there; message content never leaves the device. Institutions publish signed, privacy-preserving proof of the contacts they really make, so a member's device can tell a real call from a spoof of the same number. The institution runs one small service inside its own controls; Sentinel runs a registry and relay service, reached through an oblivious relay so no single operator links a device to its requests.

Technology: Rust core shared by every app (about a dozen crates), Android (Kotlin), iPhone (Swift), desktop (Tauri), a browser extension, and three Rust services. Source is private; read access is given for the engagement.

## 2. Engagement A: cryptography review

Scope and starting material: docs/audit/CRYPTO-AUDIT-PACK.md (shared on request). In short:

- the trust layer: P-256 and ML-DSA hybrid signatures, domain separation, the signed registry, and its federated form (k-of-n signers, an RFC 9162 transparency log, witnesses), which is new in its combination and is the main item;
- the contact beacon (per-minute keyed tokens in a signed filter) and enrollment;
- Sender Pass, emergency stop notices, the safe code, member verification;
- guardian alerts (ECDH, HKDF, AES-GCM, fixed padding) and Bulletproofs range proofs on daily summaries;
- Oblivious HTTP use (RFC 9458), threshold intel with keyed fingerprints and proof of work, sealed state at rest, HSM use over PKCS#11.

All primitives come from published crates; we ask for review of how they are combined and used, not of the primitives.

## 3. Engagement B: application security test and penetration test

Scope and starting material: docs/audit/APP-PENTEST-PACK.md. In short: the Android, desktop and iPhone apps, the browser extension and its native host, the institution API (OpenAPI contract available), the Sentinel service and the oblivious relay, and the container deployment. A one-command test environment with synthetic data is provided; there is no production environment yet.

## 4. What we provide

Read access to the repository at an agreed commit; the audit packs, threat model, data format specification, findings register and our own self-assessments (OWASP MASVS and ASVS) and internal test results; a named engineer for questions during the engagement; fixes as pull requests with regression tests for the retest.

## 5. What we ask for

Please include in the proposal:

1. The team, and relevant prior work (mobile apps, applied cryptography, transparency logs, post-quantum signatures, financial-sector clients).
2. Method and coverage for each engagement you propose for, and what you would leave out.
3. Effort in person-days, calendar time, earliest start date, and price, with a retest of fixes included or priced separately.
4. The report: format, severity scale, whether a summary letter suitable for a credit union's vendor due-diligence file is included, and whether the report may be shared with prospective institution customers under NDA.
5. Your terms on confidentiality and on handling of our source code.

## 6. Timeline

We would like both reviews completed, and fixes retested, before the pilot begins. Please state your earliest start; we will confirm the commit to review and the test window in writing.

## 7. How to respond

By email to the contact above. Questions are welcome before you respond.
