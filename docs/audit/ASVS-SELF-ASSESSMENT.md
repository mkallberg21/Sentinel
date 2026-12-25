# OWASP ASVS self-assessment (services)

Our own assessment of the three services against the chapters of the OWASP Application Security Verification Standard 5.0: the institution's beacon service (`sentinel-beacon-svc`), the Sentinel service with its Oblivious HTTP gateway (`sentinel-relay-svc`), and the oblivious relay. This is a chapter-level self-assessment by the team that built them, for the independent testers to start from. It is not a certification. A requirement-by-requirement assessment is part of the independent application security test (docs/audit/APP-PENTEST-PACK.md).

Black-box results quoted below come from our own test of the running services, docs/audit/INTERNAL-PENTEST.md.

Results: **Met**, **Partly**, **Not met**, **Not applicable**, each with evidence or what closes it.

| Chapter | Result | Evidence or what is missing |
|---|---|---|
| V1 Encoding and Sanitization | **Met** | JSON in and out through `serde` with typed request structs; no templates fed with request data. The only HTML (weekly report confirmation pages, `report.rs`) is fixed text. No SQL or shell. Probe text is never echoed in responses (internal test, reflection probes) |
| V2 Validation and Business Logic | **Met**, one observation | Typed parsing with body limits per route and length limits on links; signed objects refuse unknown formats and fields. Business limits: per-member contact limits, spike pause, per-key rate limits, intel thresholds with proof of work and key maturity. Observation: the institution API's request types ignore unknown fields rather than refuse them (some Sentinel service routes refuse them) |
| V3 Web Frontend Security | **Not applicable** | No browser front end is served (the confirmation pages have no scripts or forms). Responses carry no permissive cross-origin header (internal test) |
| V4 API and Web Service | **Met** | OpenAPI 3.1 contract checked against every route by `tests/openapi.rs`; wrong methods answer 405; oversized bodies 413; malformed JSON 4xx without a server error (internal test) |
| V5 File Handling | **Not applicable** | No uploads. Configuration files (keys, systems, branding) are read from paths the operator sets at start |
| V6 Authentication | **Met** | No user passwords. Institution systems use bearer API keys, stored only as SHA-256 (`systems.json`), one per system, rate limited; every protected route refuses a missing or wrong key with 401 (internal test, every route in the contract). Devices authenticate where needed with signatures by keys they hold (reporter keys, guardian device keys, member keys) |
| V7 Session Management | **Not applicable** | No sessions or cookies; every request carries its own credential or signature |
| V8 Authorization | **Met** | Each API key carries scopes; every route checks its scope (internal test: the dialer's key gets 403 on every route except contacts; the enrollment desk's key 403 on contacts). Institutions sharing one service are kept apart (`tests/tenants.rs`). The kill switch has no network resume route (drill) |
| V9 Self-contained Tokens | **Met** | Enrollment links, Sender Passes, beacons, stop notices and subscription tokens are signed by registry-listed keys, carry expiry, and are checked with canonical encodings (docs/FORMATS.md); fuzzed (docs/ASSURANCE.md) |
| V10 OAuth and OIDC | **Not applicable** | Not used |
| V11 Cryptography | **Met** pending the independent review | docs/audit/CRYPTO-AUDIT-PACK.md; published vectors run as tests (NIST ACVP ML-DSA, Wycheproof ECDSA P-256 and AES-256-GCM) |
| V12 Secure Communication | **Met** in the deployment package | TLS at the proxy with HSTS (`deploy/Caddyfile`), checked in the deployment smoke test; device requests through Oblivious HTTP (HPKE). Inside the host, services talk over a private container network without TLS (docs/OPERATIONS.md) |
| V13 Configuration | **Partly** | Non-root, read-only containers; secrets only in files outside the image; no secrets in the repository (`scan.py secrets`, also over history); no server or framework version headers (internal test). Missing: a host, so no hardened host configuration yet |
| V14 Data Protection | **Met** | Member secrets sealed at rest (AES-256-GCM, fail closed: drill); logs and security events hold no customer reference or number (pilot test environment checks); institution exports are fixed counters with small counts suppressed; the proxy keeps no access log |
| V15 Secure Coding and Architecture | **Met** | Rust; every `unsafe` documented (`scan.py unsafe`); dependencies checked for advisories with dated reviews; SBOM; fuzzing of every outside-input parser; threat model and attack surface inventory; outbound fetches to applicant-chosen names restricted to public addresses (F-27) |
| V16 Security Logging and Error Handling | **Met** | Hash-chained audit log with a tamper check (`--verify-audit`) and keyed customer references; security events by type (docs/BREACH-CONTAINMENT.md); error responses show no panic, backtrace or source path (internal test) |
| V17 WebRTC | **Not applicable** | Not used |

## Summary

Of the 17 chapters: 11 met, 1 partly, 5 not applicable. Open: V13 waits on the hosting choice.
