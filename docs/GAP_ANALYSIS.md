# Gap analysis: Sentinel embedded-platform brief against the current repo

Audit of `mkallberg21/Sentinel` at commit c5c70d0 (12 December 2026) against the brief "Sentinel as K6 Labs' member-protection product embedded in banking apps, white-label ready". Step 0 of that brief: nothing below has been built yet for it.

**Status key.** Built: the capability exists and is tested. Partial: real code exists that a build could start from, but it does not meet the brief's wording. Missing: nothing in the repo does this.

**Context.** The repo today is the product in the signed Milestone Agreement (M1 to M6): a consumer anti-impersonation app (calls, texts, email, links, QR, scam stores, AI voice) on Android, iOS and desktop, plus the institution contact beacon and toolkit. Most of the brief (identity receipts, fraud decisions, lending adapters, multi-tenant SaaS, billing, white-label) is a different product surface and is **not in the signed milestones**; the agreement changes scope only by written change order.

## Part A: core capabilities

| # | Capability | Status | Evidence (paths) | What is missing |
|---|---|---|---|---|
| 1a | Device posture check on the member's device | Missing | none (no Play Integrity, App Attest or DeviceCheck call anywhere) | Attestation on Android and iOS, verdict folded into the receipt |
| 1b | Biometric identity on device | Missing | none (no BiometricPrompt or LocalAuthentication) | Platform biometric gate bound to the receipt key |
| 1c | Eligibility check on device | Missing | none | Eligibility rules and their inputs; what "eligible" means per use case is undefined (question logged) |
| 1d | Signed, short-lived, transaction-bound, replay-resistant receipt | Partial | `crates/sentinel-trust/src/pass.rs` (Sender Pass: signed, bound to key epoch, recipient and channel, random nonce, replay set); `crates/sentinel-trust/src/{sig.rs,pq.rs,hybrid.rs}` (P-256, ML-DSA, hybrid signatures); `crates/sentinel-trust/src/registry.rs` (key revocation honoured offline) | A receipt format bound to one transaction and relying party with expiry; signing on the member's device with a hardware-backed key |
| 1e | Verification from a published public key / JWKS | Missing | registry publishes institution keys (`registry/`, `docs/REGISTRY-RELEASES.md`), not a JWKS | JWKS endpoint, key ids, rotation, verifier library |
| 1f | Under 1 s p95 end to end on a mid-range phone | Missing | no measurement exists (call screening timing exists: `android/app/src/androidTest/.../CallScreeningTimingOnDeviceTest.kt`, a different path) | Benchmark on a real mid-range phone |
| 2a | Continuous session integrity | Missing | none | Session signals, binding to device key |
| 2b | Credential isolation | Partial | `crates/sentinel-erasure` (locked-memory arena, erase after use), `docs/SECRETS-AT-REST.md` (OS key stores on device) | Isolation of banking credentials inside a host app is not designed |
| 2c | Account takeover (ATO) detection | Missing | none | Signals, model, evaluation data |
| 2d | Synthetic identity detection | Missing | none | Needs institution-side data; no source identified (question logged) |
| 2e | ACH / wire diversion before funds move | Partial | `crates/sentinel-core/src/engine.rs` `check_action` (line 566): holds or warns on a payment, transfer or call-back action linked to an earlier scam contact in the chain; `crates/sentinel-core/src/stage.rs` (wire, Zelle, transfer pretexts) | Works only inside the consumer app's own chain; no host-app payment hook, no payee-change signal from the bank |
| 2f | Allow / step-up / block decisions through a documented API | Partial | engine verdicts Deliver / Warn / Quarantine via `crates/sentinel-ffi/src/lib.rs` (JSON in, JSON out) | Server API, the three-way decision vocabulary, documentation (OpenAPI) |
| 3 | One cross-channel trust state per member, no SMS OTP in the normal path | Missing | the closest code is the S6 cross-channel scam chain (`crates/sentinel-core/src/chain.rs`), which links scam contacts across texts, calls and email; it is not a member authentication state | Trust-state model, storage, API; OTP replacement flow |
| 4a | Indirect lending adapter (CUDL-style dealer applications) | Missing | none | Interface and mock only until real documentation exists |
| 4b | Embedded checkout financing adapter (FI Connect-style) | Missing | none | Same |
| 4c | Digital onboarding adapter (arc OS / DX-style) | Missing | none | Same |

## Part B: embed in any banking app

| # | Capability | Status | Evidence (paths) | What is missing |
|---|---|---|---|---|
| 5a | iOS SDK (Swift) | Partial | `apple/Package.swift` (SwiftPM library `SentinelKit` over the UniFFI XCFramework), `apple/Sources/SentinelKit/`, CI `apple` job | Host-app-neutral API, drop-in UI, headless mode, semantic versioning, size budget |
| 5b | Android SDK (Kotlin) | Partial | UniFFI bindings and Kotlin wrappers live inside the app module (`android/settings.gradle.kts` includes only `:app`) | A separate library module (AAR), host-app-neutral API, UI components, headless mode |
| 5c | Web SDK (TypeScript) | Partial | `clients/js/sentinel-institution.mjs` (JavaScript institution client for the beacon service, server side, with tests); `browser-extension/` (JavaScript, consumer extension) | Member-facing TypeScript SDK, types, UI components |
| 5d | React Native and Flutter wrappers | Missing | none | Thin wrappers over 5a and 5b |
| 5e | One versioned API contract (OpenAPI) | Partial | Institution API: `crates/sentinel-beacon-svc/openapi.json` (OpenAPI 3.1, v1.0.0), checked against the running service by `crates/sentinel-beacon-svc/tests/openapi.rs`; quickstart in `docs/BEACON-SERVICE.md` | The member-facing and risk-decision APIs (they do not exist yet), the relay service's routes, generated clients |
| 6a | OAuth2 / OIDC SSO handoff from the host app | Missing | OAuth exists only for the desktop mail client's Outlook sign-in (`docs/MAIL.md`) | Token exchange from the bank's session to Sentinel |
| 6b | Webhooks and event stream | Missing | none | Signed webhooks, retry, event schema |
| 6c | Server-to-server REST API | Partial | `crates/sentinel-beacon-svc` (per-system API keys limited to their routes, tests in `tests/service.rs`); `crates/sentinel-relay-svc` | Tenant-aware API for risk decisions, receipts, usage |
| 6d | Adapter stubs for Q2, Alkami, Banno / Jack Henry, NCR / Candescent, Fiserv, Corelation, Symitar | Missing | none (keyword hits in the audit were unrelated words) | Interface plus mock per provider; questions logged, no endpoints invented |
| 6e | Sandbox tenant and a sample host app per platform | Partial | `scripts/pilot-test-env.py` (a K6-hosted test institution: beacon service, relay, oblivious relay, 11 checks in CI) | Tenant concept, sample host apps (iOS, Android, web, React Native, Flutter) |

## Part C: white-label readiness

| # | Capability | Status | Evidence (paths) | What is missing |
|---|---|---|---|---|
| 7 | Branding as per-tenant configuration, `white_label_enabled` flag (default false) | Partial | `crates/sentinel-branding` (schema, Sentinel by K6 Labs default, white label off unless set, WCAG contrast and completeness checks), served per tenant at `GET /t/{tenant}/v1/branding` and read on every request (`crates/sentinel-beacon-svc/src/lib.rs`); sample white-label tenant in `crates/sentinel-beacon-svc/sandbox/`; tests `crates/sentinel-beacon-svc/tests/tenants.rs` | The phone and desktop screens, weekly emails and hosted pages still carry Sentinel's names in code and do not yet read the branding; receipt display metadata |
| 8a | Strict tenant isolation (data, keys, config, audit) | Partial | institution service: one process, one state per tenant (signing key, API keys, rate limits, audit log, customer secrets, beacon, branding), keys checked only within their tenant, shared keys or logs refused at load (`crates/sentinel-beacon-svc/src/tenants.rs`, `tests/tenants.rs`) | The relay and report services, a database with per-tenant encryption keys, hosted deployment |
| 8b | Per-tenant signing keys in KMS / HSM | Missing | keys are hex files on disk; HSM is planned, not built (`docs/BEACON-SERVICE.md` table, line 31) | KMS / HSM integration and rotation |
| 8c | CUSO / aggregator parent account over many institutions | Missing | none | Parent-child tenant hierarchy |
| 9 | Metering, plan templates, revenue share, usage export, invoice summary | Missing | none (the weekly report counts scams per member and is not billing: `docs/WEEKLY-REPORT.md`) | Metering service, plan configs, exports, sample invoices |
| 10a | K6 Labs internal console | Missing | none | Tenant creation, plans, white-label toggle, usage |
| 10b | Institution console (adoption, risk events, receipt log, billing, RBAC, staff SSO) | Missing | none | Whole console |

## Part D: security, compliance and operations

| Item | Status | Evidence (paths) | What is missing |
|---|---|---|---|
| Threat model | Partial | `docs/THREAT-MODEL.md` (consumer product: spoofing, replay, relay abuse, beacon timing, lost phones) | Embedded SDK, receipts, tenants, consoles, billing |
| Data-flow diagram showing no raw PII leaves the device or institution | Partial | `docs/pilot-package/ARCHITECTURE.md` section 3 (enrollment, contact check, what each party learns) | Flows for receipts, risk decisions, host-app handoff |
| Control mapping (NCUA / FFIEC, GLBA, SOC 2) | Partial | `docs/pilot-package/SECURITY-QUESTIONNAIRE.md` (GLBA answer A4; SOC 2 marked "K6 Labs to supply", G5) | Mapping document |
| mTLS between services | Missing | none | |
| Encryption at rest | Partial | device side: `docs/SECRETS-AT-REST.md`; service side: not built | Service storage encryption |
| KMS / HSM key rotation | Partial | registry key epochs and offline revocation (`crates/sentinel-trust/src/registry.rs`); no KMS / HSM | KMS / HSM |
| No secrets in code or logs | Partial | release signing key from env only (`android/app/build.gradle.kts`); audit log stores a keyed hash of customer references, not the reference (`crates/sentinel-beacon-svc/src/audit.rs`) | Secret scanning in CI, log redaction policy for new services |
| Tenant-scoped, tamper-evident audit log | Partial | hash-chained audit log that detects edits by someone who does not recompute the chain, not truncation or a rewrite by the file's holder (F-13), with tests (`crates/sentinel-beacon-svc/src/audit.rs`); one chain per tenant, refused if shared (`src/tenants.rs`) | Export, external anchoring |
| 99.95% uptime target, documented fail-safe behaviour | Missing | none | SLO, fail-open or fail-closed per institution policy |
| Per-tenant metrics, tracing, alerting | Missing | none | |

## Decision (12 December 2026)

The client approved building this brief at no extra charge, without a priced change order, after the signed milestones. Order of work: milestone items first; whenever the milestone work is waiting on an outside party (developer accounts, store review, the pilot institution), work moves to this brief, starting with the parts that also serve the institution toolkit: an OpenAPI contract for the institution API, multi-tenancy with branding as configuration (Sentinel by K6 Labs by default, white-label off), and standalone Swift and Kotlin SDK libraries. The agreement asks for scope changes in writing signed by both parties; a short signed note recording this approval is recommended.

## Summary

Of 43 rows: **Built 0, Partial 19, Missing 24** (after the OpenAPI contract, branding as configuration and tenant isolation in the institution service; 16 and 27 at the first audit). The reusable foundations are the signing and replay machinery (`sentinel-trust`), the locked-memory erasure (`sentinel-erasure`), the engine's payment-action holds, the UniFFI bindings behind the Swift and Kotlin wrappers, the beacon service's API-key routing and hash-chained audit log, and the pilot test environment.

What cannot be finished by code alone: Origence, Q2, Alkami, Jack Henry, NCR / Candescent, Fiserv, Corelation and Symitar documentation and sandbox access; KMS / HSM accounts; a real mid-range phone for the 1 s p95 target; a SOC 2 auditor; a decision on what "eligibility" and "synthetic identity" checks mean and which data they may use.
