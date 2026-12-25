# Control matrix for vendor due diligence

For a credit union's third-party risk review, and as the starting point if K6 Labs later pursues a SOC 2 report. Each row is a control area, what exists today with the evidence, and what is missing. K6 Labs holds no SOC 2 report, ISO 27001 certificate or other attestation (**GAP**); this matrix is a self-assessment, not an attestation, and must not be described as one.

Areas follow the common criteria of the AICPA Trust Services Criteria (CC1 to CC9), which most vendor reviews also use. US banking agencies' third-party guidance (the interagency guidance on third-party relationships, June 2023) shapes what an institution asks for; how it applies to this pilot is for the institution and counsel (**VERIFY**).

Status: **Built** (exists and has evidence), **Draft** (written, not adopted by K6 Labs), **GAP** (missing, with what closes it).

Evidence for most rows can be gathered on any day with `python scripts/audit/collect-evidence.py --out <folder>`: the commit, the merged pull request history, the security scan report, the SBOM and cryptography inventory, the findings register and any drill or test reports, each with its SHA-256.

| Area | Control | Status | Evidence | What closes the gap |
|---|---|---|---|---|
| CC1 Control environment | Security commitments written down and followed in the code | **Built** | docs/SECURITY-POSTURE.md; docs/THREAT-MODEL.md; engineering rules enforced by the gate (erasure gate, refusal codes, findings register, claims map) | |
| CC1 | Named security owner and roles | **Draft** | docs/pilot-package/k6-policy-drafts/INCIDENT-RESPONSE.md (roles); ACCESS-CONTROL.md | K6 Labs names the people and adopts the drafts |
| CC1 | Staff security training and background checks | **GAP** | | A K6 Labs policy |
| CC2 Communication | Security information for customers | **Built** | docs/pilot-package/ (questionnaire, architecture, test environment); docs/audit/ | |
| CC2 | Vulnerability disclosure | **Built** | SECURITY.md (90 days) | Counsel review of the safe-harbor paragraph (GAP) |
| CC2 | Notifying institutions of incidents | **Draft** | INCIDENT-RESPONSE.md section 5 | K6 Labs sets the notification time |
| CC3 Risk assessment | Threat model kept with the code, reviewed on change | **Built** | docs/THREAT-MODEL.md; docs/ATTACK-SURFACE.md | |
| CC3 | Register of known weaknesses with status | **Built** | docs/FINDINGS.md (each finding with evidence and the fixing commit and test) | |
| CC3 | Vendor (subprocessor) risk | **Draft** | SUBPROCESSORS.md | Providers chosen; their attestations collected |
| CC4 Monitoring of controls | Automated security checks on every change | **Built** | `scripts/assurance/scan.py all` (secrets, unsafe code, attack surface drift, storage, SBOM, cryptography inventory, dependency advisories including Android libraries, notices) in the local gate; docs/ASSURANCE.md | Continuous fuzzing on a dedicated runner (Partial) |
| CC4 | Independent review | **GAP** | Internal adversarial review only (docs/FINDINGS.md) | The two audits in docs/audit/AUDIT-RFP.md (milestone 6) |
| CC5 Control activities | Change management: every change reviewed by a person before merge | **Built** | "Agents propose, humans merge"; pull request history (`collect-evidence.py` change-history.json); docs/ASSURANCE.md section 4 | Branch protection on `main` (owner decision, docs/ASSURANCE.md section 6) |
| CC5 | Separation of the oblivious relay from the service | **Built** in the design and tests | docs/OBLIVIOUS-RELAY.md; `tests/relay.rs` | A second company to run the relay (GAP) |
| CC6 Logical access | Institution API keys per system, narrowest scope, rate limited, stored hashed | **Built** | docs/BEACON-SERVICE.md; `crates/sentinel-beacon-svc/tests/service.rs`; docs/audit/INTERNAL-PENTEST.md | |
| CC6 | Production access for K6 Labs staff, multi-factor authentication | **Draft** | ACCESS-CONTROL.md | Identity provider, named administrators |
| CC6 | Encryption in transit | **Built** | TLS at the proxy (`deploy/Caddyfile`, HSTS); Oblivious HTTP for device requests; HTTPS-only apps | |
| CC6 | Encryption at rest | **Built** for member secrets on the institution's service; **GAP** for hosted backups | docs/BREACH-CONTAINMENT.md section 3.3; `tests/state_at_rest.rs` | Encrypted backups with the host's storage |
| CC6 | Keys in hardware | **Partial** | HSM over PKCS#11 tested on SoftHSM (software; a real HSM at the host is still needed); docs/KEY-CEREMONY.md rehearsed | HSM at the host, the real ceremony |
| CC6 | Member data minimisation | **Built** | No message content, call audio or browsing leaves devices (docs/THREAT-MODEL.md T-12, T-14; network capture docs/evidence/m2); export is fixed counters with small counts suppressed (docs/INSTITUTION-EXPORT.md) | |
| CC7 System operations | Monitoring and alerting | **Partial** | Health checks in the containers; outside check `scripts/ops/monitor.py` (health, registry signature and expiry, relay key, beacon freshness, TLS expiry; alerts by webhook) | Scheduled on a monitoring host with an on-call rota |
| CC7 | Security event logging without member data | **Built** | Institution service audit log (hash chained, `--verify-audit`) and security events (docs/BREACH-CONTAINMENT.md); proxy keeps no access log (`deploy/Caddyfile`) | |
| CC7 | Incident response, with drills | **Draft** plan; **Built** drills | INCIDENT-RESPONSE.md; `scripts/ops/drills.py incident` (key compromise, kill switch) and docs/audit/TABLETOP-EXERCISE.md | Plan adopted; first tabletop with named people |
| CC7 | Vulnerability management | **Built** | Dependency advisories with dated reviews (`assurance/advisories-reviewed.json`); fuzzing (docs/ASSURANCE.md); findings register | |
| CC8 Change management | Builds reproducible and tested before release | **Partial** | Full local gate (while CI is paused until 1 January 2027); `scripts/repro-check.sh` (byte-identical Rust builds on this PC) | Release builds stripped the same way; signed releases (certificates GAP) |
| CC9 Risk mitigation | Business continuity and recovery | **Draft** plan; **Built** restore drill | CONTINUITY.md; `scripts/ops/drills.py backup-restore` (restore time measured, members need not re-enroll, fail closed on a wrong key) | Recovery targets set by K6 Labs; backups at the host |
| CC9 | Breach of an institution does not reach members | **Built** | docs/BREACH-CONTAINMENT.md (per-member limits, spike pause, kill switch without network resume, emergency stop) | |
| CC9 | Insurance | **GAP** | | K6 Labs decision |

## Not covered by any document here

SOC 2 Type I or II, ISO 27001, PCI DSS (Sentinel handles no card data), penetration test letters (until the audits), financial statements, and contract terms (audit rights, data use, termination). These come from K6 Labs and its counsel.
