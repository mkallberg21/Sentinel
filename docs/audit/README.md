# Audit readiness

Everything an outside reviewer, auditor or institution's security team needs to start, gathered in one place before the milestone 6 audits are commissioned. All of it is our own work; none of it is an independent review.

| Document | For | What it holds |
|---|---|---|
| [AUDIT-RFP.md](AUDIT-RFP.md) | Audit firms | Request for proposal for the cryptography review and the application security test |
| [CRYPTO-AUDIT-PACK.md](CRYPTO-AUDIT-PACK.md) | Cryptography auditors | Every construction with its specification, code, tests, known limits and our questions |
| [APP-PENTEST-PACK.md](APP-PENTEST-PACK.md) | Application security testers | Scope, builds, the one-command test environment, rules of engagement, where to look first |
| [MASVS-SELF-ASSESSMENT.md](MASVS-SELF-ASSESSMENT.md) | Testers, institutions | The 24 OWASP MASVS controls for the apps: 13 met, 6 partly, 5 not met, each with evidence or what closes it |
| [ASVS-SELF-ASSESSMENT.md](ASVS-SELF-ASSESSMENT.md) | Testers, institutions | The OWASP ASVS 5.0 chapters for the three services |
| [INTERNAL-PENTEST.md](INTERNAL-PENTEST.md) | Testers, institutions | Our own black-box test of the services and the operations drills, with results |
| [TABLETOP-EXERCISE.md](TABLETOP-EXERCISE.md) | K6 Labs and the pilot institution | Five incident scenarios to walk through before members join |

Related: docs/SECURITY-POSTURE.md (one-page summary), docs/THREAT-MODEL.md, docs/FINDINGS.md, docs/ASSURANCE.md, docs/pilot-package/ (questionnaire, control matrix, pilot runbook, K6 Labs policy drafts).

## Tools

| Command | What it does |
|---|---|
| `python scripts/audit/labels.py` | Every domain-separation label and where it is made (`--check` fails if one label is made in two crates) |
| `python scripts/audit/pentest-pilot-env.py` | The internal penetration test, against the pilot test environment |
| `python scripts/ops/drills.py backup-restore` and `incident` | Operations drills on the real binaries |
| `python scripts/ops/monitor.py` | The outside monitoring check for a deployment |
| `python scripts/audit/collect-evidence.py --out DIR` | A dated, hashed evidence set (commit, merged changes, scan report, SBOM, findings, drill and test reports) |
