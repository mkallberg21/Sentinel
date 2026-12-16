# Security policy

## Reporting a vulnerability

Please report security problems in Sentinel privately to Project ROBZ at **mkallberg@projectrobz.com** (a dedicated security address can replace it later). Include what you found, how to reproduce it, and the version or commit. Please do not open a public issue.

We will:

- acknowledge your report within 3 business days;
- tell you within 10 business days whether we confirm it, and how severe we judge it;
- fix confirmed problems and tell you when the fix ships;
- publish an advisory after the fix, crediting you unless you ask us not to.

We ask that you give us **90 days** from your report before disclosing it publicly, or less if a fix has shipped earlier. If a problem is being exploited against members, tell us and we will move faster together.

## Safe harbor

We will not take legal action against research done in good faith that follows this policy: test only against your own devices, accounts and test environments (the repository's pilot test environment, `scripts/pilot-test-env.py`, runs everything locally); do not access, change or keep anyone else's data; do not degrade services others rely on; and stop and tell us if you reach member data by accident. (GAP: counsel should review this paragraph before it is published.)

## In scope

The Android, iPhone and desktop apps, the browser extension, the beacon service, the relay service, the oblivious relay, the signed formats (docs/FORMATS.md) and the verified-contact specification (docs/spec/verified-contact.md). Out of scope: the institutions' own systems, and denial of service by volume.

## How we handle what we find ourselves

Every problem we find in our own work is recorded in docs/FINDINGS.md with the evidence and the fix, and stays open until the fix has been shown to hold. Our security posture is summarized in docs/SECURITY-POSTURE.md.
