# Hosting and HSM: options to choose from (milestone 1, sign-off item 8)

Milestone 1 sign-off item 8: "Test servers and the HSM are live, and the key ceremony record is in the shared folder." The software for all three is ready: the deploy package (docs/OPERATIONS.md), signing keys in an HSM over PKCS#11 (docs/BREACH-CONTAINMENT.md section 3.4), and the ceremony procedure, rehearsed on SoftHSM (docs/KEY-CEREMONY.md). This page lays out the choices Project ROBZ has to make. **Prices are list prices as we understand them and must be checked on the provider's page before signing up (VERIFY).**

## 1. Test servers

Any Linux host with Docker runs the stack (`deploy/docker-compose.yml`, Caddy for TLS). Three roles, and the oblivious relay must be run by a different operator from the service (docs/OBLIVIOUS-RELAY.md):

| Role | Who runs it | Size for testing |
|---|---|---|
| Sentinel service (registry, guardian, intel, gateway) | K6 Labs for Project ROBZ | 2 vCPU, 4 GB RAM |
| Test institution beacon service (milestone 3 test institution) | K6 Labs | Same host as above is fine for the test environment |
| Oblivious relay | A separate operator | Their service |

Options for the host: any of a cloud VM (AWS, Google Cloud, Azure) or a VPS provider. Choose the same cloud as the HSM below, so the service reaches the HSM over a private network. Domains needed: one for the service, one for the test beacon. Also needed for the agreement's element: push notifications (Apple and Google, free with the developer accounts) and a CDN for registry and beacon files (optional while testing).

## 2. HSM

What the code needs: a PKCS#11 library that can generate a P-256 key inside the device and report it as sensitive and never extractable. The service refuses any key it cannot see that way.

| Option | Approx. cost | PKCS#11 | Fit |
|---|---|---|---|
| AWS CloudHSM | about $1.45 to $1.60 an hour per HSM, so about $1,050 to $1,200 a month; two for production (VERIFY) | Yes, AWS's PKCS#11 library | Matches the budget line in the agreement ($1,000 to $1,500 a month). Dedicated, FIPS 140-3 level 3 (VERIFY) |
| Google Cloud KMS with HSM protection, through Google's PKCS#11 library (kmsp11) | per key version per month plus per-operation fees; a few dollars a month for our handful of keys (VERIFY) | Yes, Google's library | Far cheaper. Shared multi-tenant HSMs, FIPS 140-2 level 3 (VERIFY). **Untested with our code**: whether kmsp11 creates keys through the standard call and reports the never-extractable attributes our check requires; a one-hour test once a Google Cloud account exists |
| Azure Cloud HSM or Managed HSM | VERIFY | VERIFY | Only if Project ROBZ is already on Azure |
| USB HSM (for example YubiHSM 2) on our own server | a one-off device cost (VERIFY) | Yes | Needs a physical server, not a cloud VM; not recommended for a hosted service |

The registry root key is not in any of these: it stays an offline file until an HSM can hold its ML-DSA half (docs/KEY-CEREMONY.md, SR-10).

## 3. Oblivious relay provider

The agreement asks for a provider chosen and a trial account opened. Companies that sell an oblivious HTTP relay as a service include Fastly and Cloudflare (docs/OBLIVIOUS-RELAY.md). Our relay image can also be run by a partner organisation. Pricing is quoted per request by the provider.

## Suggested order

1. Project ROBZ opens a Google Cloud account (or AWS if it prefers to go straight to the dedicated HSM).
2. K6 Labs runs the HSM tests (`tests/hsm.rs`, the rehearsal script) against Google Cloud KMS through kmsp11. If they pass, use it for testing and the pilot; if not, AWS CloudHSM.
3. Bring up one VM in the same cloud with the service and test beacon (docs/OPERATIONS.md), domains pointed at it.
4. Hold the key ceremony (docs/KEY-CEREMONY.md) with two witnesses, put the record in the shared folder.
5. Ask Fastly and Cloudflare for relay quotes; open a trial with the first that answers.
