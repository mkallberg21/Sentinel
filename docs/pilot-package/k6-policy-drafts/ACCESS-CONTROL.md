# Production access control (DRAFT for K6 Labs)

**Status: DRAFT, not adopted.** See `README.md` in this folder.

## 1. Who may reach production

| Access | Who | How |
|---|---|---|
| Service hosts (shell, Docker) | **[K6 decision]** at most 2 named administrators | Through **[K6 decision]** identity provider with multi-factor authentication; no shared accounts |
| Hosted beacon services' secrets (state key, lookup key) | The same administrators; never developers by default | Kept in **[K6 decision]** secret store, apart from the state file |
| Registry root key and Sentinel emergency key | **[K6 decision]** 2 named key holders | Offline signing machine only (`docs/REGISTRY-RELEASES.md`); never on a server or a developer laptop |
| Code changes | Developers | Through reviewed pull requests; humans merge, automated agents only propose |

## 2. Rules

- Multi-factor authentication on every account that can change production: host provider console, identity provider, source repository, domain registrar.
- Least privilege: access is granted for a named role and removed the day it ends.
- Access review **every quarter** (suggested value, adopted when K6 Labs merges): list who holds each access above and remove what is not needed.
- Institutions' API keys are created by the institution; the beacon service stores only their hashes (`--systems-file`), so K6 Labs staff cannot read them back.
- No member content reaches K6 Labs systems: phones send no message, call audio or browsing data, and what they do send goes through the oblivious relay (`docs/OBLIVIOUS-RELAY.md`). Staff access to production therefore never includes member content.
- Logging: the beacon service's audit log is hash-chained (`--verify-audit`); host logins are logged by **[K6 decision]**. The oblivious relay keeps no request log, on purpose.

## 3. Gaps before the pilot

- **GAP**: no host, identity provider or secret store is chosen yet, so none of the above is set up.
- **GAP**: the registry root key is a file, not in a hardware security module; the key ceremony has been rehearsed on SoftHSM, which is software (`docs/KEY-CEREMONY.md`). A real HSM at the host is still needed.
