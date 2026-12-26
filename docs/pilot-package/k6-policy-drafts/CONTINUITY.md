# Business continuity and disaster recovery (DRAFT for K6 Labs)

**Status: DRAFT, not adopted.** See `README.md` in this folder.

## 1. What an outage does to members

Sentinel fails safe: with any service down, phones keep checking texts, calls, links and email on the device with their cached registry, and anything that needs the network answers "cannot confirm", never CONFIRMED (`docs/RESILIENCE.md`, worked example R1, `crates/sentinel-core/tests/offline.rs`).

| Down | What members see | What stops |
|---|---|---|
| Sentinel service | Verify caller and automatic call checks say cannot confirm; everything on the device still works | Beacon and registry downloads, guardian alerts, scam intel |
| Oblivious relay | The same, since devices reach the service through it | The same |
| An institution's beacon service | Cannot confirm for that institution only (a beacon older than 3 minutes is stale) | Confirmation for that institution |
| Registry past its expiry | Proofs are cleared and genuine contacts warn, nothing is vouched for (`verify_at_start`) | Confirmation everywhere until a new release |

## 2. Targets

| Service | Recovery time target | Data loss target |
|---|---|---|
| Sentinel service and oblivious relay | **4 hours** (suggested value, adopted when K6 Labs merges) | **Up to 5 seconds of relay state** (suggested value, adopted when K6 Labs merges) (relay state is written at most every 5 seconds and on shutdown, `crates/sentinel-relay-svc/tests/restart.rs`); the service holds little state (section 3) |
| Hosted beacon service | **4 hours** (suggested value, adopted when K6 Labs merges) | **None for member secrets** (suggested value, adopted when K6 Labs merges) (saved on every change, section 3) |
| Registry release before expiry | Releases last 30 days; sign the next one at least **7 days** (suggested value, adopted when K6 Labs merges) before expiry | Not applicable |

## 3. What to back up

From `docs/OPERATIONS.md` (Backups), which lists what each loss costs:

| What | Backup | Notes |
|---|---|---|
| Hosted beacon services: sealed state, its key file, lookup key, audit log | **[K6 decision]** encrypted backup provider | State and its key go to separate places: the state file alone opens nothing (`tests/state_at_rest.rs`). Losing both means every member re-enrolls |
| `gateway.seed` | Encrypted backup | Losing it changes the relay key; apps fetch the new key on their next request (`docs/OPERATIONS.md`, Backups) |
| `report-state.json` | Encrypted backup | Holds subscribers' email addresses |
| Registry root key | Offline only, **[K6 decision]** two copies in separate safes | Losing every copy needs a new app release; never backed up online |
| `relay-state.json` (queued guardian alerts, scam intel counts and the intel key) and its key `relay-state.key` | Encrypted backup, the two in separate places | Kept across restarts since #101 (`crates/sentinel-relay-svc/tests/restart.rs`); written at most every 5 seconds and on shutdown, so a crash loses at most 5 seconds. Losing both means guardians miss uncollected alerts and intel counts start again |

**GAP**: encrypted backups are not set up yet; they come with the hosting choice.

## 4. Restoring

1. Bring up a host from the published image and the deploy package (`deploy/`, `docs/OPERATIONS.md`); the deploy test builds the same stack (`scripts/deploy-smoke.sh`).
2. Restore the files in section 3 to their volumes. A beacon service whose state does not open refuses to start and never overwrites the file (by design), so a wrong key is noticed at once.
3. Check: `GET /healthz` on each role through TLS; `sentinel registry verify` on the served registry; the OHTTP key served through the relay matches.

## 5. Testing

A restore test of a hosted beacon service into an empty host **before the pilot and then once a year** (suggested value, adopted when K6 Labs merges), timed against the targets in section 2.
