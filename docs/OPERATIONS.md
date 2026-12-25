# Operations: hosting Sentinel

How the hosted parts of Sentinel run in production: the Sentinel service, the oblivious relay and, for institutions that ask us to host it, the beacon service. Everything here is in `deploy/` and is tested on every push by the CI `deploy` job (`scripts/deploy-smoke.sh`). Nothing is hosted yet: **GAP**, closed by choosing a provider and a domain (see "What is not done").

## The three roles

| Role | Binary | Port inside | What it serves | Who should run it |
|---|---|---|---|---|
| Sentinel service | `sentinel-relay-svc` | 8788 | Signed registry (`/v1/registry`), institution beacons fetched on the device's behalf (`/v1/beacon/{id}`), the OHTTP gateway (`/ohttp`, `/ohttp-keys`), scam intel (`/v1/intel/*`), guardian alert mailboxes, breach ranges, weekly reports | K6 Labs / Project ROBZ |
| Oblivious relay | `sentinel-oblivious-relay` | 8790 | Forwards encrypted requests to the gateway, so the service never sees a device's address and the relay never sees the content (docs/OBLIVIOUS-RELAY.md) | **A different operator** from the service. Run by the same company, it shows the setup but gives no privacy guarantee |
| Beacon service | `sentinel-beacon-svc` | 8787 | One institution's beacon, enrollment and Sender Pass API, per tenant under `/t/{tenant}/` (docs/BEACON-SERVICE.md) | The institution, or us on its behalf |

One image (`deploy/Dockerfile`) holds all three plus the `sentinel` tool for checks. Each role runs behind Caddy, which gets and renews its TLS certificate automatically. In the compose file (`deploy/compose.yaml`) a profile chooses the role:

```
cd deploy
SERVICE_DOMAIN=api.example.com docker compose --profile service up -d
SERVICE_DOMAIN=api.example.com OBLIVIOUS_DOMAIN=relay.example.net docker compose --profile oblivious up -d   # on the other operator's host
BEACON_DOMAIN=beacon.bank.example docker compose --profile beacon up -d
```

Containers run as user 10001 with a read-only filesystem, no Linux capabilities and no privilege escalation; state lives only in the named volume mounted at `/data`. The smoke test checks each of these.

## Configuration files

Kept in `deploy/config/<role>/` on the host (git-ignored, mounted read-only). None of them may be committed.

| Role | File | What it is | Where it comes from |
|---|---|---|---|
| service | `registry.json` | The signed registry release | Signed offline (below), copied in |
| service | `beacon-sources.json` | Institution id to its beacon address, for example `{"harbor-financial": "https://beacon.harbor.example/v1/beacon"}` | From each institution at onboarding |
| service | `relay.secret` | Secret shared with the oblivious relay (64 hex characters) | `head -c 32 /dev/urandom \| od -An -tx1 \| tr -d ' \n'`, sent to the relay operator over a secure channel |
| service | `relay-state.key` | Key that seals `relay-state.json` (64 hex characters) | Same command as `relay.secret`; kept and backed up apart from the service volume |
| service | `postmark.token` | Postmark server token for weekly report emails | The Postmark account (**GAP**: no account yet) |
| oblivious | `relay.secret` | The same secret | From the service operator |
| beacon | `tenants.json` | Tenants, each with its keys, systems (API keys stored as SHA-256), audit log path and branding | `crates/sentinel-beacon-svc/sandbox/tenants.json` is the format; the institution supplies its systems |

The service creates `gateway.seed` (the OHTTP gateway key) and `report-state.json` (weekly report subscriptions, which hold email addresses) in its volume on first start.

## Client addresses behind the proxy

The scam intel counts reports per network, and the oblivious relay tags each request with the device's network. Both read the connection's address, and behind Caddy every connection comes from Caddy. Without `--trusted-proxy`, every device would count as one network, so no scam store could ever reach the threshold. The compose file passes `--trusted-proxy=172.30.0.0/24`, the fixed network Caddy sits on: requests from there are attributed to the last address in their `X-Forwarded-For` header (the one Caddy saw), and requests from anywhere else keep their own address, so a client cannot choose its network by sending the header. Tests: `proxy.rs` unit tests and `reports_through_a_tls_proxy_count_per_device_network_only_when_trusted` in `crates/sentinel-relay-svc/tests/relay.rs`. On any other host or proxy, set `--trusted-proxy` to the proxy's own address range, never to `0.0.0.0/0`.

## Logs

- The oblivious relay writes no request log, and Caddy writes no access log unless a `log` directive is added: `deploy/Caddyfile` has none on purpose, and none may be added on the relay's host.
- Container output (start-up lines, counts, errors) goes to Docker's `local` log driver, capped at five 10 MB files per container.
- The beacon service's audit log is the institution's record of API calls (hash-chained; `sentinel-beacon-svc --verify-audit <file>` checks it).

## Releasing a registry update

The root key never touches a server. On the offline signing machine (docs/REGISTRY-RELEASES.md):

1. Edit the source (`registry/us-starter.json` or its successor) on a branch, with each number's source page recorded, and merge after review.
2. `sentinel registry sign --root-key root.key --source registry/us-starter.json --serial <previous + 1> --days 30 --out registry-<serial>.json`. Phones refuse a serial lower than one they have seen.
3. Check it: `sentinel registry verify --root root.key.pub.json registry-<serial>.json`.
4. Copy it to `deploy/config/service/registry.json` and `docker compose --profile service restart service`.
5. Confirm: `curl -s https://<service>/v1/registry -o served.json && sentinel registry verify --root root.key.pub.json served.json`.

Releases expire after `--days`, so this must happen before each expiry. **GAP**: the root key is a file, not in a hardware security module (SR-10); the reminder before expiry is not automated.

## Backups

| What | Where | If lost |
|---|---|---|
| `gateway.seed` | service volume | The OHTTP key changes. The apps notice on their next request (the gateway answers 400 when it cannot open a request), fetch the new key and send once more: desktop (`desktop/src/net.rs`) and Android (device test `aChangedGatewayKeyIsFetchedAgain`); iPhone (`SentinelKit/Service.swift`) does the same, not yet run in CI (Actions paused). Keep the seed anyway |
| `relay-state.json` and `config/service/relay-state.key` | service volume, config mount | Queued guardian alerts and the scam-store and scam-number intel (with its fingerprint key and network salt) are lost: guardians miss alerts not yet collected, intel counts start again from zero and phones fetch the new intel key. Sealed (AES-256-GCM) under the key; back the two up to different places. A state file that does not open with the key stops the service rather than starting empty |
| `report-state.json` | service volume | Weekly report subscribers stop getting emails and must subscribe again. It holds email addresses: encrypt the backup |
| Beacon keys and audit logs | beacon volume | Lost keys mean re-enrolling every customer and a registry update; the audit log is the institution's record |
| The registry root key | offline only | Every phone needs a new app release to trust a new root |

Guardian mailboxes (alerts are kept 14 days at most, docs/GUARDIAN.md) and scam intel reports are kept across restarts in `relay-state.json` (`--state-file`, `--state-key-file`; `crates/sentinel-relay-svc/src/persist.rs`, test `tests/restart.rs`): changes are written at most every 5 seconds and on shutdown (Ctrl-C or SIGTERM, as `docker compose stop` sends), so a crash loses at most the last 5 seconds. Without `--state-file` they are in memory only, as before. Domain ages are a cache and are not kept.

## Monitoring

Every role answers `GET /healthz` with `ok`; the containers' health checks call it every 30 seconds. From another machine, run `scripts/ops/monitor.py` on a schedule (every few minutes): it checks each role's health and TLS certificate, that the registry verifies against the pinned root and is not about to expire, that the oblivious relay hands out the gateway's key, and that every institution's beacon is fresh, and posts failures to a webhook for the alerting tool. **GAP**: the monitoring host, the alerting tool and an on-call rota come with the hosting choice.

## Incident steps

| Event | Action |
|---|---|
| Service down | `docker compose ps`, `docker compose logs --tail 200 service`, restart. Phones keep working offline on their cached registry; beacon checks and intel wait |
| Oblivious relay secret leaked | Generate a new `relay.secret`, give it to both operators, restart both |
| Gateway key suspected leaked | Stop the service, delete `gateway.seed` and every backup of it, start it: a new key is made. Running apps fetch the new key on their next request (see Backups) |
| Institution key compromised | Revoke it in the registry (`revoked` list), sign and publish a new serial at once; phones then refuse passes and beacons under it (docs/REGISTRY-RELEASES.md) |
| Root key compromised | Not recoverable by the service: a new app release with a new root. This is why the root key stays offline |

## Sizing

Measured on one desktop PC, not yet on a host (docs/audit/INTERNAL-PENTEST.md, Load test): through the oblivious relay, the ring-time beacon check answered about 4,800 to 5,000 requests per second at 64 and 256 simulated devices with 0 errors, and 0 errors in 1.46 million requests over 5 minutes (median 12 ms, 99th percentile 38 ms). The test found and fixed two defects under load (F-28). **GAP:** the same test against the chosen host before the pilot (`cargo run --release -p sentinel-cli --example load`).

## What is not done

| Item | What closes it |
|---|---|
| A host and domains | Project ROBZ chooses a provider (any Linux host with Docker works) and the domains for the service, the relay and hosted beacons |
| An independent oblivious relay operator | An agreement with a second operator (for example a relay provider, or a partner organisation) |
| Postmark account for weekly reports | An account with the sending domain verified |
| HSM for the registry root and institution keys (SR-10) | An HSM or cloud KMS and the signing code changed to use it |
| Uptime checks, alerting, on-call | The check exists (`scripts/ops/monitor.py`); a host to run it, an alerting tool and a rota are chosen with the hosting |
| Load test | Run against the chosen host |
| Encrypted backups | Set up with the host's storage. The restore itself is rehearsed: `scripts/ops/drills.py backup-restore` (members need not re-enroll; a wrong state key refuses to start) |
