# Registry releases

The institution registry tells every Sentinel device which institutions exist, their own domains and numbers, their safe routes, and which keys may sign for them. Devices trust it only when it is signed by the registry root key built into the app, and refuse a release whose serial is lower than one they already accepted.

## Making a release

```
sentinel registry keygen --out root.key                 # once; keep root.key offline
sentinel registry sign --root-key root.key --source registry/us-starter.json \
    --serial 1 --days 90 --advisory-key advisory.pub.json --out registry-1.json
sentinel registry verify --root root.key.pub.json registry-1.json
```

- `keygen` writes the secret (hybrid P-256 and ML-DSA) and `root.key.pub.json`, the public key the apps are built with. It refuses to overwrite an existing key.
- `sign` reads the `institutions` list (the source file's other fields, such as where each number came from, stay out of the signed release), lists the advisory keys and revoked key ids, sets `issued_at` now and `expires_at` after `--days`, and checks the result the way a device will before writing it.
- An optional `remote_access` list in the source adds remote-access tools for device safety (docs/SHIELD.md); `sign` reports how many it added and refuses badly formed ones.
- `verify` is the device check: signature, format, expiry. An edited release fails with `BadSignature`.

Test: `crates/sentinel-cli/tests/registry_release.rs` signs the real US starter list, verifies it, and refuses an edited copy and a second keygen over the same file.

## Getting it to devices

The service serves the newest release at `GET /v1/registry` (`sentinel-relay-svc --registry-file registry-1.json`), reachable through the oblivious relay. Android loads it on each refresh with the reported-store list and the threat advisories; the device keeps it only if it verifies against the built-in root and its serial is not lower than the one it has (`Durable` keeps the highest serial across restarts).

## Beacon downloads

`GET /v1/beacon/{institution}` (`--beacon-sources sources.json`, institution id to the institution's beacon address) fetches the institution's signed beacon from the service side and caches it for 20 seconds. Phones ask for it through the oblivious relay when a service is set: the institution sees only the service, the service never sees the phone's address, and the phone still checks the institution's signature. Test: `beacons_and_registry_through_the_oblivious_gateway` in `crates/sentinel-relay-svc/tests/relay.rs` (the institution's server receives one request with no device headers for two downloads, and the device accepts the beacon and the registry).

## Not done

| Item | Why |
|---|---|
| The production root key | A key ceremony with the client: who holds it, where (offline machine or HSM), and who may sign releases |
| Apps built with the production root and a bundled first release | Needs the production root key; until then the apps run the sample registry, which accepts no outside release |
| Large-bank contact numbers | Their contact pages need a browser to read; a person must check them (docs/MILESTONE-STATUS.md) |
