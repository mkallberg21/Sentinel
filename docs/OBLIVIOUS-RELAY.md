# Oblivious relay (RFC 9458)

The patent's privacy promise is that checking does not reveal the user. On the device that holds: content is checked locally and erased. But some checks need the network: a domain's age, the reported-store list, scam-store reports, guardian alerts, institutions' contact beacons. A plain request tells the service the device's IP address and what it asked. Oblivious HTTP splits that knowledge between two companies:

```
device --(encrypted to the gateway)--> oblivious relay --> gateway + Sentinel service
          sees: device IP, ciphertext        sees: relay IP, the request
```

- The **oblivious relay** (`sentinel-oblivious-relay`) is run by a separate company. It sees who is asking but only ciphertext, keeps no logs and forwards no device headers.
- The **gateway** (built into `sentinel-relay-svc`, `--ohttp-seed-file`) decrypts the request, runs it against the service's own routes and encrypts the response. It sees the request but only the relay's address.
- Neither alone can link a request to a device. Both together could; that is why they must be different operators.

Encryption: HPKE with X25519, HKDF-SHA256 and AES-128-GCM; the inner request and response are binary HTTP (RFC 9292). Mozilla's `ohttp` and `bhttp` crates do the protocol; `crates/sentinel-oblivious` wraps them for the gateway and the devices (FFI `ObliviousRequest`).

## Scam-store reports through the relay

Report counting needs one-network-counts-once, but the gateway never sees addresses. The oblivious relay adds `sentinel-network`, a keyed hash of the device's network (IPv4 /24, IPv6 /48) made with its own secret, and `sentinel-relay-auth`, the secret it shares with the gateway. The gateway trusts the tag only with the right secret; every other request through the gateway counts as one shared network, so forged tags cannot multiply reports. The service learns "these two reports came from the same network", not which network.

## Running it

```
# the service, with the gateway
sentinel-relay-svc --listen 0.0.0.0:8788 --ohttp-seed-file gateway.seed --relay-secret-file relay.secret

# the oblivious relay, at a different company
sentinel-oblivious-relay --listen 0.0.0.0:8790 --gateway https://service.example --secret-file relay.secret
```

On the desktop, set the oblivious relay's address next to the service address; every service request then goes through it (`desktop/src/net.rs`). On Android, set "Privacy relay" on the home screen (`ShopCheck.call`). On iPhone, set it under "Sentinel service" (`SentinelService.call` in SentinelKit, which also carries Shop Check reports and Family Guardian; tested in CI through a real oblivious relay by `ServiceTests`).

## Tests

- `cargo test -p sentinel-oblivious`: round trip, a different gateway key cannot open a request, tampering is refused, the path is not visible in the ciphertext.
- `cargo test -p sentinel-relay-svc` (`oblivious_gateway_...`): the shop list, registration and reports work through the gateway; reports behind the relay on one network count once; forged network tags count as one shared network; routes outside `/v1/` and garbage are refused.
- `sentinel-desktop --shop-check <service> <oblivious relay>`: the desktop app's registration, report, published list and domain-age lookup go through a real oblivious relay over HTTP (CI on Linux).

## Not built yet

- Beacon downloads (`BeaconFetcher`) still go directly to institutions; they need the same treatment, with gateways run by or for the institutions.
- An independent operator for the relay (a company such as Fastly or Cloudflare offers this as a service).
