# Pilot institution package: test environment

A complete contact-beacon setup that runs on one machine in under a minute, for the institution's security team to inspect and for rehearsing the milestone 3 sign-off before the pilot institution's own environment is ready.

```
cargo build --release -p sentinel-cli -p sentinel-beacon-svc -p sentinel-relay-svc
python scripts/pilot-test-env.py --keep pilot-env     # omit --keep to delete the files afterwards
```

## What runs

| Part | Program | Plays the role of |
|---|---|---|
| Beacon service for "K6 Test Bank", with an enrollment-desk key and a dialer key, each limited to its routes, and an audit log | `sentinel-beacon-svc` | The institution's beacon service |
| A recording proxy in front of it | inside the script | The institution's own access log: what the institution can see |
| Sentinel service with the Oblivious HTTP gateway, serving a registry signed by a fresh root key and fetching the institution's beacon | `sentinel-relay-svc` | K6 Labs' service |
| Oblivious relay | `sentinel-oblivious-relay` | The separate company that forwards device requests |
| Two customers' devices | `sentinel verify-call` | The Sentinel app's Verify caller: the same engine, loading the signed registry, enrolling from the link, fetching the beacon through the oblivious relay and checking the call |

## What it checks (11 checks)

1. The institution issues one enrollment link per customer.
2. The dialer records the call it places to customer A.
3. The dialer's key cannot enroll customers (403).
4. **Customer A's device: the institution's real call shows CONFIRMED.**
5. **Customer B's device: a spoofed call from the same number shows NOT CONFIRMED.**
6. Both devices fetched the beacon through the oblivious relay.
7. **The institution saw one beacon download for both devices' checks**, made by the Sentinel service (cached for 20 seconds).
8. That download carries no forwarding, address, cookie or authorization header.
9. Nothing in it names a customer or an enrollment.
10. The audit log's hash chain is intact.
11. The audit log holds no customer reference, number or link.

Checks 4, 5 and 7 to 9 are the two milestone 3 sign-off items, rehearsed on a K6-hosted test institution, with the command-line build of the engine as the device.

**On Android.** `python scripts/pilot-test-env.py --serve 8793 --device-host 10.0.2.2` keeps the same environment running and publishes its addresses at port 8797. In CI the Android emulator job starts it on the host, and `PilotInstitutionOnDeviceTest` runs on the emulator: the app loads the signed registry through the oblivious relay, two customers enroll, the institution's dialer records a call to one of them, and each phone fetches the beacon through the app's own relay code. The real call shows CONFIRMED, the spoofed call from the same number NOT CONFIRMED, and the institution's side records only the Sentinel service fetching its beacon. Real phones in Firebase Test Lab cannot reach a service that runs only inside CI; a hosted copy is needed for that.

## Result

Run on 2026-12-11 on Windows (and on every push in CI on Linux):

```
PASS the institution issues one enrollment link per customer
PASS the dialer records the call it places to customer A
PASS the dialer's key cannot enroll customers
PASS customer A's device: the institution's real call shows CONFIRMED
PASS customer B's device: a spoofed call from the same number shows NOT CONFIRMED
PASS both devices fetched the beacon through the oblivious relay
     A: K6 Test Bank confirms it called you.
     B: K6 Test Bank has no record of calling you. This is likely a scam. Hang up and call K6 Test Bank on +1 800 555 0100.
PASS the institution saw 1 beacon download for two devices' checks (one cached fetch by the service)
PASS that download carries no forwarding, address, cookie or authorization header
PASS nothing in it names a customer or an enrollment
PASS the audit log's chain is intact: audit log intact: 4 entries
PASS the audit log holds no customer reference, number or link

11 of 11 checks passed
```

What the institution's side recorded for both checks, in full:

```json
[{"client": "127.0.0.1", "path": "/v1/beacon",
  "headers": {"Host": "127.0.0.1:54191", "User-Agent": "ureq/2.12.1", "Accept": "*/*", "accept-encoding": "gzip"}}]
```

The audit log, one line per call (customer shown only as a keyed hash):

```
{"t":1797012136,"system":"enrollment-desk","route":"enroll","customer":"a3ce20a22982d6c8fe15a927e3b22c26","status":200,"prev":"0000...0000"}
{"t":1797012136,"system":"enrollment-desk","route":"enroll","customer":"cfbf1d7f677f21bacda12e937d84991a","status":200,"prev":"763f947b..."}
{"t":1797012136,"system":"dialer","route":"contacts","customer":"a3ce20a22982d6c8fe15a927e3b22c26","status":200,"prev":"641d4349..."}
{"t":1797012136,"system":"dialer","route":"enroll","status":403,"prev":"9e4468a4..."}
```

## Limits of this environment

- Everything runs on one machine, so network addresses are all 127.0.0.1. On separate machines the institution would see only the Sentinel service's address; the oblivious relay would see the device's address and nothing it asked for.
- The oblivious relay here is our own program. The privacy split holds only when a separate company runs it.
- Keys are files in the working folder; production uses an HSM (see `ARCHITECTURE.md` section 6).
- A hosted copy for the institution to reach over the internet needs hosting, which is outside the fixed price.
