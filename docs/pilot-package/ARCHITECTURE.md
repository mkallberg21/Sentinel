# Pilot institution package: architecture and data flows

For the security team of the pilot institution. Every statement is drawn from the code in this repository; file names are given so a reviewer can check them. Status words: **Built** (in the code and tested), **Not built** (planned, named in the milestone plan), **Host's** (depends on where it is deployed).

## 1. What the institution runs, and what it gets

Sentinel is an app on the customer's phone and computer that checks calls, texts, email and links for impersonation. The institution's part is the **contact beacon**: a small service that lets a customer's device confirm, privately, that the institution really contacted that customer in the last few minutes. With it, Sentinel can tell a customer during a call "your bank did not call you" instead of only "this is not proven".

The institution runs (or K6 Labs hosts for it) one service, `sentinel-beacon-svc`. Its systems call it at three moments:

| Moment | Which system | Call | What the service keeps |
|---|---|---|---|
| A customer turns the feature on | Online banking or the mobile app | `POST /v1/enroll` with the institution's own customer reference | A random 32-byte secret for that customer, in memory (production: the institution's database, encrypted) |
| The institution calls, texts or emails an enrolled customer | Dialer, texting platform, mail system | `POST /v1/contacts` with the customer reference, the channel and the number or domain it used | A 32-bit token and the minute, for five minutes. Not the number, not the reference |
| A customer leaves or turns the feature off | Online banking, support desk | `POST /v1/unenroll` | Nothing: the secret is erased |

Once a minute the service signs and publishes the beacon: the sorted list of tokens from the last five minutes. It names no customer and no number.

## 2. Components

```mermaid
flowchart LR
  subgraph Inst["Institution network"]
    Bank["Online banking / app"]
    Dialer["Dialer, SMS and mail platforms"]
    Beacon["sentinel-beacon-svc\n(signing key; customer secrets;\n5-minute token list)"]
    Audit[("Audit log\nhash-chained, no customer data")]
  end
  subgraph K6["Sentinel service (K6 Labs)"]
    Svc["sentinel-relay-svc\nOHTTP gateway, beacon cache (20 s),\nsigned registry"]
  end
  subgraph Third["Independent relay operator"]
    OR["Oblivious relay\n(sees device IP, not content)"]
  end
  subgraph Device["Customer device"]
    App["Sentinel app\nengine in locked memory"]
  end
  Root[("Registry root key\nP-256 + ML-DSA-65")]

  Bank -- "enroll / unenroll (API key)" --> Beacon
  Dialer -- "record contact (API key)" --> Beacon
  Beacon --> Audit
  Svc -- "GET beacon (one fetch per 20 s for all devices)" --> Beacon
  App -- "HPKE-encrypted request" --> OR --> Svc
  Bank -. "enrollment link, shown once (QR or deep link)" .-> App
  Root -. "signs the registry listing the institution's key" .-> Svc
```

| Component | Code | Runs where | Status |
|---|---|---|---|
| Beacon service | `crates/sentinel-beacon-svc` | Institution, or K6 for it | **Built**, tested end to end with the device engine |
| Client libraries for the institution's systems | `clients/python/sentinel_institution.py`, `clients/js/sentinel-institution.mjs` | Institution systems | **Built**, tested against the real service (`scripts/test-institution-clients.py`) |
| Sentinel service with the Oblivious HTTP gateway | `crates/sentinel-relay-svc` | K6 Labs | **Built**; hosting **Not built** |
| Oblivious relay | `sentinel-oblivious-relay` (same crate) | A separate company in production | **Built**; independent operator **Not built** |
| Signed registry of institutions | `crates/sentinel-trust/src/registry.rs`, `docs/REGISTRY-RELEASES.md` | Published by the service | **Built**; production root key ceremony **Not built** |
| Device engine | `crates/sentinel-core` (Android, iPhone, desktop through `crates/sentinel-ffi`) | Customer device | **Built** |

## 3. Data flows

### 3.1 Enrollment

```mermaid
sequenceDiagram
  participant C as Customer (signed in to online banking)
  participant B as Online banking
  participant S as Beacon service
  participant D as Sentinel app
  C->>B: turn on "verify our calls"
  B->>S: POST /v1/enroll {customer_ref} (API key)
  S->>S: create K = 32 random bytes for customer_ref
  S-->>B: sentinel://enroll?v=1&i=<institution>&k=<K>
  B-->>C: show once, as a QR code or deep link
  C->>D: scan or open the link
  D->>D: keep K in the platform key store (Android Keystore, iOS Keychain, OS key store)
```

The customer reference is the institution's own identifier; it never leaves the institution. K is the only thing shared. Whoever reads the link before the customer uses it learns K for that customer (threat model T-10), so it is shown once, inside the institution's own authenticated session.

### 3.2 A contact, and the check on the device

```mermaid
sequenceDiagram
  participant Dl as Institution dialer
  participant S as Beacon service
  participant G as Sentinel service (gateway)
  participant R as Oblivious relay
  participant D as Customer device
  Dl->>S: POST /v1/contacts {customer_ref, channel: call, origin: +1 800 ...}
  S->>S: token = first 4 bytes of HMAC(K, minute, channel, origin); keep (minute, token)
  Note over S: every minute: sign the list of tokens from the last 5 minutes
  loop every 60 s while enrolled, never in response to a call
    D->>R: HPKE-encrypted GET /v1/beacon/<institution>
    R->>G: forwards ciphertext (adds a network tag, no device data)
    G->>S: GET /v1/beacon (cached 20 s, one fetch for all devices)
    G-->>R: encrypted response
    R-->>D: encrypted response
  end
  Note over D: a call rings from +1 800 ...
  D->>D: verify the beacon signature against the registry key
  D->>D: compute its own token for this minute and number from K
  D->>D: in the list: CONFIRMED. Not in it: NOT CONFIRMED
```

A spoofed call from the institution's real number shows NOT CONFIRMED because the institution recorded no contact for that customer at that minute, and nobody without K can compute the customer's token.

### 3.3 What each party learns

| Party | Learns | Does not learn |
|---|---|---|
| Institution | Which of its customers enrolled (it enrolled them); the contacts it recorded (it made them) | Whether, when or how often any customer checks a beacon; whether a call was answered or checked |
| Sentinel service (K6 Labs) | That some device fetched the beacon of an institution, without knowing which device | Device addresses, customer identity, numbers called |
| Oblivious relay operator | A device's network address and that it used Sentinel | Which institution it asked about, or anything in the request |
| Anyone who downloads the beacon | The institution's contact volume per minute (threat model T-22) | Who was contacted, or by which number |
| The device | Whether the institution contacted this customer in the last few minutes | Anything about other customers |

## 4. Data inventory of the beacon service

| Data | Where | How long | Protection |
|---|---|---|---|
| Customer reference to K | Memory; optional state file | Until unenroll | `Zeroizing` buffers in memory. The state file is sealed with AES-256-GCM under a key kept in its own file and bound to the institution; a file that does not open stops the service (docs/BREACH-CONTAINMENT.md section 3.3). Storage in the institution's own database with the key in its key management: **Not built** |
| Member phone hashes (only when the institution gives numbers at enrollment, for connectors) | Memory; optional state file (sealed, as above) | Until unenroll | HMAC-SHA256 of the digits under a random per-institution lookup key; the number itself is never stored. Production: with K in the institution's database (**Not built**) |
| Contact tokens | Memory | 5 minutes | 32-bit, keyed per customer; no number, no reference |
| Signing key (P-256) | Key file, or inside an HSM over PKCS#11 | Until rotated | With an HSM the key is made in the token, sensitive and never extractable, and signs there; tested against SoftHSM only. An HSM at the host: **Not in place** |
| API keys | Configuration holds only their SHA-256 | Until rotated | Compared without an early exit; each system limited to its routes and a per-minute rate |
| Audit log | Append-only file | Institution's retention policy | One line per call: time, system, route, result and a keyed hash of the customer reference. Never K, a number or a link. Hash-chained; the chain is verified at start and an edited line is detected |

## 5. Cryptography

| Use | Algorithm | Code |
|---|---|---|
| Beacon and Sender Pass signatures | ECDSA P-256 | `sentinel_trust::sig` |
| Registry signature (lists institutions, their numbers, domains, keys and revocations) | Hybrid: ECDSA P-256 and ML-DSA-65 (FIPS 204); both must verify | `sentinel_trust::hybrid` |
| Contact token | HMAC-SHA-256 with the pairwise secret K, truncated to 32 bits | `sentinel_core::beacon` |
| Device requests through the relay | Oblivious HTTP (RFC 9458): HPKE with X25519, HKDF-SHA-256, AES-128-GCM | `crates/sentinel-oblivious` |
| Transport between services | TLS, terminated by the host (**Host's**) | |
| Secrets at rest on the device | Android Keystore, iOS Keychain, Windows Credential Manager, macOS Keychain | `docs/SECRETS-AT-REST.md` |

Known limit (finding F-4): a 32-bit token means a contact the institution did not make shows CONFIRMED by chance about 6n / 2^32 of the time, where n is the number of contacts in the last five minutes: about 1 in 72,000 checks at 10,000 contacts. An attacker cannot aim for it without K. Options to lower it are in `docs/FINDINGS.md`.

## 6. What is not ready for production

| Item | Today | Before the pilot goes live |
|---|---|---|
| Signing key | File on disk; a stolen one is revoked on phones within a minute by an emergency stop (docs/BREACH-CONTAINMENT.md) | HSM |
| Customer secrets | Memory and a development file | Institution's encrypted database, deletion on unenroll |
| Hosting, TLS, monitoring | `/healthz` only | Host's deployment with metrics and alerting |
| Oblivious relay | Our own binary | Run by an independent company (for example a commercial OHTTP relay) |
| Registry root key | Development key | Key ceremony and HSM |
| Beacon size | Grows with contact volume | Optional padding to a fixed size (T-22) |
| Outside security review | None yet | Milestone 6 audit |

What a breach of each part can and cannot do, the controls that contain it (contact limits, kill switch, security event feed, emergency stop) and an incident runbook: `docs/BREACH-CONTAINMENT.md`.
