# Contact beacon and Sender Pass service

`crates/sentinel-beacon-svc` is the service a financial institution runs, or K6 runs for it. It implements the institution side of steps S3 (Sender Pass) and S5 (contact beacon).

```
sentinel-beacon-svc --institution harbor-financial --key-file harbor.key --api-key-file api.key \
                    --state state.json --state-key-file /run/secrets/state.key \
                    --listen 127.0.0.1:8787
```

On first start it creates the signing key and prints the public key. That key must be listed for the institution in the signed registry, or every beacon and pass it signs is refused on devices (`unknown-signer`).

## API

All `POST` routes need `Authorization: Bearer <api key>`. Authentication is checked before the body is read.

| Route | Body | Returns |
|---|---|---|
| `POST /v1/enroll` | `{"customer_ref": "..."}` | `{"institution", "enrollment_uri"}`: show the link once, as a QR code or deep link, in the institution's own app or online banking. The customer's Sentinel app opens it and stores the pairwise secret |
| `POST /v1/contacts` | `{"customer_ref", "channel": "call"\|"sms"\|"email", "origin": "+18005550142"}` | `{"recorded": true}`, or `false` if the customer never enrolled. Call this from the dialer, texting platform or mail system at the moment of contact |
| `POST /v1/pass` | `{"customer_ref"}` or `{"address"}`, plus `"channel"` | a Sender Pass to attach to the message |
| `POST /v1/hooks/{name}` | the vendor's own event (see Connectors) | `{"recorded": true\|false}`. For calling and texting platforms set up in their own webhook settings, with no code |
| `POST /v1/safe-code` | `{"customer_ref"}` | `{"institution", "code", "valid_until"}`: six digits for the agent to read out on a live call; the member types them into Sentinel (docs/SAFE-CODE.md). Scope `safe_code`; counts against the member's contact limit |
| `POST /v1/ask` | a member alert from the member's app (no API key; proved with the member's secret) | `{"received": true}`. "Is this really you?" or "I think I've been scammed" for the fraud team (docs/MEMBER-ALERTS.md) |
| `GET /v1/alerts?after=N` | scope `alerts` | `{"alerts": [{"seq", "time", "customer_ref", "kind"}], "last"}`: the fraud desk's feed |
| `POST /v1/member-key` | the member's app registers its device-bound key (no API key; proved with the member's secret) | `{"registered": true, "usable_from"}` (docs/CALLER-VERIFICATION.md) |
| `POST /v1/member-verify` | scope `member_verify`, the agent's screen | `{"id", "status", "code"?, "expires_at"?, "reason"?}`: six digits to read to a caller who says they are the member |
| `POST /v1/member-verify/answer` | the member's app (no API key; signed by the device key) | `{"received": true}` |
| `GET /v1/member-verify/{id}` | scope `member_verify` | VERIFIED, NOT VERIFIED with a reason code, or pending |
| `GET /v1/report?days=N&format=json\|ndjson\|cef\|hec` | scope `report` | Daily aggregate counts for the institution's SIEM: completed UTC days, counts of 1 to 4 suppressed, no member data (docs/INSTITUTION-EXPORT.md) |
| `POST /v1/unenroll` | `{"customer_ref"}` | `{"removed": true}`, or `false` if there was nothing to forget. The customer's contacts stop appearing in the beacon |
| `GET /v1/beacon` | | the latest signed beacon: 32-bit fingerprints of keyed tokens, sorted. No customer references, numbers or names |
| `GET /healthz` | | `ok` |

The beacon is rebuilt every minute and immediately after a new contact is recorded. Contacts older than five minutes drop out.

## API contract (OpenAPI)

The full contract is `crates/sentinel-beacon-svc/openapi.json` (OpenAPI 3.1, API version 1.1.0, which added `GET /v1/branding`): every route, request and response schema, the scopes each route needs, and every error status. The major version is in the path (`/v1`); within it, fields and routes are only added. `tests/openapi.rs` keeps the contract honest: it fails if a route is served but not documented (or the reverse), and it drives every operation, including each documented error (400, 401, 403, 404, 429), checking each response against the schema. Breaking the contract on purpose (renaming a documented response field) makes it fail with `POST /v1/contacts 200 OK does not match the contract: ["$: undocumented field recorded"]`.

Generate a client in any language from the file with a standard OpenAPI generator; the hand-written clients in `clients/js` and `clients/python` cover the same routes.

## Quickstart

```
printf 'demo-api-key' > api.key
sentinel-beacon-svc --institution harbor-financial --key-file harbor.key --api-key-file api.key --listen 127.0.0.1:8799
```

Real output (12 December 2026; long hex shortened to `<hex>`, status in brackets):

```
$ curl -X POST $U/v1/enroll -H "Authorization: Bearer demo-api-key" -d '{"customer_ref":"m-7f3a"}'
{"institution":"harbor-financial","enrollment_uri":"sentinel://enroll?v=2&i=harbor-financial&k=<hex>&x=<expiry>&key=<key id>&s=<signature>"} [200]

$ curl -X POST $U/v1/contacts -H "Authorization: Bearer demo-api-key" -d '{"customer_ref":"m-7f3a","channel":"call","origin":"+18005550100"}'
{"recorded":true} [200]

$ curl -X POST $U/v1/pass -H "Authorization: Bearer demo-api-key" -d '{"customer_ref":"m-7f3a","channel":"email"}'
{"body":{"format":1,"institution":"harbor-financial","key_id":"<hex>","epoch":2995189,"recipient":"<hex>","channel":"email","nonce":"c55009bc9c9766da135778554db96e04"},"sig":"<hex>"} [200]

$ curl $U/v1/beacon
{"body":{"format":1,"institution":"harbor-financial","key_id":"<hex>","from_minute":29951891,"to_minute":29951896,"fingerprints":"765d5a40"},"sig":"<hex>"} [200]

$ curl -X POST $U/v1/enroll -d '{}'
[401]
```

The beacon holds one fingerprint (`765d5a40`) for the call just recorded: no member reference, number or name. In production, give each system its own key with `--systems-file` (scopes and rate per key) and keep the audit log on (`--audit-log`).


## Connectors: no code at the institution

Most credit unions do not run their own dialer or texting platform: they use a vendor's. Calling `POST /v1/contacts` from it would be a development project on the vendor's side. A connector lets the platform's own webhook settings do it instead: the platform posts its usual event to `POST /v1/hooks/{name}`, and the service finds the member and records the contact as `/v1/contacts` would (`crates/sentinel-beacon-svc/src/connectors.rs`). Connectors are listed in a file given with `--connectors-file` (or `connectors_file` per tenant); `sandbox/connectors.json` is an example.

| Kind | For | What the institution sets in the platform | Authentication |
|---|---|---|---|
| `twilio` | Calls and texts sent through Twilio (directly or by a vendor on the institution's Twilio account) | The status callback URL `https://<service>/v1/hooks/<name>` on the number, messaging service or call; for calls, the `initiated` (or `ringing`) status event, so the contact is recorded while the phone rings | Twilio's own signature (`X-Twilio-Signature`): HMAC-SHA1 of the URL and sorted parameters with the account's auth token, or HMAC-SHA256 when Twilio's signature settings header names it. Checked against Twilio's published validator vectors (`connectors::tests::twilio_published_vectors`) |
| `generic` | Any platform that can send a web request with a header when it dials or texts (a call-centre platform's outbound event or data action, an alerting system) | The URL, a bearer key, and in the connectors file the field names: member reference or member phone, origin number (or one fixed origin), channel, and optionally a status field and the values that mean "contact starting" | Bearer key of a system with the `contacts` scope, named in the connector |

What is recorded: a Twilio outbound call at `queued`, `initiated` or `ringing`; a Twilio message at `accepted`, `queued`, `sending` or `sent`; a generic event when its status field matches (or always, without one). Everything else (completed calls, inbound calls, delivery receipts) is answered `200 {"recorded": false}` and ignored, so vendors do not retry. A bad signature or key is 401, an unknown connector 404, over the rate 429.

**Finding the member by phone.** Vendor events name the member by phone number. At enrollment the institution can give up to five numbers (`{"customer_ref", "phones": [...]}`); the service keeps only HMAC-SHA256 of each number's digits under a random per-institution key, never the number, and forgets them at unenroll. A household number given for several members records the contact for each. Numbers are compared as digits; ten digits without `+` are read as North American.

Tested (`tests/connectors.rs`): a signed Twilio call callback for one member is CONFIRMED on that member's device and NOT CONFIRMED on another's; a text the same way; completed, inbound and unknown-number events record nothing; a wrong token or an altered parameter is refused; unenroll forgets the number; the saved state holds no member number; a household number confirms for both members, also after a restart from the saved state; a call-centre event mapped by field names records only on its "dialing" status and only with its own system's key; bad connector files are refused at start.

Not built (GAP): connectors named for specific call-centre platforms (Genesys Cloud, Five9, NICE) beyond what the generic connector's field mapping covers, which needs each platform's event format checked against a real account; HMAC-signed generic webhooks for platforms that cannot send a bearer header; email platforms (members are found by reference or phone, not email address). Not tested against a live Twilio account: the signature is checked against Twilio's published test vectors only.

**Amazon Connect: no no-code connector is possible from its contact events.** Checked on 26 December 2026 against Amazon's own data model page (docs.aws.amazon.com/connect/latest/adminguide/contact-events.html): an outbound call's contact events (`INITIATED`, `CONNECTED_TO_SYSTEM`, `DISCONNECTED`, sent through EventBridge) carry the contact id, channel, initiation method and the institution's own outbound caller ID (`systemEndpoint`), but not the member's phone number or any member reference, so the service cannot find the member from them. Setting it up for an institution on Amazon Connect therefore needs a small piece of code at the institution: an AWS Lambda function invoked from the outbound contact flow (which has the customer's number) that calls `POST /v1/contacts` with a `contacts`-scoped key, or the generic connector called the same way. Not built: no Amazon Connect account to test against (VERIFY the event fields again on a real instance before relying on this).

## Breach containment

Per-member and per-minute contact limits, a kill switch (`POST /v1/pause`, scope `emergency`; no resume route, only the host resumes), a security event log for the institution's monitoring, the phone lookup key in its own file, a Twilio account pin, and emergency stop notices that revoke a stolen signing key on phones: `docs/BREACH-CONTAINMENT.md`, with the blast radius of each breach and an incident runbook.

## Several institutions in one service (tenants), and branding as configuration

`--tenants-file` serves several institutions from one process, each under `/t/{tenant}/` with the routes above (`crates/sentinel-beacon-svc/src/tenants.rs`). Each tenant has its own signing key, API keys and rate limits, audit log and audit key, customer secrets, beacon and branding. An API key is checked only against its own tenant's keys, so another institution's key is unknown (401) and lands in that tenant's audit log only. Missing or unknown keys are limited to 30 a minute per tenant (then 429; valid keys keep working) and appear in the audit log as `(unknown key)` when the minute's first one arrives and when the limit is reached. Loading refuses an API key, signing key, key file, systems file, audit log, audit key or branding file shared by two tenants, two tenants claiming one institution, and invalid branding, before anything is served. Files are compared by normalised path even before they exist, and keys are compared once loaded, so two spellings of a path or a copied key file cannot share them. Each tenant's member secrets, device keys and keyed phone hashes are saved after every change to its own `state_file`, sealed under its own `state_key_file` (required with the state file; `previous_state_key_file` changes the key at the next start; docs/BREACH-CONTAINMENT.md section 3.3); a tenant without a state file is in memory only and a restart forgets its enrollments. Production keeps each tenant's signing key in its own HSM key (not built).

Branding (`crates/sentinel-branding`): product name, company, logo, colours, font, support links, hosted-page domain, email sender name and the member-facing strings per language all come from the tenant's branding file, never from code. The default is Sentinel by K6 Labs, and `white_label_enabled` is off unless the file sets it. While it is off members see Sentinel's branding with "Offered by" the institution; when it is on, the tenant's branding replaces Sentinel's completely (the test checks that the words Sentinel and K6 appear nowhere in the response). `GET /t/{tenant}/v1/branding` reads the file on every request, so turning white label on or off needs no code change, release or restart; a broken edit, an empty or a missing file keeps the last valid branding in effect (never Sentinel's for a white-label tenant, and never a half-applied one). Branding is refused unless colours give at least 4.5:1 contrast (WCAG AA) for text, links are https, and every language has every required string. A white-label tenant must give its own support link.

Sandbox (`crates/sentinel-beacon-svc/sandbox/`): Harbor Financial with white label off and a sample white-label tenant, Lakeside Credit Union ("Lakeside Shield"); both are fictional, and their sandbox API keys are `harbor-sandbox-key` and `lakeside-sandbox-key`. Real output (12 December 2026, long hex shortened):

```
$ sentinel-beacon-svc --tenants-file sandbox/tenants.json --listen 127.0.0.1:8799
tenant harbor-financial (institution harbor-financial): branding Sentinel by K6 Labs
tenant lakeside-cu (institution lakeside-cu): branding Lakeside Shield, white label

$ curl -X POST $U/t/harbor-financial/v1/enroll -H "Authorization: Bearer harbor-sandbox-key" -d '{"customer_ref":"m-7f3a"}'
{"institution":"harbor-financial","enrollment_uri":"sentinel://enroll?v=2&i=harbor-financial&k=<hex>&x=<expiry>&key=<key id>&s=<signature>"} [200]
$ curl -X POST $U/t/lakeside-cu/v1/enroll -H "Authorization: Bearer harbor-sandbox-key" -d '{"customer_ref":"m-7f3a"}'
[401]

GET /t/harbor-financial/v1/branding: white_label false, display_name "Sentinel by K6 Labs", offered_by "Harbor Financial", primary #164e8c
GET /t/lakeside-cu/v1/branding:      white_label true,  display_name "Lakeside Shield", offered_by null, primary #0b6e4f
```

Tests: `cargo test -p sentinel-branding` (default valid, white label only when on, unusable branding refused, WCAG contrast, unknown fields refused) and `cargo test -p sentinel-beacon-svc --test tenants` (keys, secrets, beacons and audit logs kept apart; branding per tenant; switching without a restart; shared keys and bad branding refused at load).

Not built yet: the apps reading `/v1/branding` (today the phone and desktop screens still carry Sentinel's names in their code), branded weekly emails and hosted pages, a parent account over several institutions (credit union service organisations), per-tenant HSM keys.

## What is not production-ready

| Item | This build | Production (milestone 3) |
|---|---|---|
| Signing key | Hex file on disk, or a key inside an HSM over PKCS#11 (`--pkcs11-key`, `pkcs11` feature; docs/BREACH-CONTAINMENT.md section 3.4), tested against SoftHSM only | An HSM at the host |
| Customer secrets | Memory, plus an optional state file sealed under a key in its own file (`--state-key-file`, optionally kept wrapped by the HSM with `--state-key-pkcs11`; docs/BREACH-CONTAINMENT.md section 3.3). Plain JSON only without the key, for development | The institution's database, with the key in its key management, and deletion when a customer leaves |
| Beacon downloads | Direct HTTPS | Through an oblivious relay run by a separate company, so neither the institution nor K6 learns which customer checked |
| API keys | Per-system keys with routes and rate limits | Add rotation and mutual TLS |
| Audit log | Hash-chained file, verified on start | Copy to the institution's log store (write once) |
| Monitoring | `/healthz` only | Metrics and alerting with the host |
