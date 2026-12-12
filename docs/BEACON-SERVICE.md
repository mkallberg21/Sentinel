# Contact beacon and Sender Pass service

`crates/sentinel-beacon-svc` is the service a financial institution runs, or K6 runs for it. It implements the institution side of steps S3 (Sender Pass) and S5 (contact beacon).

```
sentinel-beacon-svc --institution harbor-financial --key-file harbor.key --api-key-file api.key \
                    --state state.json --listen 127.0.0.1:8787
```

On first start it creates the signing key and prints the public key. That key must be listed for the institution in the signed registry, or every beacon and pass it signs is refused on devices (`unknown-signer`).

## API

All `POST` routes need `Authorization: Bearer <api key>`. Authentication is checked before the body is read.

| Route | Body | Returns |
|---|---|---|
| `POST /v1/enroll` | `{"customer_ref": "..."}` | `{"institution", "enrollment_uri"}`: show the link once, as a QR code or deep link, in the institution's own app or online banking. The customer's Sentinel app opens it and stores the pairwise secret |
| `POST /v1/contacts` | `{"customer_ref", "channel": "call"\|"sms"\|"email", "origin": "+18005550142"}` | `{"recorded": true}`, or `false` if the customer never enrolled. Call this from the dialer, texting platform or mail system at the moment of contact |
| `POST /v1/pass` | `{"customer_ref"}` or `{"address"}`, plus `"channel"` | a Sender Pass to attach to the message |
| `POST /v1/unenroll` | `{"customer_ref"}` | `{"removed": true}`, or `false` if there was nothing to forget. The customer's contacts stop appearing in the beacon |
| `GET /v1/beacon` | | the latest signed beacon: 32-bit fingerprints of keyed tokens, sorted. No customer references, numbers or names |
| `GET /healthz` | | `ok` |

The beacon is rebuilt every minute and immediately after a new contact is recorded. Contacts older than five minutes drop out.

## API contract (OpenAPI)

The full contract is `crates/sentinel-beacon-svc/openapi.json` (OpenAPI 3.1, API version 1.0.0): every route, request and response schema, the scopes each route needs, and every error status. The major version is in the path (`/v1`); within it, fields and routes are only added. `tests/openapi.rs` keeps the contract honest: it fails if a route is served but not documented (or the reverse), and it drives every operation, including each documented error (400, 401, 403, 404, 429), checking each response against the schema. Breaking the contract on purpose (renaming a documented response field) makes it fail with `POST /v1/contacts 200 OK does not match the contract: ["$: undocumented field recorded"]`.

Generate a client in any language from the file with a standard OpenAPI generator; the hand-written clients in `clients/js` and `clients/python` cover the same routes.

## Quickstart

```
printf 'demo-api-key' > api.key
sentinel-beacon-svc --institution harbor-financial --key-file harbor.key --api-key-file api.key --listen 127.0.0.1:8799
```

Real output (12 December 2026; long hex shortened to `<hex>`, status in brackets):

```
$ curl -X POST $U/v1/enroll -H "Authorization: Bearer demo-api-key" -d '{"customer_ref":"m-7f3a"}'
{"institution":"harbor-financial","enrollment_uri":"sentinel://enroll?v=1&i=harbor-financial&k=<hex>"} [200]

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

## What is not production-ready

| Item | This build | Production (milestone 3) |
|---|---|---|
| Signing key | Hex file on disk | HSM (the ROBZ PKCS#11 work can be reused) |
| Customer secrets | Memory, plus an optional plain JSON state file | The institution's database, encrypted, with deletion when a customer leaves |
| Beacon downloads | Direct HTTPS | Through an oblivious relay run by a separate company, so neither the institution nor K6 learns which customer checked |
| API keys | Per-system keys with routes and rate limits | Add rotation and mutual TLS |
| Audit log | Hash-chained file, verified on start | Copy to the institution's log store (write once) |
| Monitoring | `/healthz` only | Metrics and alerting with the host |
