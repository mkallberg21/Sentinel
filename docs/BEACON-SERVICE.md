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
| `GET /v1/beacon` | | the latest signed beacon: 32-bit fingerprints of keyed tokens, sorted. No customer references, numbers or names |
| `GET /healthz` | | `ok` |

The beacon is rebuilt every minute and immediately after a new contact is recorded. Contacts older than five minutes drop out.

## What is not production-ready

| Item | This build | Production (milestone 3) |
|---|---|---|
| Signing key | Hex file on disk | HSM (the ROBZ PKCS#11 work can be reused) |
| Customer secrets | Memory, plus an optional plain JSON state file | The institution's database, encrypted, with deletion when a customer leaves |
| Beacon downloads | Direct HTTPS | Through an oblivious relay run by a separate company, so neither the institution nor K6 learns which customer checked |
| API keys | One shared bearer token | Per-system keys, rotation, mutual TLS |
| Rate limits, audit log, monitoring | None | Needed before a pilot |
