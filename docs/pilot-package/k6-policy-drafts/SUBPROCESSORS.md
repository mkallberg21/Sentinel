# Subprocessors (DRAFT for K6 Labs)

**Status: DRAFT, not adopted.** See `README.md` in this folder. No subprocessor has been chosen; every name below is **[K6 decision]**.

What each would process is fixed by the architecture (`../ARCHITECTURE.md`), whoever is chosen:

| Role | Candidate | Location | What it can see | What it never sees |
|---|---|---|---|---|
| Host for the Sentinel service | **[K6 decision]** | **[K6 decision]** region (answers A8) | Encrypted requests arriving from the oblivious relay, without device addresses; the registry; the beacon cache; scam intel reports (keyed fingerprints); guardian alerts (sealed, fixed size) | Message content, call audio, phone numbers of members, device IP addresses |
| Independent oblivious relay operator | **[K6 decision]**: must be a separate organisation from the host, or the privacy split is lost | **[K6 decision]** | Device IP addresses and the size and time of encrypted requests | What any request asks for or receives (RFC 9458 encryption to the service) |
| Host for hosted beacon services (institutions that do not run their own) | **[K6 decision]** | **[K6 decision]** | Sealed member secrets (the key kept apart), keyed phone hashes, the audit log | Member names, account data, message content |
| Email sending (weekly reports) | **[K6 decision]**, Postmark is what the code supports today | **[K6 decision]** | Subscribers' email addresses and weekly counts | Anything about the member's messages or calls |
| Store payments (desktop subscriptions) | Stripe, if subscriptions launch (`docs/BILLING.md`) | Stripe's | Payment details, held by Stripe | Which device or member a subscription belongs to: the token carries no email or Stripe id |

Changes to this list: K6 Labs tells each institution **30 days** (suggested value, adopted when K6 Labs merges) before adding a subprocessor that can see institution or member data.
