# Billing

How people pay for Sentinel, and what Sentinel learns when they do. Status: the desktop path through Stripe is built and tested against a fake Stripe (below); the phone paths, the price, the trial and which features are paid are not decided or built yet (see "Decisions" and "Not built yet").

## Design

| Platform | How they pay | Who checks it | What Sentinel's service learns |
|---|---|---|---|
| Android | Google Play Billing (required by Google for digital subscriptions) | The phone, through Google Play | Nothing |
| iPhone | Apple StoreKit (required by Apple) | The phone, through StoreKit | Nothing |
| Desktop (Windows, macOS, Linux) | Stripe Checkout, subscription mode | The app, offline, with a signed token | A random claim hash, the Stripe subscription and customer ids, status, period end, plan |

Stripe holds the payer's email, name and card, as any payment processor must. The service never asks Stripe for them and stores none of them; the test checks that the saved state does not contain the payer's email even when the webhook carries it.

## Desktop flow

1. The app makes a random **claim secret** and keeps it in the OS key store. It sends only `claim_hash(secret)` (HMAC with a fixed label, `sentinel_core::subscription::claim_hash`) to `POST /v1/billing/checkout` with the plan name, through the oblivious relay like every other request.
2. The service creates a Stripe Checkout Session (`mode=subscription`, the plan's Price, `client_reference_id` = the claim hash; payment methods come from the Stripe Dashboard, not from code) and returns its URL. The app opens it in the browser.
3. Stripe calls `POST /v1/stripe/webhook`. The service accepts an event only with a valid `Stripe-Signature` made in the last 5 minutes, ignores an event id it has already handled, resolves each event to its Subscription and reads that Subscription back from Stripe, so out-of-order or repeated events cannot leave a wrong state. Handled: `checkout.session.completed` and `checkout.session.async_payment_succeeded` (only when paid, or no payment needed for a trial), `customer.subscription.created|updated|deleted`, `invoice.paid`, `invoice.payment_failed`.
4. The app sends its claim secret to `POST /v1/billing/token` and gets a **signed subscription token** (`sentinel_core::subscription::SignedSubscription`): plan, issued, expires (end of the paid period plus 3 days' grace while Stripe retries a payment), a random token id and the signing key id. Nothing else can be in it: unknown fields are refused. The app checks the signature against a billing key that the registry lists (`billing_keys`, added to a release with `sentinel registry sign --billing-key <pub.json>`), offline, the same way it checks advisories.
5. `POST /v1/billing/portal` with the claim secret returns a Stripe Customer Portal link to change the card or cancel.

Answers: `/v1/billing/token` gives 200 with a token while the subscription is active, trialing or past due within the grace period; 402 with the status once it has ended; 404 for a secret that never paid.

## Service configuration

`sentinel-relay-svc --billing-config billing.json`:

```json
{
  "api_key_file": "/config/stripe.key",
  "webhook_secret_file": "/config/stripe-webhook.secret",
  "signing_key_file": "/data/billing.key",
  "prices": { "sentinel-monthly": "price_..." },
  "success_url": "https://<site>/subscribed",
  "cancel_url": "https://<site>/pricing",
  "state_file": "/data/billing.json"
}
```

- `api_key_file`: a Stripe **restricted** key (`rk_`), never the secret key, with write access to Checkout Sessions and Customer Portal sessions and read access to Subscriptions only.
- `webhook_secret_file`: the endpoint's signing secret from the Stripe Dashboard (endpoint URL `https://<service>/v1/stripe/webhook`, the events listed above).
- `signing_key_file`: created on first start with `<file>.pub.json` beside it; that public key goes into the next registry release. It belongs in the HSM when there is one (docs/OPERATIONS.md).
- `state_file` holds the claim hashes and Stripe ids; back it up with the service volume.

Use a Stripe sandbox for development and CI, and a separate one per environment.

## Tests

- `crates/sentinel-core/src/subscription.rs`: issue and verify offline, expiry, a key the registry does not list, a revoked key, an edited end date, a token from the future, the fixed field list (an added `email` is refused), the claim hash.
- `crates/sentinel-relay-svc/src/billing.rs`: Stripe signature checks (wrong secret, changed body, too old, missing timestamp, two signatures while a secret is rolled); period end in the old and current API shapes.
- `crates/sentinel-relay-svc/tests/billing.rs`: the whole desktop flow against a fake Stripe on a real port: checkout form (claim hash sent, secret never sent, no payment method list), a paid checkout, forged and stale webhooks refused, a redelivered event doing no work, the token verified against a registry, the portal link, renewal through `invoice.paid` in the current API shape, a failed payment with the grace period and its end, cancellation, the saved state holding no email or secret, and the state surviving a restart.

- `stripe_signature_matches_an_independent_vector` (in `billing.rs`): a webhook signature computed outside this code base for Stripe's documented scheme. The fake-Stripe tests sign with the crate's own helper, so only an outside value shows the scheme matches Stripe's (F-29: it did not, and every real webhook would have been refused).

Not yet tested against Stripe itself: **GAP**. The test that closes it is written: `scripts/billing/stripe_sandbox_e2e.py` (checkout paid with Stripe's test card in a headless browser, real webhooks through `stripe listen`, token, portal, cancellation). It refuses live keys and has not run yet: it needs a Sentinel-only Stripe sandbox, which needs the Stripe account. Renewal and failed payments stay covered by the fake-Stripe test only (they need test clocks on the customer).

## Decisions (Project ROBZ)

| Decision | Options | Why it matters |
|---|---|---|
| Price | $3, $4 or $5 a month (the milestone plan's range); an annual price | Set in Stripe, Google Play and App Store Connect, not in code |
| Free trial | Length, and whether it needs a card | Stripe, Play and Apple each support trials; the weekly report already mentions an 8-week trial (`--trial-weeks`) |
| What is free and what is paid | For example: scam checks free, guardian and weekly report paid; or everything paid after the trial | Decides what the apps lock. Nothing is locked yet |
| Institution-sponsored users | A bank paying for its customers | Would use the same token with a different plan name, issued by the bank's enrollment |

## Not built yet

| Item | What it needs |
|---|---|
| Desktop app screens (subscribe, status, manage) and keeping the claim secret in the OS key store | The decisions above |
| Android Google Play Billing | The Play Console account and the products |
| iPhone StoreKit | The Apple Developer account and the products |
| Locking paid features | The free and paid decision |
| Sales tax | Stripe Tax with active registrations; Stripe collects no tax without them. Google and Apple handle tax for store purchases |
| Running against a real Stripe sandbox | A Sentinel-only sandbox in the Stripe account; then `STRIPE_SANDBOX_KEY=... python scripts/billing/stripe_sandbox_e2e.py` |
