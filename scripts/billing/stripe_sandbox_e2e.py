"""Desktop subscription flow against a real Stripe sandbox (docs/BILLING.md, closes the
"not yet tested against Stripe itself" GAP when it passes).

    STRIPE_SANDBOX_KEY=<test key of a Sentinel-only sandbox> python scripts/billing/stripe_sandbox_e2e.py

Refuses live keys. Needs the Stripe CLI (webhooks are forwarded with `stripe listen`), a release
build of sentinel-relay-svc (`cargo build --release -p sentinel-relay-svc`) and Playwright with
an installed Chrome or Edge (`pip install playwright`; no browser download is needed).

Steps, each printed with PASS or FAIL:
 1. a product and a monthly price in the sandbox (reused if they exist, lookup key below)
 2. the service started with that price, the CLI's webhook secret and a fresh signing key
 3. POST /v1/billing/checkout with a claim hash returns a checkout.stripe.com URL
 4. before paying, /v1/billing/token answers 404
 5. the hosted Checkout page is paid with Stripe's test card 4242 4242 4242 4242 in a headless browser
 6. after Stripe's webhooks arrive, /v1/billing/token answers 200 with a token for the plan,
    and the service's saved state holds neither the claim secret nor the payer's email
 7. /v1/billing/portal returns a billing.stripe.com link
 8. the subscription is cancelled through the API; after the webhook, /v1/billing/token answers 402
Not covered here (covered against the fake Stripe in crates/sentinel-relay-svc/tests/billing.rs):
renewal and a failed payment, which need Stripe test clocks attached to the customer.
"""
import hashlib
import hmac
import json
import os
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request

PLAN = "sentinel-monthly"
LOOKUP = "sentinel-monthly-e2e"
PORT = 18788
SVC = f"http://127.0.0.1:{PORT}"
EVENTS = ("checkout.session.completed,checkout.session.async_payment_succeeded,customer.subscription.created,"
          "customer.subscription.updated,customer.subscription.deleted,invoice.paid,invoice.payment_failed")
results = []


def check(name, ok, detail=""):
    results.append((name, bool(ok)))
    print(f"{'PASS' if ok else 'FAIL'} {name}" + (f": {detail}" if detail else ""), flush=True)
    return ok


def stripe(key, method, path, form=None):
    data = urllib.parse.urlencode(form or {}, doseq=True).encode() if form is not None else None
    req = urllib.request.Request("https://api.stripe.com" + path, data=data, method=method,
                                 headers={"Authorization": f"Bearer {key}"})
    try:
        return json.load(urllib.request.urlopen(req, timeout=30))
    except urllib.error.HTTPError as e:
        raise SystemExit(f"Stripe {method} {path}: {e.code} {e.read()[:300]!r}")


def svc(path, body):
    req = urllib.request.Request(SVC + path, data=json.dumps(body).encode(), method="POST",
                                 headers={"Content-Type": "application/json"})
    try:
        r = urllib.request.urlopen(req, timeout=30)
        return r.status, json.loads(r.read() or b"null")
    except urllib.error.HTTPError as e:
        raw = e.read()
        try:
            return e.code, json.loads(raw or b"null")
        except ValueError:
            return e.code, raw.decode("utf-8", "replace")


def claim_hash(secret):
    # sentinel_core::subscription::claim_hash: sentinel_trust::hmac256 keyed with the fixed label,
    # which prefixes each part with its length as 8 bytes, big-endian
    s = secret.encode()
    return hmac.new(b"sentinel-billing-claim/v1", len(s).to_bytes(8, "big") + s, hashlib.sha256).hexdigest()


def wait_for(fn, seconds=90):
    end = time.time() + seconds
    while time.time() < end:
        v = fn()
        if v:
            return v
        time.sleep(2)
    return fn()


def price_id(key):
    found = stripe(key, "GET", "/v1/prices?" + urllib.parse.urlencode({"lookup_keys[]": LOOKUP, "active": "true"}))
    if found["data"]:
        return found["data"][0]["id"]
    prod = stripe(key, "POST", "/v1/products", {"name": "Sentinel (sandbox end-to-end test)"})
    # the amount is a sandbox placeholder; the real price is a Project ROBZ decision (docs/BILLING.md)
    return stripe(key, "POST", "/v1/prices", {"product": prod["id"], "currency": "usd", "unit_amount": "100",
                                              "recurring[interval]": "month", "lookup_key": LOOKUP})["id"]


def pay(url):
    from playwright.sync_api import sync_playwright
    with sync_playwright() as p:
        browser = None
        for ch in ("chrome", "msedge"):
            try:
                browser = p.chromium.launch(channel=ch, headless=True)
                break
            except Exception:  # noqa: BLE001
                continue
        if browser is None:
            raise SystemExit("no Chrome or Edge for Playwright")
        page = browser.new_page()
        page.goto(url, wait_until="networkidle", timeout=60000)
        page.fill("#email", "sandbox-e2e@example.com")
        # card entry may sit behind an accordion when several methods are on in the Dashboard
        if page.locator("[data-testid=card-accordion-item-button]").count():
            page.click("[data-testid=card-accordion-item-button]")
        page.fill("#cardNumber", "4242424242424242")
        page.fill("#cardExpiry", "12 / 34")
        page.fill("#cardCvc", "123")
        page.fill("#billingName", "Sandbox Test")
        if page.locator("#billingPostalCode").count():
            page.fill("#billingPostalCode", "10001")
        page.click("button[type=submit], .SubmitButton")
        page.wait_for_url(f"{SVC}/subscribed*", timeout=90000)
        browser.close()


def main():
    key = os.environ.get("STRIPE_SANDBOX_KEY", "").strip()
    if not key:
        raise SystemExit("set STRIPE_SANDBOX_KEY to the test key of a Sentinel-only sandbox")
    if "_live_" in key:
        raise SystemExit("refusing a live key: this test runs in a sandbox only")
    exe = os.environ.get("SENTINEL_RELAY_SVC") or os.path.join(
        "target", "release", "sentinel-relay-svc" + (".exe" if os.name == "nt" else ""))
    if not os.path.exists(exe):
        raise SystemExit(f"build first: cargo build --release -p sentinel-relay-svc ({exe} missing)")
    stripe_cli = shutil.which("stripe") or raise_missing("stripe")
    work = tempfile.mkdtemp(prefix="sentinel-stripe-e2e-")
    procs = []
    try:
        price = price_id(key)
        check("1 product and monthly price in the sandbox", price.startswith("price_"), price)
        whsec = subprocess.run([stripe_cli, "listen", "--api-key", key, "--print-secret"],
                               capture_output=True, text=True, timeout=60).stdout.strip()
        if not check("webhook secret from the Stripe CLI", whsec.startswith("whsec_")):
            return
        listen_log = open(os.path.join(work, "listen.log"), "w")
        procs.append(subprocess.Popen([stripe_cli, "listen", "--api-key", key, "--events", EVENTS,
                                       "--forward-to", f"{SVC}/v1/stripe/webhook"], stdout=listen_log, stderr=listen_log))
        for name, value in (("stripe.key", key), ("webhook.secret", whsec)):
            open(os.path.join(work, name), "w").write(value)
        cfg = {"api_key_file": os.path.join(work, "stripe.key"), "webhook_secret_file": os.path.join(work, "webhook.secret"),
               "signing_key_file": os.path.join(work, "billing.key"), "prices": {PLAN: price},
               "success_url": f"{SVC}/subscribed", "cancel_url": f"{SVC}/pricing",
               "state_file": os.path.join(work, "billing.json")}
        open(os.path.join(work, "billing-config.json"), "w").write(json.dumps(cfg))
        svc_log = open(os.path.join(work, "svc.log"), "w")
        procs.append(subprocess.Popen([exe, "--listen", f"127.0.0.1:{PORT}", "--breach-upstream", "",
                                       "--billing-config", os.path.join(work, "billing-config.json")],
                                      stdout=svc_log, stderr=svc_log))
        up = wait_for(lambda: "billing: on" in open(os.path.join(work, "svc.log")).read(), 30)
        if not check("2 service started with billing on", up):
            return
        time.sleep(3)  # let `stripe listen` connect before the first event

        secret = secrets.token_hex(32)
        h = claim_hash(secret)
        st, v = svc("/v1/billing/checkout", {"plan": PLAN, "claim_hash": h})
        url = (v or {}).get("url", "") if isinstance(v, dict) else ""
        if not check("3 checkout returns a Stripe Checkout URL", st == 200 and url.startswith("https://checkout.stripe.com/"), f"{st}"):
            return
        st, _ = svc("/v1/billing/token", {"claim_secret": secret})
        check("4 no token before payment", st == 404, f"{st}")

        pay(url)
        check("5 Checkout paid with the test card in a headless browser", True)
        got = wait_for(lambda: (lambda r: r if r[0] == 200 else None)(svc("/v1/billing/token", {"claim_secret": secret})))
        st, tok = got if got else svc("/v1/billing/token", {"claim_secret": secret})
        tok_text = json.dumps(tok)
        check("6 token issued after the webhooks", st == 200 and PLAN in tok_text, f"{st}")
        saved = open(cfg["state_file"]).read() if os.path.exists(cfg["state_file"]) else ""
        check("6 saved state holds no claim secret and no email",
              saved and secret not in saved and "sandbox-e2e@example.com" not in saved and h in saved)

        st, v = svc("/v1/billing/portal", {"claim_secret": secret})
        purl = v.get("url", "") if isinstance(v, dict) else ""
        if st != 200:
            # a new sandbox has no Customer Portal configuration until one is saved
            stripe(key, "POST", "/v1/billing_portal/configurations",
                   {"features[subscription_cancel][enabled]": "true", "features[payment_method_update][enabled]": "true",
                    "business_profile[headline]": "Sentinel sandbox"})
            st, v = svc("/v1/billing/portal", {"claim_secret": secret})
            purl = v.get("url", "") if isinstance(v, dict) else ""
        check("7 Customer Portal link", st == 200 and purl.startswith("https://billing.stripe.com/"), f"{st}")

        subs = json.loads(saved)["claims"][h]["subscription"] if saved else None
        if subs:
            stripe(key, "DELETE", f"/v1/subscriptions/{subs}")
            st = wait_for(lambda: (lambda r: r[0] if r[0] == 402 else None)(svc("/v1/billing/token", {"claim_secret": secret})))
            check("8 cancelled through the API, then the token request answers 402", st == 402, f"{st}")
        else:
            check("8 cancelled through the API, then the token request answers 402", False, "no subscription id saved")
    finally:
        for p in procs:
            p.terminate()
        print(f"logs and state in {work}")
        n_ok = sum(ok for _, ok in results)
        print(f"{n_ok} of {len(results)} checks passed")
        sys.exit(0 if results and n_ok == len(results) else 1)


def raise_missing(name):
    raise SystemExit(f"{name} not found on PATH")


if __name__ == "__main__":
    main()
