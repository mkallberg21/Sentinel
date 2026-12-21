#!/usr/bin/env python3
"""Outside monitoring check for a Sentinel deployment: run it from another machine on a
schedule (cron every few minutes), not on the servers and never on members' devices.

  python scripts/ops/monitor.py --service URL --relay URL [--beacon URL ...] [--root ROOT.pub.json]
                                [--sentinel path/to/sentinel] [--registry-days 3] [--tls-days 14]
                                [--webhook URL] [--json]

Checks, each one a line and a pass or fail:
  - every role answers GET /healthz with "ok" (time taken shown);
  - the registry the service serves verifies against the pinned root (with --root and
    --sentinel, using the same verifier the apps use) and does not expire within
    --registry-days; its serial is shown;
  - the oblivious relay hands out exactly the gateway's key (a mismatch means every app
    request through the relay fails);
  - for every institution in the registry with a beacon, the service's copy is fresh: the
    window ends within the last 3 minutes, as devices require;
  - for https addresses, the TLS certificate is valid for at least --tls-days more days.
Exit 1 when any check fails. With --webhook, failures are POSTed as JSON
({"service": ..., "failed": [check names and short reasons]}) for the alerting tool to page
someone; no member data exists at these addresses to be sent.
"""
import argparse
import json
import os
import socket
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.parse
import urllib.request

RESULTS = []


def check(name, cond, detail=""):
    RESULTS.append({"check": name, "pass": bool(cond), "detail": str(detail)[:200]})


def get(url, timeout=10):
    t = time.time()
    with urllib.request.urlopen(url, timeout=timeout) as r:
        return r.status, r.read(), round((time.time() - t) * 1000)


def tls_days(url):
    u = urllib.parse.urlparse(url)
    ctx = ssl.create_default_context()
    with socket.create_connection((u.hostname, u.port or 443), timeout=10) as s:
        with ctx.wrap_socket(s, server_hostname=u.hostname) as t:
            cert = t.getpeercert() or {}
            exp = ssl.cert_time_to_seconds(str(cert["notAfter"]))
    return (exp - time.time()) / 86400


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--service", required=True)
    ap.add_argument("--relay", required=True)
    ap.add_argument("--beacon", action="append", default=[], help="an institution beacon service to health-check")
    ap.add_argument("--root", help="the registry root public key file the apps pin")
    ap.add_argument("--sentinel", help="the sentinel command-line tool, to verify the registry signature")
    ap.add_argument("--registry-days", type=float, default=3)
    ap.add_argument("--tls-days", type=float, default=14)
    ap.add_argument("--webhook")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()
    now = time.time()

    for name, base in [("service", a.service), ("relay", a.relay)] + [(f"beacon {b}", b) for b in a.beacon]:
        try:
            st, body, ms = get(base.rstrip("/") + "/healthz")
            check(f"{name} healthy", st == 200 and body.strip() == b"ok", f"{st} {ms} ms")
        except Exception as e:
            check(f"{name} healthy", False, type(e).__name__)
        if base.startswith("https://"):
            try:
                d = tls_days(base)
                check(f"{name} TLS certificate", d >= a.tls_days, f"{d:.1f} days left")
            except Exception as e:
                check(f"{name} TLS certificate", False, type(e).__name__)

    reg = None
    try:
        st, raw, ms = get(a.service.rstrip("/") + "/v1/registry")
        reg = json.loads(raw)
        body = reg["body"]
        left = (body["expires_at"] - now) / 86400
        check("registry not expiring", left >= a.registry_days, f"serial {body['serial']}, {left:.1f} days left")
        if a.root and a.sentinel:
            with tempfile.NamedTemporaryFile("wb", suffix=".json", delete=False) as f:
                f.write(raw)
            # absolute: Windows does not find a relative program path written with forward slashes
            r = subprocess.run([os.path.abspath(a.sentinel), "registry", "verify", "--root", a.root, f.name], capture_output=True, text=True)
            os.unlink(f.name)
            check("registry signature verifies against the pinned root", r.returncode == 0, (r.stdout or r.stderr).strip())
    except Exception as e:
        check("registry served", False, f"{type(e).__name__}: {e}"[:200])

    try:
        k1, k2 = get(a.relay.rstrip("/") + "/ohttp-keys")[1], get(a.service.rstrip("/") + "/ohttp-keys")[1]
        check("relay hands out the gateway's key", k1 == k2 and len(k1) > 0, f"{len(k1)} and {len(k2)} bytes")
    except Exception as e:
        check("relay hands out the gateway's key", False, type(e).__name__)

    if reg:
        minute = int(now // 60)
        for inst in reg["body"]["institutions"]:
            if not inst.get("beacon_url"):
                continue
            try:
                st, raw, ms = get(a.service.rstrip("/") + f"/v1/beacon/{inst['id']}")
                b = json.loads(raw).get("body", {})
                to = b.get("to_minute")
                check(f"beacon {inst['id']} fresh", st == 200 and to is not None and to + 3 >= minute,
                      f"window ends {minute - to if to is not None else '?'} min ago")
            except Exception as e:
                check(f"beacon {inst['id']} fresh", False, type(e).__name__)

    failed = [r for r in RESULTS if not r["pass"]]
    if a.json:
        print(json.dumps({"checked_at": int(now), "results": RESULTS}, indent=1))
    else:
        for r in RESULTS:
            print(f"{'ok  ' if r['pass'] else 'FAIL'} {r['check']}: {r['detail']}")
    if failed and a.webhook:
        data = json.dumps({"service": a.service, "failed": [f"{r['check']}: {r['detail']}" for r in failed]}).encode()
        try:
            urllib.request.urlopen(urllib.request.Request(a.webhook, data=data, headers={"content-type": "application/json"}), timeout=10)
        except Exception as e:
            print(f"alert not delivered: {type(e).__name__}", file=sys.stderr)
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
