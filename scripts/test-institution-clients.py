"""End-to-end test of the institution client libraries against a real beacon service.

  python scripts/test-institution-clients.py path/to/sentinel-beacon-svc

Starts the service with three systems (enrollment desk, dialer, mail), each with its own
key and routes and an audit log; runs the Python client and the JavaScript client (needs
node); then checks the audit log's chain, that it holds no customer reference or number,
and that an edited log is detected.
"""

import json
import os
import re
import secrets
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(ROOT, "clients", "python"))
from sentinel_institution import Client, SentinelError  # noqa: E402


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def main():
    svc = os.path.abspath(sys.argv[1])
    d = tempfile.mkdtemp(prefix="sentinel-inst-")
    keys = {n: secrets.token_hex(16) for n in ("DESK", "DIALER", "MAIL", "AGENT", "FRAUD", "SIEM", "HELPDESK", "FINANCE", "SOC")}
    sha = lambda k: __import__("hashlib").sha256(k.encode()).hexdigest()  # noqa: E731
    systems = [
        {"name": "enrollment-desk", "key_sha256": sha(keys["DESK"]), "scopes": ["enroll", "unenroll"]},
        {"name": "dialer", "key_sha256": sha(keys["DIALER"]), "scopes": ["contacts"], "per_minute": 100},
        {"name": "mail", "key_sha256": sha(keys["MAIL"]), "scopes": ["pass"]},
        {"name": "agent-desktop", "key_sha256": sha(keys["AGENT"]), "scopes": ["safe_code", "member_verify"]},
        {"name": "fraud-desk", "key_sha256": sha(keys["FRAUD"]), "scopes": ["alerts"]},
        {"name": "siem", "key_sha256": sha(keys["SIEM"]), "scopes": ["report"]},
        {"name": "helpdesk", "key_sha256": sha(keys["HELPDESK"]), "scopes": ["helpdesk"]},
        {"name": "finance", "key_sha256": sha(keys["FINANCE"]), "scopes": ["payments"]},
        {"name": "soc", "key_sha256": sha(keys["SOC"]), "scopes": ["risk"]},
    ]
    with open(os.path.join(d, "systems.json"), "w") as f:
        json.dump(systems, f)
    port = free_port()
    base = f"http://127.0.0.1:{port}"
    audit = os.path.join(d, "audit.jsonl")
    p = subprocess.Popen(
        [svc, "--institution", "harbor-financial", "--key-file", os.path.join(d, "key"), "--systems-file", os.path.join(d, "systems.json"),
         "--audit-log", audit, "--audit-key-file", os.path.join(d, "audit.key"),
         "--staff-tenant", "harbor-financial-staff", "--staff-audience", "harbor-financial-staff-service", "--listen", f"127.0.0.1:{port}"],
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    try:
        for _ in range(100):
            try:
                urllib.request.urlopen(base + "/healthz", timeout=1)
                break
            except OSError:
                time.sleep(0.1)
        desk, dialer, mail, agent, fraud = (Client(base, keys[k]) for k in ("DESK", "DIALER", "MAIL", "AGENT", "FRAUD"))
        checks = 0

        def ok(cond, what):
            nonlocal checks
            if not cond:
                sys.exit(f"FAIL: {what}")
            checks += 1

        link = desk.enroll("customer-123")
        ok(link.startswith("sentinel://enroll?"), "enroll returns a link")
        ok(dialer.contact("customer-123", "call", "+1 800 555 0142") is True, "contact recorded")
        ok(dialer.contact("not-enrolled", "sms", "+1 800 555 0142") is False, "unknown customer not recorded")
        beacon = json.loads(urllib.request.urlopen(base + "/v1/beacon").read())
        ok(len(beacon["body"]["fingerprints"]) >= 1, "beacon carries the contact")
        hdr = mail.pass_header("email", customer_ref="customer-123")
        ok(json.loads(hdr)["body"]["institution"] == "harbor-financial", "mail gets a pass")
        sc = agent.safe_code("customer-123")
        ok(re.fullmatch(r"[0-9]{6}", sc["code"]) and sc["valid_until"] > time.time(), "agent gets a safe code")
        v = agent.verify_member("customer-123")
        ok(v["status"] == "not-verified" and v["reason"] == "no-device" and "code" not in v, "caller verification without a device key")
        ok(agent.member_verify_status(v["id"])["reason"] == "no-device", "agent reads the result")
        helpdesk, finance, soc = (Client(base, keys[k]) for k in ("HELPDESK", "FINANCE", "SOC"))
        hv = helpdesk.verify_caller("00u1pat")
        ok(hv["status"] == "not-verified" and hv["reason"] == "no-enrolled-device" and "code" not in hv, "help desk check without an enrolled phone")
        ok(helpdesk.staff_check_status(hv["id"])["reason"] == "no-enrolled-device", "help desk reads the result")
        ic = helpdesk.it_code("00u1pat")
        ok(re.fullmatch(r"[0-9]{8}", ic["code"]) and ic["expires_at"] > time.time(), "help desk issues an enrollment code")
        ok(soc.staff_risk("00u1pat")["claim"] == "no-claim" and "level" not in soc.staff_risk("00u1pat"), "no claim is not no risk")
        page = urllib.request.urlopen(base + "/v1/staff/console")
        ok("script-src 'self'" in page.headers["content-security-policy"] and b"/v1/staff/console.js" in page.read(), "help desk page served with its policy")
        for client, call, code in [(finance, lambda c: c.payment_case("WIRE-1"), 404), (agent, lambda c: c.verify_caller("00u1pat"), 403), (soc, lambda c: c.it_code("00u1pat"), 403), (finance, lambda c: c.staff_risk("00u1pat"), 403), (helpdesk, lambda c: c.revoke_device("ab" * 32), 404)]:
            try:
                call(client)
                ok(False, f"expected {code}")
            except SentinelError as e:
                ok(e.status == code, f"status {e.status} != {code}")
        alerts, last = fraud.alerts()
        ok(alerts == [] and last is None, "fraud desk reads an empty alert feed")
        siem = Client(base, keys["SIEM"])
        rep = siem.report(days=7)
        ok(rep["institution"] == "harbor-financial" and len(rep["days"]) == 7, "SIEM reads seven completed days")
        cef = siem.report(days=1, fmt="cef")
        ok(cef.startswith("CEF:0|Project ROBZ|") and "customer-123" not in cef, "CEF export without member references")
        for client, call, code in [(dialer, lambda c: c.alerts(), 403), (dialer, lambda c: c.report(), 403), (dialer, lambda c: c.safe_code("customer-123"), 403), (dialer, lambda c: c.verify_member("customer-123"), 403), (agent, lambda c: c.verify_member("not-enrolled"), 404), (agent, lambda c: c.safe_code("not-enrolled"), 404), (dialer, lambda c: c.enroll("x"), 403), (mail, lambda c: c.contact("x", "call", "1"), 403), (Client(base, "wrong"), lambda c: c.enroll("x"), 401)]:
            try:
                call(client)
                ok(False, f"expected {code}")
            except SentinelError as e:
                ok(e.status == code, f"status {e.status} != {code}")
        env = dict(os.environ, SENTINEL_SERVICE=base, **{k + "_KEY": v for k, v in keys.items()})
        r = subprocess.run(["node", os.path.join(ROOT, "clients", "js", "test.mjs")], env=env, capture_output=True, text=True)
        print(r.stdout.strip() or r.stderr.strip())
        ok(r.returncode == 0, "javascript client")
        ok(desk.unenroll("customer-123") is True, "unenroll")
    finally:
        p.terminate()
        p.wait()
    v = subprocess.run([svc, "--verify-audit", audit], capture_output=True, text=True)
    print(v.stdout.strip())
    ok(v.returncode == 0, "audit chain intact")
    text = open(audit).read()
    # Structural check: walk every JSON value; integers (timestamps, sequence numbers) are
    # skipped, and the number is matched by its own digits in any formatting, so random hex
    # or a timestamp containing "555" cannot fail the run (finding F-10).
    def strings(v):
        if isinstance(v, str):
            yield v
        elif isinstance(v, dict):
            for k, x in v.items():
                yield k
                yield from strings(x)
        elif isinstance(v, list):
            for x in v:
                yield from strings(x)
    vals = [s for line in text.splitlines() if line.strip() for s in strings(json.loads(line))]
    plain = [s for s in vals if not re.fullmatch(r"[0-9a-fA-F]{16,}", s)]
    leaks = [s for s in plain if "customer-123" in s or "sentinel://" in s
             or "8005550142" in re.sub(r"\D", "", s) or "5550142" in re.sub(r"\D", "", s)]
    ok(vals and not leaks, f"audit log has no customer, number or link ({len(vals)} values checked)")
    lines = text.splitlines()
    lines[1] = lines[1].replace('"status":200', '"status":500')
    with open(audit, "w") as f:
        f.write("\n".join(lines) + "\n")
    v = subprocess.run([svc, "--verify-audit", audit], capture_output=True, text=True)
    print(v.stderr.strip())
    ok(v.returncode == 1, "edited audit log detected")
    print(f"institution clients: {checks} checks passed ({len(lines)} audit entries)")


if __name__ == "__main__":
    main()
