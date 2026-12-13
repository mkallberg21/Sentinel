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
    keys = {n: secrets.token_hex(16) for n in ("DESK", "DIALER", "MAIL")}
    sha = lambda k: __import__("hashlib").sha256(k.encode()).hexdigest()  # noqa: E731
    systems = [
        {"name": "enrollment-desk", "key_sha256": sha(keys["DESK"]), "scopes": ["enroll", "unenroll"]},
        {"name": "dialer", "key_sha256": sha(keys["DIALER"]), "scopes": ["contacts"], "per_minute": 100},
        {"name": "mail", "key_sha256": sha(keys["MAIL"]), "scopes": ["pass"]},
    ]
    with open(os.path.join(d, "systems.json"), "w") as f:
        json.dump(systems, f)
    port = free_port()
    base = f"http://127.0.0.1:{port}"
    audit = os.path.join(d, "audit.jsonl")
    p = subprocess.Popen(
        [svc, "--institution", "harbor-financial", "--key-file", os.path.join(d, "key"), "--systems-file", os.path.join(d, "systems.json"),
         "--audit-log", audit, "--audit-key-file", os.path.join(d, "audit.key"), "--listen", f"127.0.0.1:{port}"],
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    try:
        for _ in range(100):
            try:
                urllib.request.urlopen(base + "/healthz", timeout=1)
                break
            except OSError:
                time.sleep(0.1)
        desk, dialer, mail = (Client(base, keys[k]) for k in ("DESK", "DIALER", "MAIL"))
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
        for client, call, code in [(dialer, lambda c: c.enroll("x"), 403), (mail, lambda c: c.contact("x", "call", "1"), 403), (Client(base, "wrong"), lambda c: c.enroll("x"), 401)]:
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
    # Hashes and MACs are random hex and may contain "555"; check the other values only.
    plain = re.sub(r"[0-9a-f]{16,}", "<hex>", text)
    ok("customer-123" not in plain and "555" not in plain and "sentinel://" not in plain, "audit log has no customer, number or link")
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
