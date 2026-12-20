#!/usr/bin/env python3
"""Pilot test environment: a complete Sentinel contact-beacon setup on one machine, for an
institution's security review and as a rehearsal of the milestone 3 sign-off.

  python scripts/pilot-test-env.py [--bin target/release] [--keep DIR]

Starts, each on its own local port:
  1. a test institution's beacon service (sentinel-beacon-svc), with separate API keys for
     its enrollment desk and its dialer, and an audit log;
  2. a recording proxy in front of it, standing in for the institution's own access log;
  3. the Sentinel service (sentinel-relay-svc) with the Oblivious HTTP gateway, serving a
     registry signed by a fresh root key, and fetching the institution's beacon;
  4. an oblivious relay (sentinel-oblivious-relay), the part a separate company runs.

Then, as the institution and as two customers' devices (`sentinel verify-call`):
  - enrolls customer A and customer B;
  - records that the institution called customer A from its listed number;
  - customer A's device checks that call:            must say CONFIRMED;
  - customer B gets a call from the same number that the institution did not place
    (a spoofed call):                                 must say NOT CONFIRMED;
  - reads the recording proxy: the institution saw one beacon download for both devices,
    from the Sentinel service, carrying nothing that names a device or a customer;
  - checks the audit log's chain and that it holds no customer reference or number.

Exit 0 when every check passes. Nothing is written outside a temporary folder (or --keep).

  python scripts/pilot-test-env.py --serve 8793 --device-host 10.0.2.2

starts the same environment and keeps it running for a phone or emulator instead of running
the checks: ports 8793 to 8796, and GET http://<device-host>:8797/env.json gives the device
the root key, the addresses and the test API keys; PilotInstitutionOnDeviceTest runs the
sign-off checks with them. /seen.json lists the beacon downloads the institution received.
Test use only: a production app has the root key built in, and API keys stay with the
institution.
Needs the release binaries: cargo build --release -p sentinel-cli -p sentinel-beacon-svc -p sentinel-relay-svc
"""

import argparse
import hashlib
import http.server
import json
import os
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
INSTITUTION = "k6-test-bank"
BANK_NUMBER = "+1 800 555 0100"
RESULTS = []


def ok(cond, what, detail=""):
    RESULTS.append((bool(cond), what))
    print(("PASS " if cond else "FAIL ") + what + ("" if cond or not detail else f"\n     {detail}"), flush=True)


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def exe(bin_dir, name):
    p = os.path.join(bin_dir, name + (".exe" if os.name == "nt" else ""))
    if not os.path.exists(p):
        sys.exit(f"missing {p}; build with cargo build --release -p sentinel-cli -p sentinel-beacon-svc -p sentinel-relay-svc")
    return p


def wait_http(url, timeout=30):
    end = time.time() + timeout
    while time.time() < end:
        try:
            with urllib.request.urlopen(url, timeout=2) as r:
                return r.read()
        except Exception:
            time.sleep(0.2)
    raise SystemExit(f"{url} did not come up")


def api(base, key, path, body):
    req = urllib.request.Request(base + path, data=json.dumps(body).encode(), method="POST")
    req.add_header("authorization", "Bearer " + key)
    req.add_header("content-type", "application/json")
    with urllib.request.urlopen(req, timeout=10) as r:
        return json.loads(r.read())


class Recorder(http.server.BaseHTTPRequestHandler):
    """Forwards GETs to the beacon service and records who asked and with which headers."""

    upstream = ""
    seen = []

    def do_GET(self):
        Recorder.seen.append({"client": self.client_address[0], "path": self.path, "headers": dict(self.headers)})
        with urllib.request.urlopen(Recorder.upstream + self.path, timeout=10) as r:
            body = r.read()
        self.send_response(200)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


def serve_for_device(a, w, desk_key, dialer_key, bp, sp, op, cli=None):
    """Publish what a device needs at http://<host>:<serve+4>/env.json and run until killed.

    POST /revoke?after=<seconds> publishes, after that delay, registry release 2 revoking the
    institution's signing key (the service serves the new file from then on). A device test
    asks for it, goes offline, and checks the key is refused once it syncs again.
    POST /restore publishes the next release without the revocation, so later tests in the
    same run see a working institution again (test environments only: a real revocation is
    never taken back)."""
    serial = [1]
    h = a.device_host
    env = {
        "institution": INSTITUTION, "number": BANK_NUMBER,
        "root": json.load(open(w("root.key.pub.json"))),
        "bank": f"http://{h}:{bp}", "service": f"http://{h}:{sp}", "oblivious": f"http://{h}:{op}",
        "desk_key": desk_key, "dialer_key": dialer_key,
    }

    class Env(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            body = {"/env.json": env, "/seen.json": Recorder.seen}.get(self.path)
            data = json.dumps(body).encode() if body is not None else b"not found"
            self.send_response(200 if body is not None else 404)
            self.send_header("content-type", "application/json")
            self.send_header("content-length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_POST(self):
            if not self.path.startswith(("/revoke", "/restore")):
                self.send_response(404)
                self.end_headers()
                return
            after = float(self.path.split("after=", 1)[1]) if "after=" in self.path else 0.0
            key_id = json.load(open(w("registry-source.json")))["institutions"][0]["keys"][0]["id"]
            revoke = self.path.startswith("/revoke")
            serial[0] += 1
            n = serial[0]

            def publish():
                time.sleep(after)
                extra = ["--revoke", key_id] if revoke else []
                subprocess.run([cli, "registry", "sign", "--root-key", w("root.key"), "--source", w("registry-source.json"),
                                "--serial", str(n), "--days", "7", *extra, "--out", w("registry-next.json")],
                               capture_output=True, text=True, check=True)
                os.replace(w("registry-next.json"), w("registry.json"))
                print(f"registry release {n} published, {'revoking' if revoke else 'not revoking'} {key_id}", flush=True)

            if revoke:
                threading.Thread(target=publish, daemon=True).start()
            else:
                publish()
            data = json.dumps({"revoking" if revoke else "restored": key_id, "serial": n, "after_seconds": after}).encode()
            self.send_response(200)
            self.send_header("content-type", "application/json")
            self.send_header("content-length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, *x):
            pass

    ep = a.serve + 4
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", ep), Env)
    print(f"device environment at http://{h}:{ep}/env.json", flush=True)
    srv.serve_forever()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--bin", default=os.path.join(ROOT, "target", "release"))
    ap.add_argument("--keep", help="keep the working files in this folder")
    ap.add_argument("--serve", type=int, help="keep the environment running on ports from this one up, for a device")
    ap.add_argument("--device-host", default="10.0.2.2", help="how the device reaches this machine (emulator: 10.0.2.2)")
    a = ap.parse_args()
    ports = iter(range(a.serve, a.serve + 4)) if a.serve else None
    port = (lambda: next(ports)) if ports else free_port  # noqa: E731
    cli, beacon_svc, relay_svc, oblivious = (
        exe(a.bin, n) for n in ("sentinel", "sentinel-beacon-svc", "sentinel-relay-svc", "sentinel-oblivious-relay")
    )
    work = a.keep or tempfile.mkdtemp(prefix="sentinel-pilot-")
    os.makedirs(work, exist_ok=True)
    w = lambda n: os.path.join(work, n)  # noqa: E731
    procs = []
    try:
        # 1. the institution's beacon service, one key per system
        desk_key, dialer_key = secrets.token_hex(32), secrets.token_hex(32)
        systems = [
            {"name": "enrollment-desk", "key_sha256": hashlib.sha256(desk_key.encode()).hexdigest(), "scopes": ["enroll", "unenroll"], "per_minute": 60},
            {"name": "dialer", "key_sha256": hashlib.sha256(dialer_key.encode()).hexdigest(), "scopes": ["contacts"], "per_minute": 600},
        ]
        json.dump(systems, open(w("systems.json"), "w"))
        bp = port()
        out = open(w("beacon-svc.log"), "w")
        procs.append(subprocess.Popen(
            [beacon_svc, "--institution", INSTITUTION, "--key-file", w("institution.key"), "--systems-file", w("systems.json"),
             "--audit-log", w("audit.log"), "--audit-key-file", w("audit.key"), "--listen", f"127.0.0.1:{bp}"],
            stdout=out, stderr=subprocess.STDOUT))
        bank = f"http://127.0.0.1:{bp}"
        wait_http(bank + "/healthz")
        pub = next(l.split(": ", 1)[1] for l in open(w("beacon-svc.log")) if l.startswith("public key"))

        # 2. the recording proxy in front of it
        Recorder.upstream = bank
        rp = port()
        rec = http.server.ThreadingHTTPServer(("127.0.0.1", rp), Recorder)
        threading.Thread(target=rec.serve_forever, daemon=True).start()

        # 3. a registry listing the test institution, signed by a fresh root
        src = {"institutions": [{
            "id": INSTITUTION, "name": "K6 Test Bank", "aliases": [], "kind": "bank",
            "numbers": [BANK_NUMBER], "short_codes": [], "domains": ["k6-test-bank.example"],
            "safe_route": {"phone": BANK_NUMBER, "url": "https://k6-test-bank.example/contact"},
            "keys": [json.loads(pub)], "beacon_url": f"http://127.0.0.1:{rp}/v1/beacon"}]}
        json.dump(src, open(w("registry-source.json"), "w"))
        run = lambda *c: subprocess.run(c, capture_output=True, text=True, check=True)  # noqa: E731
        run(cli, "registry", "keygen", "--out", w("root.key"))
        run(cli, "registry", "sign", "--root-key", w("root.key"), "--source", w("registry-source.json"), "--serial", "1", "--days", "7", "--out", w("registry.json"))
        json.dump({INSTITUTION: f"http://127.0.0.1:{rp}/v1/beacon"}, open(w("beacon-sources.json"), "w"))

        # 4. the Sentinel service with its gateway, and the oblivious relay
        with open(w("relay.secret"), "w") as f:
            f.write(secrets.token_hex(32))
        sp, op = port(), port()
        procs.append(subprocess.Popen(
            [relay_svc, "--listen", f"127.0.0.1:{sp}", "--registry-file", w("registry.json"), "--beacon-sources", w("beacon-sources.json"),
             "--ohttp-seed-file", w("gateway.seed"), "--relay-secret-file", w("relay.secret")],
            stdout=open(w("service.log"), "w"), stderr=subprocess.STDOUT))
        service = f"http://127.0.0.1:{sp}"
        wait_http(service + "/v1/registry")
        procs.append(subprocess.Popen(
            [oblivious, "--listen", f"127.0.0.1:{op}", "--gateway", service, "--secret-file", w("relay.secret")],
            stdout=open(w("oblivious.log"), "w"), stderr=subprocess.STDOUT))
        relay = f"http://127.0.0.1:{op}"
        wait_http(relay + "/ohttp-keys")
        print(f"environment up in {work}\n  institution {bank}  (recorded at 127.0.0.1:{rp})\n  service {service}\n  oblivious relay {relay}\n", flush=True)

        if a.serve:
            serve_for_device(a, w, desk_key, dialer_key, bp, sp, op, cli)
            return

        # the institution enrolls two customers and calls one of them
        link_a = api(bank, desk_key, "/v1/enroll", {"customer_ref": "cust-A-7731"})["enrollment_uri"]
        link_b = api(bank, desk_key, "/v1/enroll", {"customer_ref": "cust-B-2290"})["enrollment_uri"]
        ok(link_a.startswith("sentinel://enroll?v=2&i=" + INSTITUTION) and link_a != link_b, "the institution issues one enrollment link per customer")
        rec_a = api(bank, dialer_key, "/v1/contacts", {"customer_ref": "cust-A-7731", "channel": "call", "origin": BANK_NUMBER})
        ok(rec_a.get("recorded") is True, "the dialer records the call it places to customer A")
        try:
            api(bank, dialer_key, "/v1/enroll", {"customer_ref": "x"})
            ok(False, "the dialer's key cannot enroll customers")
        except urllib.error.HTTPError as e:
            ok(e.code == 403, "the dialer's key cannot enroll customers", f"status {e.code}")

        def device(link):
            r = subprocess.run([cli, "verify-call", "--root", w("root.key.pub.json"), "--registry", w("registry.json"), "--enroll", link,
                                "--service", service, "--oblivious", relay, "--number", BANK_NUMBER], capture_output=True, text=True)
            if r.returncode != 0:
                return {"error": r.stderr.strip()}
            return json.loads(r.stdout)

        va = device(link_a)
        vb = device(link_b)
        ra, rb = va.get("check", {}).get("result"), vb.get("check", {}).get("result")
        ok(ra == "confirmed", "customer A's device: the institution's real call shows CONFIRMED", json.dumps(va)[:300])
        ok(rb == "not-confirmed", "customer B's device: a spoofed call from the same number shows NOT CONFIRMED", json.dumps(vb)[:300])
        ok(va.get("through_oblivious_relay") and vb.get("through_oblivious_relay"), "both devices fetched the beacon through the oblivious relay")
        print(f"     A: {va.get('check', {}).get('headline')}\n     B: {vb.get('check', {}).get('headline')}")

        # what the institution saw
        seen = Recorder.seen
        ok(len(seen) == 1, f"the institution saw {len(seen)} beacon download for two devices' checks (one cached fetch by the service)")
        names = {k.lower() for s in seen for k in s["headers"]}
        device_like = names & {"x-forwarded-for", "forwarded", "x-real-ip", "authorization", "cookie"}
        ok(not device_like, "that download carries no forwarding, address, cookie or authorization header", str(sorted(names)))
        flat = json.dumps(seen)
        ok("cust-" not in flat and "enroll" not in flat, "nothing in it names a customer or an enrollment")

        # the audit log
        r = subprocess.run([beacon_svc, "--verify-audit", w("audit.log")], capture_output=True, text=True)
        ok(r.returncode == 0, "the audit log's chain is intact: " + r.stdout.strip())
        text = open(w("audit.log")).read()
        # the test's real identifiers in every written form; a bare "555" can occur by chance
        # in the log's hexadecimal hashes, so it is not searched for on its own
        digits = "".join(c for c in BANK_NUMBER if c.isdigit())
        forbidden = ["cust-", "A-7731", "B-2290", "sentinel://", BANK_NUMBER, digits, digits[1:], BANK_NUMBER[3:]]
        ok(not any(f in text for f in forbidden), "the audit log holds no customer reference, number or link")

        json.dump({"results": [{"pass": p, "check": c} for p, c in RESULTS], "device_a": va, "device_b": vb,
                   "institution_saw": seen}, open(w("pilot-test-report.json"), "w"), indent=2)
    finally:
        for p in procs:
            p.kill()
        for p in procs:
            p.wait()
        if not a.keep:
            shutil.rmtree(work, ignore_errors=True)
    failed = sum(1 for p, _ in RESULTS if not p)
    print(f"\n{len(RESULTS) - failed} of {len(RESULTS)} checks passed")
    sys.exit(1 if failed or not RESULTS else 0)


if __name__ == "__main__":
    main()
