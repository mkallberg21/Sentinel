#!/usr/bin/env python3
"""Operations drills, run with the real binaries on this machine and test data only.

  python scripts/ops/drills.py backup-restore [--bin target/release] [--report out.json]
  python scripts/ops/drills.py incident [--bin target/release] [--report out.json]

backup-restore rehearses:
  1. A test institution's beacon service runs with sealed member state (--state with
     --state-key-file) and an audit log; three test customers enroll and the Sentinel
     service (with its Oblivious HTTP gateway) serves a registry listing the institution.
  2. Backup: the files OPERATIONS.md says to back up are copied (signing key, sealed state,
     state key, audit log and its key, gateway seed), with their SHA-256.
  3. Loss: both services stop and their working folder is deleted.
  4. Restore: the files come back from the backup and both services start. Timed.
  5. Checks after the restore: the institution's public key, the OHTTP key and the audit
     log chain are unchanged; a customer enrolled before the loss, with the enrollment link
     on their device from before, still gets CONFIRMED for the institution's real call and
     NOT CONFIRMED for a spoof, through the oblivious path.
  6. Failure drills: started with the wrong state key, the service refuses to start and
     leaves the sealed file untouched (it never overwrites state it cannot open); started
     with no state backup, earlier customers are unknown (what losing that backup means).
incident rehearses the two institution-side emergencies in docs/OPERATIONS.md and
docs/BREACH-CONTAINMENT.md, with the same set-up:
  A. Institution signing key compromised: the registry operator signs and publishes a new
     serial revoking the key; a device that syncs refuses the institution's beacons (its
     real call is no longer CONFIRMED). Timed from the decision to the release being served.
  B. Kill switch: the institution's emergency key pauses its beacon service; devices stop
     getting CONFIRMED at once (they show that they cannot confirm), contacts recorded while
     paused never reach devices, and there is no way to resume over the network: only a
     restart on the host clears it.
Exit 0 when every check passes. Nothing is written outside a temporary folder.
Needs: cargo build --release -p sentinel-cli -p sentinel-beacon-svc -p sentinel-relay-svc
"""
import argparse
import hashlib
import json
import os
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
INSTITUTION = "drill-bank"
NUMBER = "+1 800 555 0142"
RESULTS = []
EXE = ".exe" if os.name == "nt" else ""


def ok(cond, what, detail=""):
    RESULTS.append({"pass": bool(cond), "check": what, "detail": str(detail)[:300]})
    print(f"  {'ok  ' if cond else 'FAIL'} {what}" + ("" if cond else f": {str(detail)[:200]}"), flush=True)


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def wait_http(url, secs=60, proc=None):
    end = time.time() + secs
    while time.time() < end:
        if proc is not None and proc.poll() is not None:
            return False
        try:
            urllib.request.urlopen(url, timeout=2)
            return True
        except urllib.error.HTTPError:
            return True
        except Exception:
            time.sleep(0.2)
    return False


def api(base, key, path, body):
    r = urllib.request.Request(base + path, data=json.dumps(body).encode(), method="POST",
                               headers={"content-type": "application/json", "authorization": f"Bearer {key}"})
    return json.load(urllib.request.urlopen(r, timeout=10))


def sha(path):
    return hashlib.sha256(open(path, "rb").read()).hexdigest()


def stop_one(procs, i):
    procs[i].kill()
    procs[i].wait()


def incident(ctx, report):
    bank, w, cli, device = ctx["bank"], ctx["w"], ctx["cli"], ctx["device"]
    api(bank, ctx["dialer"], "/v1/contacts", {"customer_ref": "drill-A", "channel": "call", "origin": NUMBER})
    # the Sentinel service caches each institution's beacon for up to 20 s, so a call shows
    # CONFIRMED within that time; the drill measures how long it took
    va, secs = ctx["until"](ctx["links"]["drill-A"], "confirmed")
    report["confirm_seconds"] = secs
    ok(va.get("check", {}).get("result") == "confirmed", f"before the incident, the institution's real call to customer A shows CONFIRMED ({secs} s, within the 20 s beacon cache)", va)

    print("A. institution signing key compromised")
    t0 = time.time()
    key_id = json.loads(ctx["pub"])["id"]
    subprocess.run([cli, "registry", "sign", "--root-key", w("root.key"), "--source", w("registry-source.json"), "--serial", "2", "--days", "7",
                    "--revoke", key_id, "--out", w("registry-next.json")], capture_output=True, text=True, check=True)
    os.replace(w("registry-next.json"), w("registry.json"))
    served = False
    for _ in range(100):
        body = urllib.request.urlopen(ctx["service"] + "/v1/registry", timeout=5).read()
        if key_id.encode() in body and b'"serial":2' in body.replace(b" ", b""):
            served = True
            break
        time.sleep(0.1)
    report["revocation_served_seconds"] = round(time.time() - t0, 2)
    ok(served, f"the revoking release is served {report['revocation_served_seconds']} s after it was signed")
    vr = device(ctx["links"]["drill-A"])
    res = vr.get("check", {}).get("result")
    ok(res != "confirmed", f"a device that syncs no longer confirms the institution's call (result: {res})", vr)
    ok("revoked" in json.dumps(vr).lower(), "and says why: the institution's key is revoked", json.dumps(vr)[:300])
    # put the institution back for drill B (a test environment only: a real revocation is never undone)
    subprocess.run([cli, "registry", "sign", "--root-key", w("root.key"), "--source", w("registry-source.json"), "--serial", "3", "--days", "7",
                    "--out", w("registry-next.json")], capture_output=True, text=True, check=True)
    os.replace(w("registry-next.json"), w("registry.json"))
    time.sleep(1)

    print("B. kill switch")
    api(bank, ctx["dialer"], "/v1/contacts", {"customer_ref": "drill-A", "channel": "call", "origin": NUMBER})
    vb, secs = ctx["until"](ctx["links"]["drill-A"], "confirmed")
    ok(vb.get("check", {}).get("result") == "confirmed", f"after the restore release, customer A is CONFIRMED again ({secs} s)", vb)
    t0 = time.time()
    r = api(bank, ctx["emergency"], "/v1/pause", {})
    ok(r.get("paused") is True, "the security desk's key pauses the beacon service")
    api(bank, ctx["dialer"], "/v1/contacts", {"customer_ref": "drill-B", "channel": "call", "origin": NUMBER})
    # Devices get the beacon through the Sentinel service, which caches it for up to 20 s, so
    # a pause at the institution reaches devices within that time (an emergency stop notice
    # held by Sentinel is served at once instead, docs/BREACH-CONTAINMENT.md). Measure it.
    # "not confirmed" here means anything but CONFIRMED: NOT CONFIRMED, or cannot confirm
    # because the paused service publishes no beacon
    vp, _ = ctx["until"](ctx["links"]["drill-A"], "not confirmed", secs=40)
    report["pause_effect_seconds"] = round(time.time() - t0, 1)
    res = vp.get("check", {}).get("result") or vp.get("error", "")[:60]
    ok(vp.get("check", {}).get("result") != "confirmed" and report["pause_effect_seconds"] <= 25,
       f"while paused, no device shows CONFIRMED once the 20 s beacon cache turns over (result: {res}, {report['pause_effect_seconds']} s after the pause)", vp)
    ok(device(ctx["links"]["drill-B"]).get("check", {}).get("result") != "confirmed", "a contact recorded while paused does not confirm either")
    resumed = []
    for path in ("/v1/resume", "/v1/unpause", "/v1/pause?resume=1"):
        try:
            resumed.append((path, api(bank, ctx["emergency"], path, {"paused": False})))
        except urllib.error.HTTPError as e:
            resumed.append((path, e.code))
    still = device(ctx["links"]["drill-A"]).get("check", {}).get("result") != "confirmed"
    ok(still, "no request over the network resumes it", resumed)
    ctx["stop_bank"]()
    p = ctx["start_bank"]()
    ok(wait_http(bank + "/healthz", proc=p), "a restart on the host clears the pause")
    api(bank, ctx["dialer"], "/v1/contacts", {"customer_ref": "drill-A", "channel": "call", "origin": NUMBER})
    vn, secs = ctx["until"](ctx["links"]["drill-A"], "confirmed")
    ok(vn.get("check", {}).get("result") == "confirmed", f"and the next real call is CONFIRMED again ({secs} s, the paused beacon ages out of the 20 s cache)", vn)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("drill", choices=["backup-restore", "incident"])
    ap.add_argument("--bin", default=os.path.join(ROOT, "target", "release"))
    ap.add_argument("--report")
    a = ap.parse_args()
    beacon_svc = os.path.join(a.bin, "sentinel-beacon-svc" + EXE)
    relay_svc = os.path.join(a.bin, "sentinel-relay-svc" + EXE)
    oblivious = os.path.join(a.bin, "sentinel-oblivious-relay" + EXE)
    cli = os.path.join(a.bin, "sentinel" + EXE)
    top = tempfile.mkdtemp(prefix="sentinel-drill-")
    work, backup = os.path.join(top, "host"), os.path.join(top, "backup")
    os.makedirs(work)
    w = lambda n: os.path.join(work, n)  # noqa: E731
    procs = []
    desk, dialer, emergency = secrets.token_hex(32), secrets.token_hex(32), secrets.token_hex(32)
    bp, sp, op = free_port(), free_port(), free_port()
    bank, service, relay = f"http://127.0.0.1:{bp}", f"http://127.0.0.1:{sp}", f"http://127.0.0.1:{op}"

    def start_bank(state_key="state.key"):
        p = subprocess.Popen([beacon_svc, "--institution", INSTITUTION, "--key-file", w("institution.key"),
                              "--systems-file", w("systems.json"), "--audit-log", w("audit.log"), "--audit-key-file", w("audit.key"),
                              "--state", w("state.json"), "--state-key-file", w(state_key), "--listen", f"127.0.0.1:{bp}"],
                             stdout=open(w("beacon-svc.log"), "a"), stderr=subprocess.STDOUT)
        procs.append(p)
        return p

    def start_service():
        procs.append(subprocess.Popen(
            [relay_svc, "--listen", f"127.0.0.1:{sp}", "--registry-file", w("registry.json"), "--beacon-sources", w("beacon-sources.json"),
             "--ohttp-seed-file", w("gateway.seed"), "--relay-secret-file", w("relay.secret")],
            stdout=open(w("service.log"), "a"), stderr=subprocess.STDOUT))
        procs.append(subprocess.Popen([oblivious, "--listen", f"127.0.0.1:{op}", "--gateway", service, "--secret-file", w("relay.secret")],
                                      stdout=open(w("oblivious.log"), "a"), stderr=subprocess.STDOUT))
        return wait_http(service + "/v1/registry") and wait_http(relay + "/ohttp-keys")

    def stop_all():
        for p in procs:
            p.kill()
        for p in procs:
            p.wait()
        procs.clear()

    def device(link, number=NUMBER):
        r = subprocess.run([cli, "verify-call", "--root", w("root.key.pub.json"), "--registry", w("registry.json"), "--enroll", link,
                            "--service", service, "--oblivious", relay, "--number", number], capture_output=True, text=True)
        return json.loads(r.stdout) if r.returncode == 0 else {"error": r.stderr.strip()}

    def until(link, want, secs=30):
        t0 = time.time()
        while True:
            v = device(link)
            got = v.get("check", {}).get("result")
            if (got == want if want != "not confirmed" else got != "confirmed") or time.time() - t0 > secs:
                return v, round(time.time() - t0, 1)
            time.sleep(2)

    report = {}
    try:
        print("1. running service with three enrolled test customers")
        json.dump([{"name": "desk", "key_sha256": hashlib.sha256(desk.encode()).hexdigest(), "scopes": ["enroll", "unenroll"], "per_minute": 600},
                   {"name": "dialer", "key_sha256": hashlib.sha256(dialer.encode()).hexdigest(), "scopes": ["contacts"], "per_minute": 600},
                   {"name": "security-desk", "key_sha256": hashlib.sha256(emergency.encode()).hexdigest(), "scopes": ["emergency"], "per_minute": 10}],
                  open(w("systems.json"), "w"))
        p = start_bank()
        ok(wait_http(bank + "/healthz", proc=p), "beacon service starts with sealed state")
        pub = next(l.split(": ", 1)[1] for l in open(w("beacon-svc.log")) if l.startswith("public key"))
        links = {ref: api(bank, desk, "/v1/enroll", {"customer_ref": ref})["enrollment_uri"] for ref in ("drill-A", "drill-B", "drill-C")}
        json.dump({"institutions": [{"id": INSTITUTION, "name": "Drill Bank", "aliases": [], "kind": "bank", "numbers": [NUMBER],
                                     "short_codes": [], "domains": ["drill-bank.example"],
                                     "safe_route": {"phone": NUMBER, "url": "https://drill-bank.example/contact"},
                                     "keys": [json.loads(pub)], "beacon_url": f"{bank}/v1/beacon"}]}, open(w("registry-source.json"), "w"))
        run = lambda *c: subprocess.run(c, capture_output=True, text=True, check=True)  # noqa: E731
        run(cli, "registry", "keygen", "--out", w("root.key"))
        run(cli, "registry", "sign", "--root-key", w("root.key"), "--source", w("registry-source.json"), "--serial", "1", "--days", "7", "--out", w("registry.json"))
        json.dump({INSTITUTION: f"{bank}/v1/beacon"}, open(w("beacon-sources.json"), "w"))
        open(w("relay.secret"), "w").write(secrets.token_hex(32))
        ok(start_service(), "Sentinel service and oblivious relay start")
        keys_before = urllib.request.urlopen(service + "/ohttp-keys").read()
        before = device(links["drill-A"])
        ok(before.get("check", {}).get("result") == "not-confirmed", "before any call, customer A's device says NOT CONFIRMED", before)
        time.sleep(1.5)  # the sealed state is written on every change; give the service a moment
        if a.drill == "incident":
            incident(ctx=dict(bank=bank, service=service, dialer=dialer, emergency=emergency, links=links, w=w, cli=cli, pub=pub,
                              device=device, until=until, start_bank=start_bank, stop_bank=lambda: stop_one(procs, 0)), report=report)
            return

        print("2. backup")
        os.makedirs(backup)
        files = ["institution.key", "state.json", "state.key", "audit.log", "audit.key", "gateway.seed",
                 "systems.json", "registry.json", "beacon-sources.json", "relay.secret", "root.key.pub.json"]
        missing = [f for f in files if not os.path.exists(w(f))]
        ok(not missing, "every file the operations guide names exists to back up", missing)
        hashes = {}
        for f in files:
            if os.path.exists(w(f)):
                shutil.copy2(w(f), os.path.join(backup, f))
                hashes[f] = sha(w(f))
        state_plain = open(w("state.json"), "rb").read()
        ok(b"drill-A" not in state_plain and b"sentinel://" not in state_plain, "the state file on disk is sealed: no customer reference or link in it")

        print("3. loss: services stop, working folder deleted")
        stop_all()
        shutil.rmtree(work)
        os.makedirs(work)

        print("4. restore")
        t0 = time.time()
        for f in files:
            if os.path.exists(os.path.join(backup, f)):
                shutil.copy2(os.path.join(backup, f), w(f))
        p = start_bank()
        up = wait_http(bank + "/healthz", proc=p) and start_service()
        rto = round(time.time() - t0, 2)
        report["restore_seconds"] = rto
        ok(up, f"both services are back {rto} s after the restore began (copy and start, on this PC)")

        print("5. checks after the restore")
        pub_after = [l.split(": ", 1)[1] for l in open(w("beacon-svc.log")) if l.startswith("public key")][-1]
        ok(pub_after == pub, "the institution's public key is unchanged, so the registry needs no update")
        ok(urllib.request.urlopen(service + "/ohttp-keys").read() == keys_before, "the OHTTP key is unchanged, so apps need not fetch a new one")
        r = subprocess.run([beacon_svc, "--verify-audit", w("audit.log")], capture_output=True, text=True)
        ok(r.returncode == 0, "the audit log chain is intact: " + r.stdout.strip(), r.stderr)
        rec = api(bank, dialer, "/v1/contacts", {"customer_ref": "drill-A", "channel": "call", "origin": NUMBER})
        ok(rec.get("recorded") is True, "a customer enrolled before the loss is still known (contact recorded)")
        va = device(links["drill-A"])
        vb = device(links["drill-B"])
        ok(va.get("check", {}).get("result") == "confirmed", "customer A's device, with its link from before the loss, shows CONFIRMED", va)
        ok(vb.get("check", {}).get("result") == "not-confirmed", "customer B (not called) shows NOT CONFIRMED for the same number", vb)
        ok(va.get("through_oblivious_relay") is True, "the check went through the oblivious relay")
        stop_all()

        print("6. failure drills")
        state_hash = sha(w("state.json"))
        open(w("wrong.key"), "w").write(secrets.token_hex(32))
        p = start_bank("wrong.key")
        started = wait_http(bank + "/healthz", secs=20, proc=p)
        ok(not started and p.poll() is not None, "with the wrong state key the service refuses to start", "it started" if started else "")
        stop_all()
        ok(sha(w("state.json")) == state_hash, "and the sealed state file is left exactly as it was")
        os.remove(w("state.json"))
        p = start_bank()
        ok(wait_http(bank + "/healthz", proc=p), "with no state backup the service starts empty")
        rec = api(bank, dialer, "/v1/contacts", {"customer_ref": "drill-A", "channel": "call", "origin": NUMBER})
        ok(rec.get("recorded") is False, "and earlier customers are unknown: they would have to enroll again")
    except Exception as e:  # a crash is a failed drill, never a pass
        ok(False, "the drill ran to the end", repr(e))
    finally:
        stop_all()
        shutil.rmtree(top, ignore_errors=True)
        failed = [r for r in RESULTS if not r["pass"]]
        print(f"\n{len(RESULTS) - len(failed)} of {len(RESULTS)} checks passed")
        if a.report:
            json.dump({"drill": a.drill, "results": RESULTS, **report}, open(a.report, "w", encoding="utf-8", newline="\n"), indent=1)
        # exit here: the incident drill returns early from the try block, which used to skip a
        # sys.exit placed after it and report 0 with failed checks
        sys.exit(1 if failed or not RESULTS else 0)


if __name__ == "__main__":
    main()
