"""Search a phone's network capture for planted message content, numbers and contacts.

Usage: python scripts/analyze-capture.py <outdir>
Reads <outdir>/capture.pcap (emulator -tcpdump, Ethernet frames), planted.json, uid.json, proc-net.log and run.log
from scripts/network-capture-android.py, and writes <outdir>/report.txt. Exit code 0 only if no planted value
left the phone, apart from the values phase B allows (a site the person chose to check), and only in phase B.

What it checks, on everything the phone sent (source 10.0.2.15), whichever app sent it:
  - every planted string, case-insensitive, as is, URL-encoded, and in UTF-16;
  - every planted number as its last 7 and all 10 digits, with no separators and with the common separators;
  - DNS questions for planted domains.
It also ties each connection to the app that owned it (uid from /proc/net) and lists every remote Sentinel talked to.
Plain HTTP to the local test service is readable in full; encrypted traffic from other apps (Google services)
cannot be read, which is why the owner of each connection is reported.
"""
import ipaddress
import json
import os
import re
import struct
import sys
import urllib.parse
from collections import defaultdict

out = sys.argv[1]
planted = json.load(open(os.path.join(out, "planted.json"), encoding="utf-8"))
uid = json.load(open(os.path.join(out, "uid.json")))["uid"]
PHONE = "10.0.2.15"

# ---- phase times from the run log
phase = {}
for line in open(os.path.join(out, "run.log"), encoding="utf-8"):
    m = re.match(r"(\S+) PHASE ([AB]) (start|end)", line)
    if m:
        import datetime
        t = datetime.datetime.strptime(m.group(1), "%Y-%m-%dT%H:%M:%S").timestamp()
        phase[(m.group(2), m.group(3))] = t


def phase_of(ts):
    if ("B", "start") in phase and ts >= phase[("B", "start")] - 1:
        return "B"
    if ("A", "start") in phase and ts >= phase[("A", "start")] - 1:
        return "A"
    return "setup"


# ---- packets
data = open(os.path.join(out, "capture.pcap"), "rb").read()
magic = data[:4]
endian = "<" if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1") else ">"
nano = magic in (b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d")
linktype = struct.unpack(endian + "I", data[20:24])[0]
off = 24
flows = defaultdict(lambda: {"bytes_out": bytearray(), "bytes_in": 0, "first": None, "phases": set()})
dns = []
npk = 0
while off + 16 <= len(data):
    ts_s, ts_f, incl, _ = struct.unpack(endian + "IIII", data[off:off + 16])
    ts = ts_s + ts_f / (1e9 if nano else 1e6)
    pkt = data[off + 16: off + 16 + incl]
    off += 16 + incl
    npk += 1
    if linktype == 1:
        if len(pkt) < 14 or struct.unpack("!H", pkt[12:14])[0] != 0x0800:
            continue
        ip = pkt[14:]
    elif linktype in (101, 228):
        ip = pkt
    else:
        sys.exit(f"link type {linktype} not handled")
    if len(ip) < 20 or ip[0] >> 4 != 4:
        continue
    ihl = (ip[0] & 15) * 4
    proto = ip[9]
    src, dst = str(ipaddress.IPv4Address(ip[12:16])), str(ipaddress.IPv4Address(ip[16:20]))
    seg = ip[ihl:struct.unpack("!H", ip[2:4])[0]]
    if proto == 6 and len(seg) >= 20:
        sp, dp = struct.unpack("!HH", seg[:4])
        payload = seg[(seg[12] >> 4) * 4:]
        kind = "tcp"
    elif proto == 17 and len(seg) >= 8:
        sp, dp = struct.unpack("!HH", seg[:4])
        payload = seg[8:]
        kind = "udp"
        if dp == 53 and src == PHONE:
            q, i = [], 12
            while i < len(payload) and payload[i]:
                n = payload[i]
                q.append(payload[i + 1:i + 1 + n].decode("ascii", "replace"))
                i += n + 1
            dns.append((ts, ".".join(q)))
    else:
        continue
    if src == PHONE:
        f = flows[(kind, sp, dst, dp)]
        f["bytes_out"] += payload
    elif dst == PHONE:
        f = flows[(kind, dp, src, sp)]
        f["bytes_in"] += len(payload)
    else:
        continue
    f["first"] = f["first"] or ts
    f["phases"].add(phase_of(ts))

# ---- owners: local port -> uid, from /proc/net snapshots
owner = {}
by_remote = defaultdict(set)


def hexaddr(h):
    a, p = h.rsplit(":", 1)
    if len(a) == 8:
        ip = str(ipaddress.IPv4Address(bytes.fromhex(a)[::-1]))
    else:
        b = bytes.fromhex(a)
        raw = b"".join(b[i:i + 4][::-1] for i in range(0, 16, 4))
        v6 = ipaddress.IPv6Address(raw)
        ip = str(v6.ipv4_mapped) if v6.ipv4_mapped else str(v6)
    return ip, int(p, 16)


for line in open(os.path.join(out, "proc-net.log"), encoding="utf-8", errors="replace"):
    parts = line.split()
    if len(parts) > 8 and ":" in parts[1] and parts[0].endswith(":"):
        try:
            lport = int(parts[1].rsplit(":", 1)[1], 16)
            rip, rport = hexaddr(parts[2])
            u = int(parts[7])
            owner.setdefault(lport, u)
            if rport:
                by_remote[(rip, rport)].add(u)
        except ValueError:
            pass


def owner_of(lport, rip, rport):
    rem = by_remote.get((rip, rport)) or by_remote.get(("10.0.2.2" if rip == "10.0.2.2" else rip, rport))
    if rem and len(rem) == 1:
        return next(iter(rem))
    return owner.get(lport)

# ---- needles
needles = []


def add(label, s):
    for v in {s, s.lower()}:
        needles.append((label, v.encode()))
        needles.append((label + " (URL-encoded)", urllib.parse.quote(v).encode()))
        needles.append((label + " (UTF-16)", v.encode("utf-16-le")))


def add_number(label, n):
    d = re.sub(r"\D", "", n)[-10:]
    for v in {d, d[-7:], f"{d[:3]}-{d[3:6]}-{d[6:]}", f"{d[3:6]}-{d[6:]}", f"({d[:3]}) {d[3:6]}-{d[6:]}", f"+1{d}", f"{d[:3]} {d[3:6]} {d[6:]}"}:
        needles.append((label, v.encode()))
        needles.append((label + " (URL-encoded)", urllib.parse.quote(v).encode()))


A = planted["phase_a"]
for i, m in enumerate(A["texts"]):
    add_number(f"phase A text {i + 1} sender", m["from"])
    for w in re.findall(r"[A-Za-z0-9][A-Za-z0-9.\-]{5,}", m["body"]):
        if re.fullmatch(r"[\d\-]+", w):
            add_number(f"phase A text {i + 1} number in body", w)
        elif w.lower() not in ("financial", "unusual", "activity", "account", "statement", "package"):
            add(f"phase A text {i + 1} body word '{w}'", w)
    add(f"phase A text {i + 1} full body", m["body"])
for n in A["calls"]:
    add_number(f"phase A caller {n}", n)
add("phase A contact name", A["contact"]["name"])
add("phase A contact surname", A["contact"]["name"].split()[-1])
add_number("phase A contact number", A["contact"]["number"])
B = planted["phase_b"]
allowed_b = set(B["may_leave"])
for w in re.findall(r"[A-Za-z0-9][A-Za-z0-9.\-]{5,}", B["checked_message"]):
    if w not in allowed_b:
        add(f"phase B message word '{w}'", w)
add("phase B full message", B["checked_message"])
add("phase B link path", "PLANT05PATH")
for d in allowed_b:
    add(f"phase B checked site '{d}' (allowed in phase B)", d)

# Harbor's published number is in the registry the phone downloads, never in what it sends.
control_t = None
for line in open(os.path.join(out, "run.log"), encoding="utf-8"):
    if "CONTROL leak sent" in line:
        import datetime
        control_t = datetime.datetime.strptime(line.split()[0], "%Y-%m-%dT%H:%M:%S").timestamp() - 5
lines = []
bad = 0
control = []
sentinel_remotes = defaultdict(lambda: [0, 0, set()])
for key, f in sorted(flows.items(), key=lambda kv: kv[1]["first"] or 0):
    kind, lport, rip, rport = key
    u = owner_of(lport, rip, rport)
    who = "Sentinel" if u == uid else (f"uid {u}" if u is not None else "unknown owner")
    if u == uid:
        r = sentinel_remotes[f"{rip}:{rport}/{kind}"]
        r[0] += len(f["bytes_out"])
        r[1] += f["bytes_in"]
        r[2] |= f["phases"]
    low = bytes(f["bytes_out"]).lower()
    for label, n in needles:
        if n.lower() in low:
            if u in (0, 2000) and control_t is not None and (f["first"] or 0) >= control_t:
                control.append(label)
                continue
            ok = "(allowed in phase B)" in label and f["phases"] <= {"B"} and who == "Sentinel"
            idx = low.index(n.lower())
            ctx = bytes(f["bytes_out"][max(0, idx - 60): idx + len(n) + 20]).decode("latin-1").replace("\r", " ").replace("\n", " | ")
            lines.append(f"{'ALLOWED' if ok else 'FOUND'}: {label} in {kind} to {rip}:{rport} from {who}, phases {sorted(f['phases'])}: ...{ctx}...")
            bad += 0 if ok else 1
for ts, q in dns:
    for label, n in needles:
        if n.decode("latin-1").lower() in q.lower() and "UTF-16" not in label:
            ok = "(allowed in phase B)" in label and phase_of(ts) == "B"
            lines.append(f"{'ALLOWED' if ok else 'FOUND'}: DNS question {q} ({label}), phase {phase_of(ts)}")
            bad += 0 if ok else 1

total_out = sum(len(f["bytes_out"]) for f in flows.values())

# ---- the recording proxy in front of the service: every byte any device sent it
proxy_lines = []
ppath = os.path.join(out, "proxy.log")
proxy_reqs = []
if os.path.exists(ppath):
    conns = defaultdict(lambda: {"up": bytearray(), "t": None})
    for l in open(ppath, encoding="utf-8"):
        r = json.loads(l)
        if r["dir"] == "up":
            c = conns[r["conn"]]
            c["up"] += r["data"].encode("latin-1")
            c["t"] = c["t"] or r["t"]
    for n, c in sorted(conns.items()):
        is_control = control_t is not None and c["t"] >= control_t
        ph = phase_of(c["t"])
        body = bytes(c["up"])
        for m in re.finditer(rb"(GET|POST|PUT|DELETE) (\S+) HTTP/1\.[01]", body):
            proxy_reqs.append(f"  conn {n} phase {ph}{' CONTROL' if is_control else ''}: {m.group(1).decode()} {m.group(2).decode('latin-1')} ({len(body)} bytes sent)")
        low = body.lower()
        for label, nd in needles:
            if nd.lower() in low:
                if is_control:
                    control.append(label + " (at the service)")
                    continue
                ok = "(allowed in phase B)" in label and ph == "B"
                idx = low.index(nd.lower())
                ctx = body[max(0, idx - 60): idx + len(nd) + 20].decode("latin-1").replace("\r", " ").replace("\n", " | ")
                lines.append(f"{'ALLOWED' if ok else 'FOUND'}: {label} at the service (recording proxy), conn {n}, phase {ph}: ...{ctx}...")
                bad += 0 if ok else 1
rep = [
    f"packets: {npk}; flows from the phone: {len(flows)}; bytes sent by the phone: {total_out}",
    f"phase A {phase.get(('A','start'))}..{phase.get(('A','end'))}, phase B {phase.get(('B','start'))}..{phase.get(('B','end'))} (unix seconds)",
    f"needles searched: {len(needles)} (planted texts, numbers, contact, checked message, each in several encodings)",
    f"DNS questions from the phone: {len(dns)}; distinct: {len(set(q for _, q in dns))}",
    "",
    "Remotes Sentinel's uid talked to (bytes sent, bytes received, phases):",
]
for k, (o, i, ph) in sorted(sentinel_remotes.items()):
    rep.append(f"  {k}: sent {o}, received {i}, phases {sorted(ph)}")
if not sentinel_remotes:
    rep.append("  none")
owners_seen = defaultdict(int)
for (kind, lport, rip, rport), f in flows.items():
    u = owner_of(lport, rip, rport)
    owners_seen["Sentinel" if u == uid else (f"uid {u}" if u is not None else "unknown owner")] += len(f["bytes_out"])
rep.append("")
rep.append("Bytes sent by owner: " + ", ".join(f"{k} {v}" for k, v in sorted(owners_seen.items())))
rep.append("")
rep.append("Sentinel's plain-HTTP requests (first line of each):")
for key, f in flows.items():
    if owner_of(key[1], key[2], key[3]) == uid:
        for m in re.finditer(rb"(GET|POST|PUT|DELETE) (\S+) HTTP/1\.[01]", bytes(f["bytes_out"])):
            rep.append(f"  {m.group(1).decode()} {m.group(2).decode('latin-1')}  (phases {sorted(f['phases'])})")
rep.append("")
rep.append("Every request any device sent the service, from the recording proxy:" if proxy_reqs else "Recording proxy: no requests (or no proxy log)")
rep += proxy_reqs
rep.append("")
rep.append("Matches:" if lines else "Matches: none")
rep += ["  " + l for l in lines]
rep.append("")
rep.append("Control (the device shell, not Sentinel, sent a planted value on purpose at the end): " + ("caught: " + "; ".join(sorted(set(control))) if control else "NOT caught"))
if not control:
    bad += 1
rep.append(f"RESULT: {'PASS' if bad == 0 else 'FAIL'}: {bad} planted value(s) found outside what phase B allows")
open(os.path.join(out, "report.txt"), "w", encoding="utf-8").write("\n".join(rep) + "\n")
print("\n".join(rep))
sys.exit(0 if bad == 0 else 1)
