"""Milestone 2 sign-off item: a network capture shows no message content, numbers or contacts leaving the device.

Usage: python scripts/network-capture-android.py <adb> <serial> <apk> <outdir> <relay-url-for-device>

The emulator must have been started with `-tcpdump <outdir>/capture.pcap` and a Sentinel service must answer at
<relay-url-for-device> (10.0.2.2 is the host). This script:
  - installs Sentinel, sets the service address in the app, gives it the text permission and the call screening role,
  - logs which app owns every connection, once a second, from /proc/net (so traffic can be tied to Sentinel's uid),
  - phase A (the phone only receives): plants a contact, sends texts and places calls through the emulator console,
  - phase B (the person asks): checks a pasted message with a link in the app,
  - waits so the app's once-a-minute work runs several times, then pulls the per-app traffic counters.
Every planted value is written to planted.json for scripts/analyze-capture.py.
"""
import json
import re
import subprocess
import sys
import threading
import time
import xml.etree.ElementTree as ET

adb, serial, apk, out, relay = sys.argv[1:6]
PKG = "com.projectrobz.sentinel"
log = open(out + "/run.log", "w", encoding="utf-8")


def note(s):
    line = time.strftime("%Y-%m-%dT%H:%M:%S") + " " + s
    print(line, flush=True)
    log.write(line + "\n")
    log.flush()


def a(*args, check=True):
    r = subprocess.run([adb, "-s", serial, *args], capture_output=True, text=True, encoding="utf-8", errors="replace")
    if check and r.returncode != 0:
        raise RuntimeError(f"adb {' '.join(args)}: {r.stdout}{r.stderr}")
    return r.stdout


def emu(*args):
    return a("emu", *args)


def nodes():
    a("shell", "uiautomator", "dump", "/sdcard/ui.xml")
    xml = a("exec-out", "cat", "/sdcard/ui.xml")
    root = ET.fromstring(xml[xml.index("<"):])
    res = []
    for n in root.iter("node"):
        m = re.match(r"\[(\d+),(\d+)\]\[(\d+),(\d+)\]", n.get("bounds", ""))
        if m:
            x1, y1, x2, y2 = map(int, m.groups())
            res.append((n.get("text", ""), n.get("class", ""), (x1 + x2) // 2, (y1 + y2) // 2))
    return res


def find(pred, tries=16):
    for _ in range(tries):
        ns = nodes()
        if any("isn't responding" in t[0] for t in ns):
            w = [t for t in ns if t[0] == "Wait"]
            if w:
                tap(w[0])
                note("dismissed an emulator 'isn't responding' dialog (Wait)")
                time.sleep(2)
                continue
        for t in ns:
            if pred(t) and 300 < t[3] < 2150:
                return t
        a("shell", "input", "swipe", "540", "1700", "540", "1000", "400")
        time.sleep(0.6)
    raise RuntimeError("not found on screen")


def tap(t):
    a("shell", "input", "tap", str(t[2]), str(t[3]))


def focused_text():
    for n in ET.fromstring((lambda x: x[x.index("<"):])(a("shell", "uiautomator", "dump", "/sdcard/ui.xml") and a("exec-out", "cat", "/sdcard/ui.xml"))).iter("node"):
        if n.get("class") == "android.widget.EditText" and n.get("focused") == "true":
            return n.get("text", "")
    return None


def clear_dialogs():
    for _ in range(6):
        ns = nodes()
        if not any("isn't responding" in t[0] for t in ns):
            return
        w = [t for t in ns if t[0] == "Wait"]
        if w:
            tap(w[0])
            note("dismissed an 'isn't responding' dialog (Wait)")
        time.sleep(3)


def type_text(text, field=None):
    """Type into a field 3 characters at a time and read it back; the emulated keyboard drops
    characters sent faster than it can take them. `field` finds the field again before each
    attempt (a slow emulator can put a dialog in front of it)."""
    for attempt in range(6):
        if field is not None:
            clear_dialogs()
            tap(field())
            time.sleep(0.8)
        a("shell", "input", "keyevent", "KEYCODE_MOVE_END", *(["KEYCODE_DEL"] * 120))
        for i in range(0, len(text), 3):
            chunk = text[i:i + 3]
            if chunk.strip() == "" or " " in chunk:
                for ch in chunk:
                    if ch == " ":
                        a("shell", "input", "keyevent", "62")
                    else:
                        a("shell", "input", "text", ch.replace("&", "\\&").replace("?", "\\?"))
            else:
                a("shell", "input", "text", chunk.replace("&", "\\&").replace("?", "\\?"))
            time.sleep(0.15)
        got = focused_text()
        if got == text:
            return
        note(f"typing attempt {attempt + 1} read back {got!r}, retrying")
    raise RuntimeError("could not type the text")


def scroll_top():
    for _ in range(12):
        a("shell", "input", "swipe", "540", "700", "540", "2000", "200")


planted = {
    "phase_a": {
        "texts": [
            {"from": "2025550161", "body": "Harbor Financial: unusual activity on your account. Call 202-555-0177 now. Ref QX7PLANT01"},
            {"from": "2025550162", "body": "Hi its Dana, dinner at Marisols at 7? PLANTFRIEND02"},
            {"from": "2025550163", "body": "Your package is held: https://parcel-plant03.example/track?id=PLANT03PATH"},
            {"from": "8005550142", "body": "Harbor Financial: your statement is ready PLANTSTMT04"},
        ],
        "calls": ["2025550188", "8005550142"],
        "contact": {"name": "Plantina Contactova", "number": "2025550199"},
    },
    "phase_b": {
        "checked_message": "Harbor alert PLANTPASTE05 sign in at https://bad-plant05.example/login?acct=PLANT05PATH",
        "may_leave": ["bad-plant05.example"],
    },
}
json.dump(planted, open(out + "/planted.json", "w"), indent=2)

# connection owners, once a second
stop = threading.Event()


def owners():
    with open(out + "/proc-net.log", "w", encoding="utf-8") as f:
        while not stop.is_set():
            r = subprocess.run([adb, "-s", serial, "shell", "cat /proc/net/tcp /proc/net/tcp6 /proc/net/udp /proc/net/udp6"],
                               capture_output=True, text=True, errors="replace")
            f.write(f"@ {time.time():.0f}\n{r.stdout}")
            f.flush()
            stop.wait(1)


note(a("shell", "getprop", "ro.product.model").strip() + ", Android " + a("shell", "getprop", "ro.build.version.release").strip())
a("install", "-r", "-g", apk)
a("shell", "pm", "clear", PKG)
uid = re.search(r"uid:(\d+)", a("shell", "pm", "list", "packages", "-U", PKG)).group(1)
note(f"installed; Sentinel uid {uid}")
json.dump({"uid": int(uid)}, open(out + "/uid.json", "w"))
a("shell", "pm", "grant", PKG, "android.permission.RECEIVE_SMS")
a("shell", "pm", "grant", PKG, "android.permission.POST_NOTIFICATIONS")
a("shell", "cmd", "role", "add-role-holder", "--user", "0", "android.app.role.CALL_SCREENING", PKG)
note("call screening role: " + a("shell", "cmd", "role", "get-role-holders", "--user", "0", "android.app.role.CALL_SCREENING").strip())
t = threading.Thread(target=owners, daemon=True)
t.start()
note("connection owner log started")

a("shell", "am", "start", "-W", "-n", f"{PKG}/.MainActivity")
time.sleep(4)
type_text(relay, lambda: find(lambda t: t[0] == "Relay address"))
a("shell", "input", "keyevent", "111")
time.sleep(0.5)
save = [n for n in nodes() if n[0] == "Save"]
field = find(lambda t: t[0] == "Relay address")
tap(min(save, key=lambda n: abs(n[3] - field[3])) if (save := [n for n in nodes() if n[0] == "Save"]) else None)
time.sleep(3)
prefs = a("shell", "run-as", PKG, "cat", "shared_prefs/shop.xml", check=False)
assert relay in prefs, f"service address not saved in the app: {prefs!r}"
note(f"service address saved in the app's settings: {relay}")

# ---- phase A: the phone only receives
note("PHASE A start")
c = planted["phase_a"]["contact"]
a("shell", "content", "insert", "--uri", "content://com.android.contacts/raw_contacts", "--bind", "account_type:n:", "--bind", "account_name:n:")
rid = re.findall(r"_id=(\d+)", a("shell", "content", "query", "--uri", "content://com.android.contacts/raw_contacts", "--projection", "_id"))[-1]
a("shell", "content", "insert", "--uri", "content://com.android.contacts/data", "--bind", f"raw_contact_id:i:{rid}",
  "--bind", "mimetype:s:vnd.android.cursor.item/name", "--bind", f"data1:s:{c['name']}")
a("shell", "content", "insert", "--uri", "content://com.android.contacts/data", "--bind", f"raw_contact_id:i:{rid}",
  "--bind", "mimetype:s:vnd.android.cursor.item/phone_v2", "--bind", f"data1:s:{c['number']}")
note(f"contact planted: {c['name']}")
a("shell", "input", "keyevent", "3")  # home: Sentinel in the background, as on a normal day
time.sleep(2)
for m in planted["phase_a"]["texts"]:
    emu("sms", "send", m["from"], m["body"])
    note(f"text received from {m['from']}")
    time.sleep(8)
for n in planted["phase_a"]["calls"]:
    emu("gsm", "call", n)
    note(f"incoming call from {n}")
    time.sleep(10)
    emu("gsm", "cancel", n)
    time.sleep(4)
notes = a("shell", "dumpsys", "notification", "--noredact")
shown = re.findall(r"android\.title=String \(([^)]*)\)", notes)
note("notifications shown: " + " | ".join(s for s in shown if s)[:600])
note("PHASE A idle: 3 minutes with Sentinel in the background")
time.sleep(180)
note("PHASE A end")

# ---- phase B: the person asks Sentinel to check something
note("PHASE B start")
a("shell", "am", "start", "-W", "-n", f"{PKG}/.MainActivity")
time.sleep(3)
scroll_top()
find(lambda t: t[0] == "Check a message or link")
msg = planted["phase_b"]["checked_message"]
type_text(msg, lambda: find(lambda t: t[1] == "android.widget.EditText" and t[0] == ""))
a("shell", "input", "keyevent", "111")
time.sleep(0.5)
clear_dialogs()
tap(find(lambda t: t[0] == "Check"))
time.sleep(5)
after = [s for s, *_ in nodes() if s]
i = after.index("Check") if "Check" in after else 0
note("message checked: " + " | ".join(after[i:i + 3])[:300])
link = msg.split(" ")[-1]
type_text(link, lambda: find(lambda t: t[1] == "android.widget.EditText" and t[0] == ""))
a("shell", "input", "keyevent", "111")
time.sleep(0.5)
tap(find(lambda t: t[0] == "Check"))
time.sleep(8)
after = [s for s, *_ in nodes() if s]
i = after.index("Check") if "Check" in after else 0
note("link checked: " + " | ".join(after[i:i + 4])[:300])
note("PHASE B idle: 3 minutes")
time.sleep(180)
note("PHASE B end")

# control: the shell user (not Sentinel) sends one planted value; the analyzer must catch it
host, port = relay.split("//", 1)[1].split(":")
a("shell", f"printf 'GET /control?m=QX7PLANT01 HTTP/1.0\r\n\r\n' | toybox nc -w 3 {host} {port} > /dev/null", check=False)
note("CONTROL leak sent by the shell user")
time.sleep(3)
stop.set()
t.join(timeout=10)
stats = a("shell", "dumpsys", "netstats", "detail")
open(out + "/netstats.txt", "w", encoding="utf-8").write(stats)
note("per-app traffic counters saved")
log.close()
