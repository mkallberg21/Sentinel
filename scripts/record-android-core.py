"""Drive the Sentinel Android app on an emulator with adb and record the screen.

Usage: python scripts/record-android-core.py <adb> <serial> <apk> <outdir>
Installs the debug APK, starts screenrecord, then: opens the app, types a scam-library text
into "Check a message or link", presses Check, scrolls to "Run the worked example" and presses
it. Every step reads the screen back through uiautomator, and the transcript keeps what the
app showed.
"""
import re
import subprocess
import sys
import time
import xml.etree.ElementTree as ET

adb, serial, apk, out = sys.argv[1:5]
log = open(out + "/transcript.txt", "w", encoding="utf-8")


def note(s):
    line = time.strftime("%Y-%m-%dT%H:%M:%S") + " " + s
    print(line)
    log.write(line + "\n")
    log.flush()


def a(*args, check=True):
    r = subprocess.run([adb, "-s", serial, *args], capture_output=True, text=True, encoding="utf-8", errors="replace")
    if check and r.returncode != 0:
        raise RuntimeError(f"adb {' '.join(args)}: {r.stdout}{r.stderr}")
    return r.stdout


def nodes():
    a("shell", "uiautomator", "dump", "/sdcard/ui.xml")
    xml = a("exec-out", "cat", "/sdcard/ui.xml")
    root = ET.fromstring(xml[xml.index("<"):])
    res = []
    for n in root.iter("node"):
        m = re.match(r"\[(\d+),(\d+)\]\[(\d+),(\d+)\]", n.get("bounds", ""))
        if m:
            x1, y1, x2, y2 = map(int, m.groups())
            res.append((n.get("text", ""), n.get("class", ""), (x1 + x2) // 2, (y1 + y2) // 2, y1, y2, n))
    return res


def find(pred, scroll=True, tries=14):
    for _ in range(tries):
        for t in nodes():
            if pred(t) and 300 < t[3] < 2150:
                return t
        if not scroll:
            break
        a("shell", "input", "swipe", "540", "1700", "540", "1000", "400")
        time.sleep(0.6)
    raise RuntimeError("not found on screen")


def tap(t):
    a("shell", "input", "tap", str(t[2]), str(t[3]))


def screen_text():
    return [t[0] for t in nodes() if t[0]]


note(a("shell", "getprop", "ro.product.model").strip() + ", Android " + a("shell", "getprop", "ro.build.version.release").strip())
a("install", "-r", "-g", apk)
note("installed " + apk.replace("\\", "/").split("/")[-1])
a("shell", "pm", "clear", "com.projectrobz.sentinel")
a("shell", "settings", "put", "system", "show_touches", "1", check=False)
a("shell", "rm", "-f", "/sdcard/m1.mp4", check=False)
rec = subprocess.Popen([adb, "-s", serial, "shell", "screenrecord", "--bit-rate", "6000000", "--time-limit", "170", "/sdcard/m1.mp4"])
time.sleep(1.5)
try:
    a("shell", "am", "start", "-W", "-n", "com.projectrobz.sentinel/.MainActivity")
    time.sleep(3)
    first = screen_text()
    note("first screen: " + " | ".join(first[:12]))
    # dismiss any first-run notice that has a button to continue
    for label in ("Continue", "OK", "Not now", "Got it"):
        hit = [t for t in nodes() if t[0] == label]
        if hit:
            tap(hit[0])
            note(f"tapped {label}")
            time.sleep(1)

    find(lambda t: t[0] == "Check a message or link")
    field = find(lambda t: t[1] == "android.widget.EditText" and t[0] == "" and t[4] > 0)
    tap(field)
    time.sleep(0.6)
    text = "Harbor Financial: unusual activity on your account. Call 555-0100 now to secure it."
    for k, w in enumerate(text.split(" ")):
        if k:
            a("shell", "input", "keyevent", "62")
        a("shell", "input", "text", w)
        time.sleep(0.25)
    typed = [t[0] for t in nodes() if t[1] == "android.widget.EditText" and t[0]]
    note("typed: " + (typed[0] if typed else "(nothing)"))
    assert typed and typed[0] == text, "text not typed in full"
    time.sleep(1)
    a("shell", "input", "keyevent", "111")  # hide keyboard (ESCAPE)
    time.sleep(0.8)
    tap(find(lambda t: t[0] == "Check"))
    time.sleep(2.5)
    shown = screen_text()
    i = shown.index("Check") if "Check" in shown else 0
    note("after Check: " + " | ".join(shown[i:i + 4]))
    time.sleep(3)

    btn = find(lambda t: t[0] == "Run the worked example")
    tap(btn)
    time.sleep(3)
    res = [s for s in screen_text() if "checks passed" in s]
    note("worked example: " + (res[0] if res else "no result shown"))
    time.sleep(4)
finally:
    a("shell", "pkill", "-INT", "screenrecord", check=False)
    time.sleep(3)
    rec.wait(timeout=30)
    a("pull", "/sdcard/m1.mp4", out + "/android-raw.mp4")
    a("shell", "settings", "put", "system", "show_touches", "0", check=False)
    note("recording pulled")
    log.close()
