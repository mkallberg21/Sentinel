"""Drive the Sentinel desktop app's page over the WebView2 debugging port and record it.

Usage: python scripts/record-desktop-core.py <exe> <outdir>
Starts the app with remote debugging, waits for the page, then:
  1. shows the status card (protected memory, from the shared core),
  2. types a scam-library text into "Check a message or link" and presses Check,
  3. presses "Run the worked example".
Frames come from the page itself (Page.captureScreenshot), so the recording does not depend
on the window being in front. Writes frames, a frame list for ffmpeg and a transcript.
"""
import base64
import json
import os
import subprocess
import sys
import time
import urllib.request

import websocket

exe, out = sys.argv[1], sys.argv[2]
os.makedirs(os.path.join(out, "frames"), exist_ok=True)
PORT = 9333
env = dict(os.environ)
env["WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS"] = f"--remote-debugging-port={PORT}"
proc = subprocess.Popen([exe], env=env)
log = open(os.path.join(out, "transcript.txt"), "w", encoding="utf-8")


def note(s):
    line = time.strftime("%Y-%m-%dT%H:%M:%S") + " " + s
    print(line)
    log.write(line + "\n")
    log.flush()


try:
    page = None
    for _ in range(120):
        try:
            tabs = json.load(urllib.request.urlopen(f"http://127.0.0.1:{PORT}/json", timeout=2))
            page = next((t for t in tabs if t.get("type") == "page"), None)
            if page:
                break
        except Exception:
            pass
        time.sleep(0.5)
    assert page, "no page on the debugging port"
    ws = websocket.create_connection(page["webSocketDebuggerUrl"], timeout=30, suppress_origin=True)
    mid = [0]

    def cdp(method, **params):
        mid[0] += 1
        ws.send(json.dumps({"id": mid[0], "method": method, "params": params}))
        while True:
            m = json.loads(ws.recv())
            if m.get("id") == mid[0]:
                if "error" in m:
                    raise RuntimeError(f"{method}: {m['error']}")
                return m.get("result", {})

    def js(expr):
        r = cdp("Runtime.evaluate", expression=expr, awaitPromise=True, returnByValue=True)
        return r.get("result", {}).get("value")

    cdp("Emulation.setDeviceMetricsOverride", width=900, height=760, deviceScaleFactor=1, mobile=False)
    frames = []

    def shoot(seconds, fps=4):
        for _ in range(int(seconds * fps)):
            t0 = time.time()
            data = cdp("Page.captureScreenshot", format="png")["data"]
            p = os.path.join(out, "frames", f"f{len(frames):05d}.png")
            open(p, "wb").write(base64.b64decode(data))
            frames.append(p)
            time.sleep(max(0, 1 / fps - (time.time() - t0)))

    def caption(text):
        js("""(() => { let c = document.getElementById('rec-caption');
          if (!c) { c = document.createElement('div'); c.id = 'rec-caption';
            c.style.cssText = 'position:fixed;left:0;right:0;bottom:0;z-index:99999;background:#111;color:#fff;font:15px sans-serif;padding:10px 14px';
            document.body.appendChild(c); }
          c.textContent = %s; })()""" % json.dumps(text))

    for _ in range(60):
        if js("document.readyState") == "complete" and js("!!document.getElementById('check')"):
            break
        time.sleep(0.5)
    time.sleep(2)
    lock = js("document.getElementById('lock').innerText")
    note(f"status card: {lock}")
    caption("Sentinel desktop app (Windows). Status comes from the shared Rust core: " + (lock or ""))
    js("document.getElementById('status-card').scrollIntoView({block:'start'})")
    shoot(4)

    text = "Harbor Financial: unusual activity on your account. Call 555-0100 now to secure it."
    caption("Check a message: a scam text from the test library (scam-sms-imp-01)")
    js("document.getElementById('text').scrollIntoView({block:'center'})")
    shoot(1.5)
    js("document.getElementById('text').focus()")
    for i in range(0, len(text), 6):
        cdp("Input.insertText", text=text[i:i + 6])
        shoot(0.25)
    shoot(1)
    js("document.getElementById('check').click()")
    for _ in range(40):
        if js("!document.getElementById('result').classList.contains('hidden') && document.getElementById('result').innerText.length > 0"):
            break
        time.sleep(0.25)
    result = js("document.getElementById('result').innerText")
    note("check result: " + (result or "").replace("\n", " | "))
    caption("Verdict from the shared core, computed on this PC")
    js("document.getElementById('result').scrollIntoView({block:'center'})")
    shoot(6)

    caption("Run the worked example: the design's scam text, spoofed call and link, through the shared core")
    js("document.getElementById('demo').scrollIntoView({block:'center'})")
    shoot(1.5)
    js("document.getElementById('demo').click()")
    for _ in range(60):
        v = js("document.getElementById('demo-out').innerText")
        if v and "..." not in v:
            break
        time.sleep(0.25)
    demo = js("document.getElementById('demo-out').innerText")
    note("worked example: " + (demo or ""))
    shoot(6)
    ws.close()

    with open(os.path.join(out, "frames.txt"), "w") as f:
        for p in frames:
            f.write(f"file '{p.replace(os.sep, '/')}'\nduration 0.25\n")
        f.write(f"file '{frames[-1].replace(os.sep, '/')}'\n")
    note(f"{len(frames)} frames")
finally:
    proc.kill()
    log.close()
