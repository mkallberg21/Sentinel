"""Like contact-numbers.py, but renders each page in headless Edge or Chrome first, for
contact pages that fill in their phone numbers with JavaScript. Prints page and numbers
with the text around them; a number goes into the registry only with a clear label.

  python scripts/contact-numbers-rendered.py URL [URL ...]
"""
import os
import subprocess
import sys

sys.path.insert(0, os.path.dirname(__file__))
from importlib import import_module

cn = import_module("contact-numbers")

BROWSERS = [
    r"C:\Program Files\Google\Chrome\Application\chrome.exe",
    r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
    "/usr/bin/google-chrome",
    "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
]


def render(url):
    exe = next(b for b in BROWSERS if os.path.exists(b))
    out = subprocess.run(
        [exe, "--headless=new", "--disable-gpu", "--no-first-run", f"--user-agent={cn.UA}",
         "--virtual-time-budget=15000", "--dump-dom", url],
        capture_output=True, timeout=90)
    return out.stdout.decode("utf-8", "replace")


def main(urls):
    for u in urls:
        try:
            t = cn.text_of(render(u))
        except Exception as e:
            print(f"=== {u} -> {e}")
            continue
        print(f"=== {u} -> rendered {len(t)} chars")
        seen = {}
        for m in cn.NUM.finditer(t):
            n = "+1" + "".join(m.groups())
            if n not in seen:
                seen[n] = t[max(0, m.start() - 110): m.end() + 30].strip()
        for n, ctx in list(seen.items())[:10]:
            print(f"  {n}  ...{ctx}")


# only when run as a command: registry-add.py imports render() from this file
if __name__ == "__main__":
    main(sys.argv[1:])
