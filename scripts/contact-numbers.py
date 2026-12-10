"""Fetch institutions' official contact pages and show each phone number with its label.

Used to build the starter registry by hand: a number goes into the registry only if it is
printed on the institution's own site with a clear label. Prints page, status, numbers.
"""
import html
import re
import sys
import urllib.request

UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36"
NUM = re.compile(r"(?<!\d)(?:1[-. ]?)?\(?(8(?:00|33|44|55|66|77|88))\)?[-. ]?(\d{3})[-. ]?(\d{4})(?!\d)")


def text_of(page: str) -> str:
    page = re.sub(r"(?is)<(script|style)[^>]*>.*?</\1>", " ", page)
    page = re.sub(r"(?s)<[^>]+>", " ", page)
    return re.sub(r"\s+", " ", html.unescape(page))


def main(urls):
    for u in urls:
        try:
            r = urllib.request.urlopen(urllib.request.Request(u, headers={"User-Agent": UA, "Accept-Language": "en-US"}), timeout=25)
            body = r.read().decode("utf-8", "replace")
            print(f"=== {u} -> {r.status} {r.geturl()}")
        except Exception as e:
            print(f"=== {u} -> {e}")
            continue
        t = text_of(body)
        seen = {}
        for m in NUM.finditer(t):
            n = "+1" + "".join(m.groups())
            if n in seen:
                continue
            seen[n] = t[max(0, m.start() - 110): m.end() + 30].strip()
        for n, ctx in list(seen.items())[:14]:
            print(f"  {n}  ...{ctx}")


if __name__ == "__main__":
    main(sys.argv[1:])
