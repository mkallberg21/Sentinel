"""Add institutions to registry/us-starter.json from their own contact pages.

Each entry's safe-route number is taken by this script from the page text, right after a
label phrase given below, so no number is typed by hand. The label quoted in the registry
is the page's own sentence around the number. Prints entries with digits masked so the
labels can be reviewed without the numbers being copied anywhere else.

    python scripts/registry-add.py [--write]
"""
import json
import re
import sys
import urllib.request

sys.path.insert(0, "scripts")
from importlib import import_module

cn = import_module("contact-numbers")
rendered = import_module("contact-numbers-rendered")

ADD = [
    # id, name, aliases, kind, domains, page, label regex (must end at the number);
    # a page URL starting "render:" is read in a headless browser (numbers filled in by script)
    ("td-bank", "TD Bank", ["TD Bank N.A."], "bank", ["td.com", "tdbank.com"],
     "https://www.td.com/us/en/personal-banking/contact-us",
     r"Or call customer support, available 24/7 1-8\d\d-\d{3}-\d{4}"),
    ("charles-schwab", "Charles Schwab", ["Schwab", "Charles Schwab & Co."], "brokerage", ["schwab.com"],
     "https://www.schwab.com/contact-us",
     r"Reach out to Charles Schwab customer service by phone, chat, or visit your local branch\. Choose your preferred method\. Call 8\d\d-\d{3}-\d{4}"),
    ("medicare", "Medicare", ["Medicare.gov"], "government", ["medicare.gov"],
     "https://www.medicare.gov/talk-to-someone",
     r"1-800-MEDICARE \( 1-800-\d{3}-\d{4}"),
    ("ssa", "Social Security Administration", ["Social Security", "SSA"], "government", ["ssa.gov"],
     "render:https://www.ssa.gov/agency/contact/phone.html",
     r"You can call us at 1-800-\d{3}-\d{4}"),
    ("truist", "Truist", ["Truist Bank"], "bank", ["truist.com"],
     "render:https://www.truist.com/contact",
     r"If you have an immediate need, dial 844-4TRUIST \( 8\d\d-\d{3}-\d{4}"),
    # added 15 December 2026; Citi, U.S. Bank, American Express, PayPal, Venmo and USAA show
    # no number on their contact pages even when rendered, so they are left for a person
    ("fidelity", "Fidelity Investments", ["Fidelity"], "brokerage", ["fidelity.com"],
     "https://www.fidelity.com/customer-service/contact-us",
     r"For any customer service questions, call us 24/7 at: 8\d\d-\d{3}-\d{4}"),
    ("ally", "Ally Bank", ["Ally", "Ally Financial"], "bank", ["ally.com"],
     "https://www.ally.com/contact-us/",
     r"most common Ally Bank questions \. General Bank 1-8\d\d-\d{3}-\d{4}"),
    ("synchrony", "Synchrony Bank", ["Synchrony"], "bank", ["synchrony.com"],
     "https://www.synchrony.com/contact-us",
     r"what can our Bankers help you accomplish today\? Start chat Call us 1-8\d\d-\d{3}-\d{4}"),
]


def phone(label):
    d = re.findall(r"\d", label)[-10:]
    return "+1 {} {} {}".format("".join(d[:3]), "".join(d[3:6]), "".join(d[6:]))


def main():
    path = "registry/us-starter.json"
    reg = json.load(open(path, encoding="utf-8"))
    have = {i["id"] for i in reg["institutions"]}
    new = []
    for iid, name, aliases, kind, domains, page, pat in ADD:
        if iid in have:
            print(f"{iid}: already present")
            continue
        if page.startswith("render:"):
            page = page[len("render:"):]
            text = cn.text_of(rendered.render(page))
        else:
            req = urllib.request.Request(page, headers={"User-Agent": cn.UA, "Accept-Language": "en-US"})
            text = cn.text_of(urllib.request.urlopen(req, timeout=25).read().decode("utf-8", "replace"))
        m = re.search(pat, text)
        if not m:
            print(f"{iid}: label not found on {page}; left out")
            continue
        label = m.group(0)
        e = {"id": iid, "name": name, "aliases": aliases, "kind": kind, "numbers": [], "short_codes": [],
             "domains": domains, "safe_route": {"phone": phone(label), "url": page}, "keys": [],
             "beacon_url": None, "source": {"page": page, "label": label}}
        new.append(e)
        print(re.sub(r"\d", "#", json.dumps(e)))
    if "--write" in sys.argv and new:
        reg["institutions"].extend(new)
        open(path, "w", encoding="utf-8", newline="\n").write(json.dumps(reg, indent=2, ensure_ascii=False) + "\n")
        print(f"wrote {len(new)} new entries")


main()
