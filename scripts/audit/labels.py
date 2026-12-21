"""Inventory of the domain-separation labels used before hashing, MACing or signing.

  python scripts/audit/labels.py            # Markdown table to stdout
  python scripts/audit/labels.py --check    # exit 1 if any label prefix appears in two crates

Every signature, MAC and hash input in Sentinel starts with a label "sentinel-<purpose>/v<n>"
so a value made for one purpose can never be accepted for another. Auditors check exactly
this; the table gives them every label and where it is made. A label that appears in two
crates is listed for a person to confirm both sides compute the same thing (a client and a
service, say), never silently accepted.
"""
import os
import re
import sys
from collections import defaultdict

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
LABEL = re.compile(r'"(sentinel-[a-z0-9-]+/v\d+)')
SKIP = ("target", "third_party", ".git", "node_modules", "fuzz/corpus")


def scan():
    found = defaultdict(list)
    for top in ("crates", "desktop/src", "fuzz/src"):
        for d, dirs, files in os.walk(os.path.join(ROOT, top)):
            rel = os.path.relpath(d, ROOT).replace(os.sep, "/")
            if any(s in rel.split("/") for s in SKIP):
                dirs[:] = []
                continue
            for f in files:
                if not f.endswith(".rs"):
                    continue
                path = os.path.join(d, f)
                in_test = False
                for n, line in enumerate(open(path, encoding="utf-8", errors="replace"), 1):
                    if "#[cfg(test)]" in line:
                        in_test = True
                    for m in LABEL.finditer(line):
                        found[m.group(1)].append((f"{rel}/{f}", n, in_test or "/tests/" in f"/{rel}/"))
    return found


def crate_of(path):
    parts = path.split("/")
    return parts[1] if parts[0] == "crates" else parts[0]


def main():
    found = scan()
    # Labels built from a kind word: the hybrid (P-256 plus ML-DSA) signatures take
    # "sentinel-{kind}/v1|" for each kind hybrid.rs allows, and the post-quantum half
    # "sentinel-pq-{kind}/v1|"; conformance.rs signs test suites with labels of the formats.
    hyb = os.path.join(ROOT, "crates", "sentinel-trust", "src", "hybrid.rs")
    src = open(hyb, encoding="utf-8").read()
    m = re.search(r"pub const KINDS: &\[&str\] = &\[([^\]]*)\]", src)
    assert m, "hybrid.rs KINDS not found; update this script"
    kinds = m.group(1)
    line = src[: src.index("fn ec_message")].count("\n") + 1
    pqs = open(os.path.join(ROOT, "crates", "sentinel-trust", "src", "pq.rs"), encoding="utf-8").read()
    pq_line = pqs[: pqs.index("pub fn receipt_message")].count("\n") + 1
    for k in re.findall(r'"([a-z-]+)"', kinds):
        found[f"sentinel-{k}/v1"].append(("crates/sentinel-trust/src/hybrid.rs", line, False))
        found[f"sentinel-pq-{k}/v1"].append(("crates/sentinel-trust/src/pq.rs", pq_line, False))
    shared = []
    print("| Label | Made in (code, not tests) | Also in tests |")
    print("|---|---|---|")
    for label in sorted(found):
        code = sorted({f"`{p}:{n}`" for p, n, t in found[label] if not t})
        tests = sorted({p for p, n, t in found[label] if t})
        crates = {crate_of(p) for p, n, t in found[label] if not t}
        if len(crates) > 1:
            shared.append((label, sorted(crates)))
        print(f"| `{label}` | {', '.join(code) or 'tests only'} | {len(tests)} file(s) |")
    print()
    print(f"{len(found)} labels.")
    for label, crates in shared:
        print(f"- `{label}` is made in {', '.join(crates)}: a person confirms both compute the same input.")
    if "--check" in sys.argv and shared:
        sys.exit(1)


if __name__ == "__main__":
    main()
