#!/usr/bin/env python3
"""Collect dated evidence for a security review, a vendor due-diligence request or a later
SOC 2 audit, from what the repository and its tools already produce.

  python scripts/audit/collect-evidence.py --out DIR [--report FILE ...]

Writes DIR/evidence-<UTC date>/ with:
  repository.json        commit, branch, tags, and whether the tree had local changes
  change-history.json    merged pull requests with title, author, merge date and merger
                         (change management: "agents propose, people merge")
  scan-report.json       python scripts/assurance/scan.py all, as JSON, with its exit code
  sbom.cdx.json, cbom.json, advisories-reviewed.json, FINDINGS.md, THREAT-MODEL.md,
  SECURITY-POSTURE.md    copies as of this commit
  reports/               any --report files given (gate logs, drill, penetration test and
                         load test reports)
  manifest.json          SHA-256 of every file above, so the set can be shown unchanged later
Nothing here holds member data; the script refuses a --report file that contains a long run
of digits or an "@" followed by a domain, as a guard against pasting a production log.
"""
import argparse
import datetime
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
COPIES = ["assurance/sbom.cdx.json", "assurance/cbom.json", "assurance/advisories-reviewed.json",
          "docs/FINDINGS.md", "docs/THREAT-MODEL.md", "docs/SECURITY-POSTURE.md"]


def git(*args):
    return subprocess.run(["git", "-C", ROOT, *args], capture_output=True, text=True).stdout.strip()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True)
    ap.add_argument("--report", action="append", default=[])
    ap.add_argument("--no-prs", action="store_true", help="skip the GitHub pull request history")
    a = ap.parse_args()
    day = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%d")
    out = os.path.join(a.out, f"evidence-{day}")
    os.makedirs(os.path.join(out, "reports"), exist_ok=True)

    for r in a.report:
        text = open(r, encoding="utf-8", errors="replace").read()
        if re.search(r"\d{10,}", re.sub(r"[0-9a-f]{16,}", "", text)) and not r.endswith(".json"):
            sys.exit(f"refused {r}: it contains a long run of digits (a phone number?); remove it or redact it first")
        if re.search(r"[A-Za-z0-9._%+-]+@(?!projectrobz\.com|example\.|harbortest\.local)[A-Za-z0-9-]+\.[A-Za-z]{2,}", text):
            sys.exit(f"refused {r}: it contains an email address outside the test domains")
        shutil.copy2(r, os.path.join(out, "reports", os.path.basename(r)))

    json.dump({"commit": git("rev-parse", "HEAD"), "branch": git("branch", "--show-current"),
               "tags": git("tag", "--points-at", "HEAD").split(), "local_changes": bool(git("status", "--porcelain")),
               "collected_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")},
              open(os.path.join(out, "repository.json"), "w"), indent=1)

    if not a.no_prs:
        r = subprocess.run(["gh", "pr", "list", "--state", "merged", "--limit", "500",
                            "--json", "number,title,author,mergedAt,mergedBy,baseRefName"], cwd=ROOT, capture_output=True, text=True)
        prs = json.loads(r.stdout) if r.returncode == 0 else {"error": r.stderr.strip()[:300]}
        json.dump(prs, open(os.path.join(out, "change-history.json"), "w"), indent=1)

    env = dict(os.environ, SENTINEL_SCAN_REPORT=os.path.join(out, "scan-report.json"))
    r = subprocess.run([sys.executable, os.path.join(ROOT, "scripts", "assurance", "scan.py"), "all"], cwd=ROOT, env=env,
                       capture_output=True, text=True)
    open(os.path.join(out, "scan-output.txt"), "w", encoding="utf-8").write(r.stdout + r.stderr + f"\nexit {r.returncode}\n")

    for c in COPIES:
        if os.path.exists(os.path.join(ROOT, c)):
            shutil.copy2(os.path.join(ROOT, c), os.path.join(out, os.path.basename(c)))

    manifest = {}
    for d, _, files in os.walk(out):
        for f in files:
            if f == "manifest.json":
                continue
            p = os.path.join(d, f)
            manifest[os.path.relpath(p, out).replace(os.sep, "/")] = hashlib.sha256(open(p, "rb").read()).hexdigest()
    json.dump(dict(sorted(manifest.items())), open(os.path.join(out, "manifest.json"), "w"), indent=1)
    print(f"{len(manifest)} files in {out}; scan exit {r.returncode}")


if __name__ == "__main__":
    main()
