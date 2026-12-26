#!/usr/bin/env python3
"""Assemble the files the milestone sign-offs ask to be "in the shared folder".

    python scripts/shared-folder-pack.py <output folder>

Copies each file from the repository into <output folder>/<item>/ and writes MANIFEST.txt
with the commit and a SHA-256 for every file, so Project ROBZ can check what was handed
over. Only files committed in git are copied (never keys, logs or local state); a file
with uncommitted changes stops the run. Copying the folder into the shared folder that
Project ROBZ names is the remaining step.
"""
import hashlib
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# Sign-off item -> files (milestone 1, docs/evidence/m1/README.md items 3 and 9; the key
# ceremony record for item 8 joins once the real ceremony has been held)
ITEMS = {
    "m1-item3-formats-and-threat-model": [
        "docs/FORMATS.md",
        "docs/THREAT-MODEL.md",
    ],
    "m1-item9-scam-library-registry-targets": [
        "crates/sentinel-core/testdata/scam-library.jsonl",
        "crates/sentinel-core/testdata/scam-library-holdout.jsonl",
        "docs/MODEL.md",
        "registry/us-starter.json",
        "docs/M1-SCOPE-CONFIRMATION.md",
    ],
}


def git(*args):
    return subprocess.run(["git", "-C", ROOT, *args], capture_output=True, text=True, check=True).stdout.strip()


def main():
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    out = os.path.abspath(sys.argv[1])
    commit = git("rev-parse", "HEAD")
    lines = [f"Sentinel shared folder contents, commit {commit}", "SHA-256 of each file, as committed", ""]
    for item, files in ITEMS.items():
        os.makedirs(os.path.join(out, item), exist_ok=True)
        for rel in files:
            if not git("ls-files", rel):
                sys.exit(f"{rel} is not committed")
            if git("status", "--porcelain", "--", rel):
                sys.exit(f"{rel} has uncommitted changes; commit or restore it first")
            data = git_bytes(rel)
            dest = os.path.join(out, item, os.path.basename(rel))
            with open(dest, "wb") as f:
                f.write(data)
            lines.append(f"{hashlib.sha256(data).hexdigest()}  {item}/{os.path.basename(rel)}  (from {rel})")
    with open(os.path.join(out, "MANIFEST.txt"), "w", encoding="utf-8", newline="\n") as f:
        f.write("\n".join(lines) + "\n")
    print(f"{sum(len(v) for v in ITEMS.values())} files in {out}")


def git_bytes(rel):
    # the committed bytes, not the working copy (line endings as in the repository)
    return subprocess.run(["git", "-C", ROOT, "show", f"HEAD:{rel}"], capture_output=True, check=True).stdout


if __name__ == "__main__":
    main()
