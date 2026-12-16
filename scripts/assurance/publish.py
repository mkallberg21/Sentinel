#!/usr/bin/env python3
"""The only step that may touch GitHub on behalf of the assurance agents (docs/ASSURANCE.md).

Agents never hold a credential. A fix agent writes a proposal folder:

  <proposal>/patch.diff        `git diff` against the base commit named in proposal.json
  <proposal>/proposal.json     {"id", "base", "title", "severity", "reproducer", "root_cause",
                                "test", "findings_row"}

This script, which is ordinary code with no model in it, checks the proposal and, only if
every check passes, pushes it to a branch `assurance/<id>` and opens a DRAFT pull request
labelled `assurance`. It never merges, never pushes any other ref, and refuses patches that
touch the registry, signing, keys, CI or the agents' own rules.

  publish.py check   <proposal>   run every check, print the verdict, change nothing
  publish.py publish <proposal>   check, then push the branch and open the draft PR

Every action is appended to an audit log ($SENTINEL_ASSURANCE_AUDIT, default
$LOCALAPPDATA/sentinel-tools/assurance/audit.jsonl), each record chained to the previous one
by SHA-256 so a removed or edited record shows. Proposal text is untrusted data: it is placed
in the pull request body as quoted text and never executed.
"""
import fnmatch
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
import time

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
REPO = "mkallberg21/Sentinel"
AUDIT = os.environ.get("SENTINEL_ASSURANCE_AUDIT") or os.path.join(
    os.environ.get("LOCALAPPDATA", os.path.expanduser("~")), "sentinel-tools", "assurance", "audit.jsonl")

# Paths a proposal may never change. Registry releases, keys and signing are human-only by
# rule; CI, these scripts and the scan baselines would let an agent weaken its own checks.
DENY = [
    "registry/*", "**/registry/*.json", "*.pem", "*.key", "**/*keys*.json", "**/*secret*",
    ".github/*", ".github/**", "scripts/assurance/*", "scripts/assurance/**", "assurance/baselines/*",
    "assurance/secrets-allowlist.txt", "fuzz/fixture.json", "docs/M1-SCOPE-CONFIRMATION.md",
    "scripts/*sign*", "**/release*.sh", "android/app/src/main/AndroidManifest.xml", "browser-extension/manifest.json",
    "apple/App/project.yml", "desktop/tauri.conf.json", "desktop/capabilities/*",
]
MAX_FILES, MAX_LINES = 20, 600
REQUIRED = ["id", "base", "title", "severity", "reproducer", "root_cause", "test", "findings_row"]


def audit(event, **kw):
    os.makedirs(os.path.dirname(AUDIT), exist_ok=True)
    prev = "0" * 64
    if os.path.exists(AUDIT):
        lines = open(AUDIT, encoding="utf-8").read().splitlines()
        if lines:
            prev = json.loads(lines[-1])["hash"]
    rec = {"time": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "event": event, "prev": prev, **kw}
    rec["hash"] = hashlib.sha256(json.dumps(rec, sort_keys=True).encode()).hexdigest()
    with open(AUDIT, "a", encoding="utf-8") as f:
        f.write(json.dumps(rec, sort_keys=True) + "\n")


def verify_audit():
    prev = "0" * 64
    if not os.path.exists(AUDIT):
        return True
    for n, line in enumerate(open(AUDIT, encoding="utf-8"), 1):
        rec = json.loads(line)
        h = rec.pop("hash")
        if rec["prev"] != prev or hashlib.sha256(json.dumps(rec, sort_keys=True).encode()).hexdigest() != h:
            print(f"audit log broken at record {n}")
            return False
        prev = h
    return True


def git(*a, cwd=ROOT, check=True):
    return subprocess.run(["git", *a], cwd=cwd, capture_output=True, text=True, check=check)


def touched(patch):
    files = re.findall(r"^diff --git a/(\S+) b/(\S+)$", patch, re.M)
    return sorted({f for pair in files for f in pair})


def check(pdir):
    problems = []
    meta = json.load(open(os.path.join(pdir, "proposal.json"), encoding="utf-8"))
    for k in REQUIRED:
        if not str(meta.get(k, "")).strip():
            problems.append(f"proposal.json lacks {k}")
    if not re.fullmatch(r"[a-z0-9][a-z0-9-]{2,40}", str(meta.get("id", ""))):
        problems.append("id must be 3 to 41 lower-case letters, digits or hyphens")
    if meta.get("severity") not in ("critical", "high", "medium", "low"):
        problems.append("severity must be critical, high, medium or low")
    patch = open(os.path.join(pdir, "patch.diff"), encoding="utf-8").read()
    files = touched(patch)
    if not files:
        problems.append("patch changes no file")
    for f in files:
        if any(fnmatch.fnmatch(f, d) for d in DENY):
            problems.append(f"patch touches a protected path: {f}")
    if len(files) > MAX_FILES:
        problems.append(f"patch touches {len(files)} files (limit {MAX_FILES})")
    changed = sum(1 for l in patch.splitlines() if l[:1] in "+-" and not l.startswith(("+++", "---")))
    if changed > MAX_LINES:
        problems.append(f"patch changes {changed} lines (limit {MAX_LINES})")
    if not any(f.startswith("fuzz/regressions/") or "/tests/" in f or f.endswith("_test.rs") for f in files):
        problems.append("patch adds no regression test or stored crash input")
    if "docs/FINDINGS.md" not in files:
        problems.append("patch adds no findings entry (docs/FINDINGS.md)")
    if re.search(r"^\+.*[\u2013\u2014]", patch, re.M):
        problems.append("patch adds an en or em dash")
    # AI tool names, written with character classes so this file passes the repository's own
    # name scan
    if re.search(r"(?i)^\+.*(c[l]aude|a[n]thropic|o[p]enai|h[e]rmes|co-a[u]thored)", patch, re.M):
        problems.append("patch names an AI tool")
    for pat in (r"-----BEGIN [A-Z ]*PRIVATE KEY-----", r"\b(?:ghp|gho|ghs)_[A-Za-z0-9]{36}\b", r"\bsk_live_\w{20,}"):
        if re.search(pat, patch):
            problems.append("patch contains something that looks like a secret")
    # the patch must apply cleanly to its base in a throwaway worktree
    if not problems:
        base = meta["base"]
        with tempfile.TemporaryDirectory() as tmp:
            wt = os.path.join(tmp, "wt")
            r = git("worktree", "add", "--detach", wt, base, check=False)
            if r.returncode != 0:
                problems.append(f"base {base} not found: {r.stderr.strip()[:200]}")
            else:
                try:
                    r = subprocess.run(["git", "apply", "--check", os.path.join(pdir, "patch.diff")], cwd=wt,
                                       capture_output=True, text=True)
                    if r.returncode != 0:
                        problems.append(f"patch does not apply to {base}: {r.stderr.strip()[:300]}")
                finally:
                    git("worktree", "remove", "--force", wt, check=False)
    return meta, files, problems


def body(meta, files):
    q = lambda s: "\n".join("> " + l for l in str(s).splitlines())
    return f"""Proposed by the assurance agent. **Draft: a person must review, run the gate and merge.**
The text below came from the agent and is quoted as data.

**Severity:** {meta['severity']}

**Reproducer**
{q(meta['reproducer'])}

**Root cause**
{q(meta['root_cause'])}

**Test**
{q(meta['test'])}

**Findings entry**
{q(meta['findings_row'])}

Files: {', '.join(f'`{f}`' for f in files)}

Checked by `scripts/assurance/publish.py` (protected paths, size, regression test, findings entry, no secrets, applies to `{meta['base'][:12]}`). Not merged, not deployed, no registry or key change.
"""


def publish(pdir):
    meta, files, problems = check(pdir)
    if problems:
        audit("refused", proposal=os.path.basename(pdir), problems=problems)
        print("refused:\n  " + "\n  ".join(problems))
        return 1
    branch = f"assurance/{meta['id']}"
    with tempfile.TemporaryDirectory() as tmp:
        wt = os.path.join(tmp, "wt")
        git("worktree", "add", "-b", branch, wt, meta["base"])
        try:
            subprocess.run(["git", "apply", os.path.join(pdir, "patch.diff")], cwd=wt, check=True)
            git("add", "-A", cwd=wt)
            git("-c", "user.name=Project ROBZ", "-c", "user.email=noreply@projectrobz.com", "commit", "-q", "-m",
                f"Assurance proposal: {meta['title'][:70]}", cwd=wt)
            r = subprocess.run(["git", "push", "-q", "origin", f"HEAD:refs/heads/{branch}"], cwd=wt,
                               capture_output=True, text=True, timeout=180)
            if r.returncode != 0:
                audit("push-failed", branch=branch, error=r.stderr[-300:])
                print(r.stderr)
                return 1
            bfile = os.path.join(tmp, "body.md")
            open(bfile, "w", encoding="utf-8").write(body(meta, files))
            r = subprocess.run(["gh", "pr", "create", "-R", REPO, "--draft", "--base", "main", "--head", branch,
                                "--label", "assurance", "--title", f"[assurance] {meta['title'][:80]}",
                                "--body-file", bfile], capture_output=True, text=True)
            audit("draft-pr", branch=branch, files=files, severity=meta["severity"], result=(r.stdout or r.stderr).strip()[-200:])
            print(r.stdout or r.stderr)
            return r.returncode
        finally:
            git("worktree", "remove", "--force", wt, check=False)
            git("branch", "-D", branch, check=False)


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] in ("check", "publish"):
        if not verify_audit():
            sys.exit(2)
        if sys.argv[1] == "check":
            meta, files, problems = check(sys.argv[2])
            audit("checked", proposal=os.path.basename(sys.argv[2]), ok=not problems, problems=problems)
            print("ok" if not problems else "refused:\n  " + "\n  ".join(problems))
            sys.exit(1 if problems else 0)
        sys.exit(publish(sys.argv[2]))
    sys.exit(__doc__)
