#!/usr/bin/env python3
"""Fuzzing bookkeeping and crash triage (docs/ASSURANCE.md). Runs inside the fuzzing
container, standard library only.

  assurance.py record-run TARGET LOG   append one run's statistics to history/runs.jsonl
  assurance.py record-cov TARGET       append line coverage of our code to history/coverage.jsonl
  assurance.py triage                  reproduce, bucket, minimize and classify new crashes

Triage treats every crash input and every log line as untrusted data: nothing read from them
is executed or used as an instruction; they are only hashed, matched against fixed patterns
and copied as files.
"""
import glob
import hashlib
import json
import os
import re
import subprocess
import sys
import time

DATA = "/data"
TRIPLE = "x86_64-unknown-linux-gnu"
NIGHTLY = os.environ.get("NIGHTLY", "nightly")
REPO_REGRESSIONS = "/src/fuzz/regressions"


def now():
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def append(path, rec):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "a", encoding="utf-8") as f:
        f.write(json.dumps(rec, sort_keys=True) + "\n")


def record_run(target, log):
    text = open(log, encoding="utf-8", errors="replace").read()
    stat = {k: int(v) for k, v in re.findall(r"^stat::(\w+):\s+(\d+)", text, re.M)}
    last = re.findall(r"^#(\d+)\s+\w+\s+cov: (\d+) ft: (\d+) corp: (\d+)/", text, re.M)
    crashed = bool(re.search(r"Test unit written to|==\d+==ERROR|panicked at", text))
    rec = {
        "time": now(), "target": target,
        "execs": stat.get("number_of_executed_units"), "execs_per_sec": stat.get("average_exec_per_sec"),
        "new_units": stat.get("new_units_added"), "peak_rss_mb": stat.get("peak_rss_mb"),
        "cov_edges": int(last[-1][1]) if last else None, "features": int(last[-1][2]) if last else None,
        "corpus": int(last[-1][3]) if last else None, "crashed": crashed,
        "exit": (re.findall(r"^exit (\d+)", text, re.M) or [None])[-1],
    }
    append(f"{DATA}/history/runs.jsonl", rec)
    print(json.dumps(rec))


def llvm_cov():
    sysroot = subprocess.run(["rustc", f"+{NIGHTLY}", "--print", "sysroot"], capture_output=True, text=True).stdout.strip()
    return f"{sysroot}/lib/rustlib/{TRIPLE}/bin/llvm-cov"


def record_cov(target):
    prof = f"/src/fuzz/coverage/{target}/coverage.profdata"
    bins = glob.glob(f"/target/{TRIPLE}/coverage/{TRIPLE}/release/{target}") or glob.glob(f"/target/**/coverage/**/release/{target}", recursive=True)
    if not (os.path.exists(prof) and bins):
        sys.exit(f"no coverage data for {target}")
    out = subprocess.run([llvm_cov(), "export", "-summary-only", f"-instr-profile={prof}", bins[0],
                          "-ignore-filename-regex=(/usr/local/cargo/|/rustc/|/src/fuzz/|third_party/)"],
                         capture_output=True, text=True, check=True).stdout
    files = json.loads(out)["data"][0]["files"]
    crates = {}
    for f in files:
        m = re.search(r"/crates/([^/]+)/", f["filename"])
        if not m:
            continue
        c = crates.setdefault(m.group(1), [0, 0])
        c[0] += f["summary"]["lines"]["covered"]
        c[1] += f["summary"]["lines"]["count"]
    cov, tot = sum(c[0] for c in crates.values()), sum(c[1] for c in crates.values())
    corpus = len(os.listdir(f"{DATA}/corpus/{target}")) if os.path.isdir(f"{DATA}/corpus/{target}") else 0
    rec = {"time": now(), "target": target, "lines_covered": cov, "lines_in_reached_files": tot,
           "corpus": corpus, "by_crate": {k: {"covered": v[0], "lines": v[1]} for k, v in sorted(crates.items())}}
    append(f"{DATA}/history/coverage.jsonl", rec)
    print(json.dumps({k: rec[k] for k in ("target", "lines_covered", "lines_in_reached_files", "corpus")}))


# ---------------------------------------------------------------- triage

# Severity by what the failing check protects. Fixed rules, so every severity has a stated reason.
RULES = [
    (r"altered content accepted|accepted an envelope the device never sent|enrollment link for another institution accepted|altered enrollment secret accepted",
     "critical", "A signed object that was altered was accepted: a forgery could make a phone vouch for a scammer."),
    (r"AddressSanitizer: (heap-buffer-overflow|stack-buffer-overflow|heap-use-after-free|double-free|global-buffer-overflow|stack-use-after)",
     "critical", "Memory corruption reachable from outside input: may be exploitable for code execution on the device or service."),
    (r"erasure not verified|receipt signature does not verify",
     "high", "The erasure guarantee failed: inspected content may remain in memory, or a receipt is not genuine."),
    (r"control item (refused|misjudged)",
     "high", "One hostile input disabled protection for later items (the gate refuses or misjudges ordinary messages)."),
    (r"AddressSanitizer|LeakSanitizer",
     "medium", "Memory error reported by the sanitizer; reachable from outside input."),
    (r"libFuzzer: timeout|libFuzzer: out-of-memory|malloc limit|rss limit",
     "medium", "Outside input makes a check hang or exhaust memory: the item goes unchecked and the app may be killed."),
    (r"panicked at",
     "medium", "Outside input crashes the parser: the app or service stops checking (denial of protection)."),
]


def classify(out):
    for pat, sev, why in RULES:
        if re.search(pat, out):
            return sev, why
    return "low", "Unclassified failure; read the log."


def signature(target, out):
    kind = "unknown"
    loc = ""
    m = re.search(r"panicked at ([^\n]+?):(\d+):\d+:\n([^\n]*)", out)
    if m:
        kind = "panic"
        loc = f"{m.group(1)}:{m.group(2)} {re.sub(r'[0-9]+', 'N', m.group(3))[:120]}"
    else:
        m = re.search(r"SUMMARY: (\w+Sanitizer: [\w-]+)", out) or re.search(r"ERROR: libFuzzer: ([\w-]+)", out)
        if m:
            kind = m.group(1)
    # the first frames inside our own crates
    frames = re.findall(r"(?:at |in )(?:/src/)?(crates/[\w-]+/src/[\w/]+\.rs):\d+", out)
    ours = []
    for f in frames:
        if f not in ours:
            ours.append(f)
    key = "|".join([target, kind, loc] + ours[:3])
    return hashlib.sha256(key.encode()).hexdigest()[:12], kind, loc, ours[:5]


def binary(target):
    b = f"/target/{TRIPLE}/release/{target}"
    if not os.path.exists(b):
        subprocess.run(["cargo", f"+{NIGHTLY}", "fuzz", "build", "--features", "libfuzzer", "--target-dir", "/target", target],
                       cwd="/src/fuzz", check=True)
    return b


def reproduce(target, path):
    env = dict(os.environ, RUST_BACKTRACE="1")
    try:
        p = subprocess.run([binary(target), "-runs=1", "-timeout=30", "-rss_limit_mb=2048", path],
                           capture_output=True, text=True, errors="replace", env=env, timeout=600)
        return p.returncode, (p.stdout + p.stderr)
    except subprocess.TimeoutExpired:
        return -1, "ERROR: libFuzzer: timeout (triage wall clock)"


def replay_native(target, path):
    """Seconds for one run of the input on the stable compiler without sanitizers."""
    p = subprocess.run(["cargo", "run", "-q", "--release", "--bin", "fuzz-seeds", "--", "replay", target, path],
                       cwd="/src/fuzz", capture_output=True, text=True, timeout=1800)
    m = re.search(r"in ([0-9.]+) s", p.stdout)
    return float(m.group(1)) if m else None


def minimize(target, path, out_path):
    subprocess.run(["cargo", f"+{NIGHTLY}", "fuzz", "tmin", "--features", "libfuzzer", "--target-dir", "/target",
                    "-r", "1000", target, path, "--", f"-exact_artifact_path={out_path}"],
                   cwd="/src/fuzz", capture_output=True, text=True, timeout=1800)
    return os.path.exists(out_path)


FINDING = """| F-? | Fuzzing, target `{target}` (signature {sig}) | {why} Reproduce: `scripts/fuzz.sh test` with `fuzz/regressions/{target}/{sig}`, or `/target/{triple}/release/{target} <input>` in the fuzzing image. Failure: {kind} {loc}. First frames in our code: {frames} | Open. Severity {sev} (rule-based triage, to be confirmed by a person) |"""


def triage():
    seen_path = f"{DATA}/triage/seen.json"
    os.makedirs(f"{DATA}/triage", exist_ok=True)
    seen = json.load(open(seen_path)) if os.path.exists(seen_path) else {}
    buckets = {}
    for path in sorted(glob.glob(f"{DATA}/crashes/*/*")):
        target = path.split("/")[-2]
        name = os.path.basename(path)
        if not re.match(r"(crash|oom|timeout|leak|slow-unit)-", name):
            continue
        digest = hashlib.sha256(open(path, "rb").read()).hexdigest()
        if digest in seen:
            continue
        code, out = reproduce(target, path)
        if code == 0:
            seen[digest] = {"target": target, "result": "did not reproduce", "file": name}
            append(f"{DATA}/triage/not-reproduced.jsonl", {"time": now(), "target": target, "file": name})
            continue
        sig, kind, loc, frames = signature(target, out)
        sev, why = classify(out)
        native = None
        if "timeout" in kind or "out-of-memory" in kind:
            # sanitizer builds run many times slower; time the same input without them
            native = replay_native(target, path)
            if native is not None and native < 2.0:
                sev, why = "low", f"Slow only under the sanitizer build: {native:.2f} s without it. Not a product hang; the harness input limit may need lowering."
        bdir = f"{DATA}/buckets/{sig}"
        new = not os.path.isdir(bdir)
        os.makedirs(bdir, exist_ok=True)
        rep_path = f"{bdir}/report.json"
        rep = json.load(open(rep_path)) if os.path.exists(rep_path) else {
            "signature": sig, "target": target, "kind": kind, "location": loc, "frames": frames,
            "severity": sev, "why": why, "native_seconds": native, "first_seen": now(), "count": 0,
            "known_regression": os.path.exists(f"{REPO_REGRESSIONS}/{target}/{sig}")}
        rep["count"] += 1
        rep["last_seen"] = now()
        if new:
            open(f"{bdir}/input", "wb").write(open(path, "rb").read())
            open(f"{bdir}/log.txt", "w").write(out[-20000:])
            rep["minimized"] = minimize(target, path, f"{bdir}/minimized")
            # the proposal a person (or the fix agent) turns into a pull request
            pdir = f"{DATA}/proposals/{sig}"
            os.makedirs(pdir, exist_ok=True)
            src = f"{bdir}/minimized" if rep["minimized"] else f"{bdir}/input"
            open(f"{pdir}/regression-input", "wb").write(open(src, "rb").read())
            open(f"{pdir}/findings-row.md", "w").write(FINDING.format(
                target=target, sig=sig, why=why, kind=kind, loc=loc or "-", sev=sev, triple=TRIPLE,
                frames=", ".join(f"`{f}`" for f in frames) or "none in our crates") + "\n")
            json.dump({"signature": sig, "target": target, "severity": sev, "why": why,
                       "regression_path": f"fuzz/regressions/{target}/{sig}",
                       "steps": ["copy regression-input to regression_path",
                                 "find the root cause from log.txt and the frames",
                                 "fix it; scripts/fuzz.sh test must pass",
                                 "add findings-row.md to docs/FINDINGS.md with the next F-number",
                                 "open a draft pull request; a person reviews and merges"]},
                      open(f"{pdir}/proposal.json", "w"), indent=2)
        json.dump(rep, open(rep_path, "w"), indent=2)
        seen[digest] = {"target": target, "signature": sig, "file": name}
        buckets[sig] = rep
    json.dump(seen, open(seen_path, "w"), indent=1)
    all_reports = [json.load(open(p)) for p in glob.glob(f"{DATA}/buckets/*/report.json")]
    for r in all_reports:
        # a stored regression input in the repository means a person has dealt with it;
        # `resolution` in report.json is a person's note (fixed, harness mistake, ...)
        r["regression_in_repo"] = os.path.exists(f"{REPO_REGRESSIONS}/{r['target']}/{r['signature']}")
    open_reports = [r for r in all_reports if not r["regression_in_repo"]]
    summary = {"time": now(), "distinct_crashes": len(all_reports), "new_this_run": len(buckets),
               "open": len(open_reports),
               "open_by_severity": {s: sum(1 for r in open_reports if r["severity"] == s) for s in ("critical", "high", "medium", "low")}}
    json.dump({"summary": summary, "buckets": all_reports}, open(f"{DATA}/triage/summary.json", "w"), indent=2)
    print(json.dumps(summary))
    for r in sorted(all_reports, key=lambda r: ["critical", "high", "medium", "low"].index(r["severity"])):
        state = r.get("resolution") or ("regression stored" if r["regression_in_repo"] else "OPEN")
        print(f"{r['severity']:8} {r['signature']} {r['target']:16} x{r['count']} [{state}] {r['kind']} {r['location'][:80]}")


if __name__ == "__main__":
    a = sys.argv[1:]
    if a[:1] == ["record-run"]:
        record_run(a[1], a[2])
    elif a[:1] == ["record-cov"]:
        record_cov(a[1])
    elif a[:1] == ["triage"]:
        triage()
    else:
        sys.exit(__doc__)
