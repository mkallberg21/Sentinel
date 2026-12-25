#!/usr/bin/env python3
"""Continuous security scan (docs/ASSURANCE.md). Standard library only; runs on every change
and nightly.

  scan.py secrets [--history]   leaked keys and tokens in tracked files (or all of git history)
  scan.py unsafe                every `unsafe` in our Rust has a SAFETY comment
  scan.py surface               app permissions, exported components, extension and desktop
                                policy, compared with assurance/baselines/surface.json
  scan.py storage               insecure storage and transport patterns in the app code
  scan.py sbom                  regenerate assurance/sbom.cdx.json, check licences, diff
  scan.py cbom                  regenerate assurance/cbom.json (cryptography in use), diff
  scan.py notices               the apps' open-source notices match the dependencies built
                                into them (scripts/notices/generate.py --check)
  scan.py advisories            known vulnerabilities and unmaintained or unsound crates
                                (cargo audit, both workspaces); each one must be reviewed in
                                assurance/advisories-reviewed.json, and reviews expire
  scan.py all                   everything above; exit 1 if anything needs a person
  scan.py <check> --accept      write the current state as the new baseline (a person reviews
                                the diff in the pull request)

Every file read is data. Nothing in it is executed or followed as an instruction.
"""
import fnmatch
import json
import urllib.request
import os
import plistlib
import re
import datetime
import subprocess
import sys

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
BASE = os.path.join(ROOT, "assurance")
ACCEPT = "--accept" in sys.argv


def rel(p):
    return os.path.relpath(p, ROOT).replace("\\", "/")


def tracked():
    out = subprocess.run(["git", "-C", ROOT, "ls-files", "-z"], capture_output=True, check=True).stdout
    return [f for f in out.decode("utf-8", "replace").split("\0") if f]


def read(f):
    try:
        with open(os.path.join(ROOT, f), encoding="utf-8", errors="replace") as h:
            return h.read()
    except (IsADirectoryError, FileNotFoundError):
        return ""


def baseline_diff(name, current):
    """Compare with the committed baseline; with --accept, replace it."""
    path = os.path.join(BASE, "baselines", name)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    text = json.dumps(current, indent=2, sort_keys=True) + "\n"
    if ACCEPT or not os.path.exists(path):
        with open(path, "w", encoding="utf-8", newline="\n") as h:
            h.write(text)
        print(f"  baseline written: {rel(path)}")
        return []
    old = json.load(open(path, encoding="utf-8"))
    return diff(old, current)


def diff(old, new, path=""):
    out = []
    if isinstance(old, dict) and isinstance(new, dict):
        for k in sorted(set(old) | set(new)):
            p = f"{path}/{k}"
            if k not in old:
                out.append(f"added   {p}: {json.dumps(new[k])[:160]}")
            elif k not in new:
                out.append(f"removed {p}: {json.dumps(old[k])[:160]}")
            else:
                out += diff(old[k], new[k], p)
    elif isinstance(old, list) and isinstance(new, list):
        so, sn = {json.dumps(x, sort_keys=True) for x in old}, {json.dumps(x, sort_keys=True) for x in new}
        out += [f"added   {path}[]: {x[:160]}" for x in sorted(sn - so)]
        out += [f"removed {path}[]: {x[:160]}" for x in sorted(so - sn)]
    elif old != new:
        out.append(f"changed {path}: {json.dumps(old)[:80]} -> {json.dumps(new)[:80]}")
    return out


# ---------------------------------------------------------------- secrets

SECRET_PATTERNS = [
    ("private key block", r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----"),
    ("AWS access key", r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    ("GitHub token", r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}\b|\bgithub_pat_[A-Za-z0-9_]{60,}\b"),
    ("Stripe live key", r"\b(?:sk|rk)_live_[A-Za-z0-9]{20,}\b"),
    ("Stripe webhook secret", r"\bwhsec_[A-Za-z0-9]{24,}\b"),
    ("Slack token", r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b"),
    ("Google API key", r"\bAIza[0-9A-Za-z_\-]{35}\b"),
    ("Twilio key", r"\bSK[0-9a-f]{32}\b"),
    ("Runpod or other API key in assignment",
     r"(?i)\b(?:api[_-]?key|secret|token|password|passwd)\b\s*[:=]\s*[\"'][A-Za-z0-9_\-+/=]{24,}[\"']"),
]
KEY_FILES = ["*.pem", "*.p12", "*.pfx", "*.jks", "*.keystore", "*.key", ".env", "*.env", "id_rsa*", "id_ed25519*"]


def allowlist():
    path = os.path.join(BASE, "secrets-allowlist.txt")
    rules = []
    if os.path.exists(path):
        for line in open(path, encoding="utf-8"):
            line = line.strip()
            if line and not line.startswith("#"):
                rules.append(line.split()[0])
    return rules


def allowed(f, rules):
    return any(fnmatch.fnmatch(f, r) for r in rules)


def scan_secrets():
    rules = allowlist()
    hits = []
    if "--history" in sys.argv:
        log = subprocess.run(["git", "-C", ROOT, "log", "--all", "-p", "--no-color", "--format=commit %H"],
                             capture_output=True).stdout.decode("utf-8", "replace")
        commit, f = "", ""
        for line in log.splitlines():
            if line.startswith("commit "):
                commit = line[7:15]
            elif line.startswith("+++ b/"):
                f = line[6:]
            elif line.startswith("+") and not allowed(f, rules):
                for name, pat in SECRET_PATTERNS:
                    if re.search(pat, line):
                        hits.append(f"{name}: {f} (commit {commit})")
    else:
        for f in tracked():
            if allowed(f, rules):
                continue
            base = os.path.basename(f)
            if any(fnmatch.fnmatch(base, k) for k in KEY_FILES):
                hits.append(f"key or secrets file committed: {f}")
            text = read(f)
            for n, line in enumerate(text.splitlines(), 1):
                for name, pat in SECRET_PATTERNS:
                    if re.search(pat, line):
                        hits.append(f"{name}: {f}:{n}")
    return hits


# ---------------------------------------------------------------- unsafe

def scan_unsafe():
    hits, per_crate = [], {}
    for f in tracked():
        if not f.endswith(".rs") or f.startswith(("third_party/", "fuzz/")):
            continue
        lines = read(f).splitlines()
        for i, line in enumerate(lines):
            code = line.split("//")[0]
            if not re.search(r"\bunsafe\s*(\{|fn\b|impl\b|extern\b)", code):
                continue
            crate = f.split("/")[1] if f.startswith("crates/") else f.split("/")[0]
            per_crate[crate] = per_crate.get(crate, 0) + 1
            context = "\n".join(lines[max(0, i - 6):i + 1])
            if not re.search(r"SAFETY:|# Safety", context):
                hits.append({"file": f, "code": line.strip()[:100]})
    forbid = []
    for d in sorted(os.listdir(os.path.join(ROOT, "crates"))):
        lib = os.path.join(ROOT, "crates", d, "src", "lib.rs")
        main = os.path.join(ROOT, "crates", d, "src", "main.rs")
        top = lib if os.path.exists(lib) else main
        if d not in per_crate and os.path.exists(top) and "forbid(unsafe_code)" not in read(rel(top)):
            forbid.append(d)
    print(f"  unsafe blocks per crate: {json.dumps(per_crate, sort_keys=True)}")
    if forbid:
        print(f"  crates with no unsafe that could add #![forbid(unsafe_code)]: {', '.join(forbid)}")
    print(f"  unsafe without a SAFETY comment: {len(hits)} (tracked in assurance/baselines/unsafe.json; new ones fail)")
    d = baseline_diff("unsafe.json", sorted(hits, key=lambda x: (x["file"], x["code"])))
    return [f"unsafe change (a new one needs a SAFETY comment): {x}" for x in d if x.startswith("added")]


# ---------------------------------------------------------------- app surface

def android_surface():
    import xml.etree.ElementTree as ET
    A = "{http://schemas.android.com/apk/res/android}"
    out = {}
    for f in tracked():
        if not f.endswith("AndroidManifest.xml"):
            continue
        root = ET.fromstring(read(f))
        app = root.find("application")
        comps = []
        if app is not None:
            for c in app:
                if c.tag not in ("activity", "service", "receiver", "provider", "activity-alias"):
                    continue
                filters = []
                for fl in c.findall("intent-filter"):
                    filters.append(sorted([a.get(A + "name") for a in fl.findall("action")] +
                                          [f"scheme:{d.get(A + 'scheme')}" for d in fl.findall("data") if d.get(A + "scheme")]))
                comps.append({"tag": c.tag, "name": c.get(A + "name"), "exported": c.get(A + "exported"),
                              "permission": c.get(A + "permission"), "filters": filters})
        out[f] = {
            "permissions": sorted(p.get(A + "name") for p in root.findall("uses-permission")),
            "features": sorted(f"{p.get(A + 'name')} required={p.get(A + 'required')}" for p in root.findall("uses-feature")),
            "application": {k: app.get(A + k) for k in ("allowBackup", "usesCleartextTraffic", "networkSecurityConfig",
                                                       "debuggable", "fullBackupContent", "dataExtractionRules")}
            if app is not None else {},
            "components": comps,
        }
    for f in tracked():
        if f.endswith("network_security_config.xml"):
            t = read(f)
            out[f] = {"cleartext_permitted": re.findall(r'cleartextTrafficPermitted="(\w+)"', t),
                      "pin_set": "<pin-set" in t, "domains": sorted(re.findall(r"<domain[^>]*>([^<]+)<", t))}
    return out


def ios_surface():
    out = {}
    for f in tracked():
        if f.endswith("project.yml") and f.startswith("apple/"):
            t = read(f)
            out[f] = {
                "entitlements": sorted(set(re.findall(r"(com\.apple\.[\w.-]+):", t))),
                "extension_points": sorted(set(re.findall(r"NSExtensionPointIdentifier:\s*([\w.-]+)", t))),
                "usage_descriptions": sorted(set(re.findall(r"(NS\w+UsageDescription)", t))),
                "url_schemes": sorted(set(re.findall(r"CFBundleURLSchemes:\s*\[([^\]]*)\]", t))),
                "arbitrary_loads": "NSAllowsArbitraryLoads" in t,
            }
        if f.endswith(".xcprivacy"):
            try:
                m = plistlib.loads(read(f).encode("utf-8"))
            except Exception as e:  # a broken manifest is itself a finding
                out[f] = {"privacy_manifest": f"unreadable: {e}"}
                continue
            out[f] = {
                "tracking": m.get("NSPrivacyTracking"),
                "tracking_domains": m.get("NSPrivacyTrackingDomains", []),
                "collected": sorted(f"{c.get('NSPrivacyCollectedDataType')} linked={c.get('NSPrivacyCollectedDataTypeLinked')}"
                                    f" tracking={c.get('NSPrivacyCollectedDataTypeTracking')}"
                                    for c in m.get("NSPrivacyCollectedDataTypes", [])),
                "required_reason_apis": sorted(f"{a.get('NSPrivacyAccessedAPIType')}: {','.join(a.get('NSPrivacyAccessedAPITypeReasons', []))}"
                                               for a in m.get("NSPrivacyAccessedAPITypes", [])),
            }
    out["privacy_manifest_present"] = any(f.endswith(".xcprivacy") for f in tracked())
    return out


def extension_surface():
    out = {}
    for f in tracked():
        if f.endswith("manifest.json") and f.startswith("browser-extension/"):
            m = json.loads(read(f))
            out[f] = {k: m.get(k) for k in ("manifest_version", "permissions", "host_permissions", "optional_permissions",
                                            "content_security_policy", "externally_connectable",
                                            "web_accessible_resources", "content_scripts")}
    for f in tracked():
        if f == "desktop/tauri.conf.json":
            c = json.loads(read(f))
            out[f] = {"csp": c.get("app", {}).get("security", {}).get("csp")}
        if f.startswith("desktop/capabilities/") and f.endswith(".json"):
            c = json.loads(read(f))
            out[f] = {"permissions": c.get("permissions"), "windows": c.get("windows")}
    return out


def scan_surface():
    cur = {"android": android_surface(), "ios": ios_surface(), "extension_and_desktop": extension_surface()}
    d = baseline_diff("surface.json", cur)
    notes = []
    if not cur["ios"].get("privacy_manifest_present"):
        notes.append("note: no PrivacyInfo.xcprivacy in the iPhone app (App Store privacy manifest, docs/APP-PRIVACY.md)")
    for f, v in cur["android"].items():
        if isinstance(v, dict) and "pin_set" in v and not v["pin_set"] and "debug" not in f:
            notes.append(f"note: {f} has no certificate pin-set (devices trust signatures on every object instead; see docs/ASSURANCE.md)")
    for n in notes:
        print("  " + n)
    return [f"surface drift (needs a person to approve by updating the baseline): {x}" for x in d]


# ---------------------------------------------------------------- storage and transport

STORAGE_RULES = [
    ("android", r"MODE_WORLD_(?:READABLE|WRITEABLE)", "world-readable file or preferences"),
    ("android", r"setJavaScriptEnabled\(true\)", "WebView JavaScript enabled"),
    ("android", r"addJavascriptInterface", "WebView JavaScript bridge"),
    ("android", r"checkServerTrusted\s*\([^)]*\)\s*\{\s*\}", "TrustManager that trusts every certificate"),
    ("android", r"HostnameVerifier\s*\{[^}]*true", "hostname verifier that accepts every host"),
    ("android", r"android:allowBackup=\"true\"", "app data included in backups"),
    ("android", r"putString\(\s*\"[^\"]*(?:secret|token|password|key)[^\"]*\"", "secret-named value written to plain preferences"),
    ("apple", r"NSAllowsArbitraryLoads", "App Transport Security disabled"),
    ("apple", r"kSecAttrAccessibleAlways\b", "Keychain item readable while locked"),
    ("apple", r"\.set\([^,]+,\s*forKey:\s*\"[^\"]*(?:secret|token|password|key)[^\"]*\"", "secret-named value written to UserDefaults"),
    ("browser-extension", r"\beval\(|new Function\(", "dynamic code in the extension"),
    ("browser-extension", r"innerHTML\s*=", "innerHTML assignment (check the value is not page content)"),
    ("desktop", r"danger_accept_invalid_certs|dangerous\(\)", "TLS certificate checks disabled"),
    ("crates", r"danger_accept_invalid_certs|dangerous\(\)", "TLS certificate checks disabled"),
]


def scan_storage():
    found = []
    for f in tracked():
        if "/test" in f or "/androidTest/" in f or f.startswith("third_party/"):
            continue
        for area, pat, what in STORAGE_RULES:
            if not f.startswith(area) or not f.endswith((".kt", ".java", ".xml", ".swift", ".yml", ".js", ".rs")):
                continue
            for n, line in enumerate(read(f).splitlines(), 1):
                if re.search(pat, line):
                    found.append({"file": f, "what": what, "line": line.strip()[:120]})
    d = baseline_diff("storage.json", sorted(found, key=lambda x: (x["file"], x["what"], x["line"])))
    return [f"insecure storage or transport pattern (needs review): {x}" for x in d]


# ---------------------------------------------------------------- SBOM and licences

ALLOWED = {"MIT", "Apache-2.0", "BSD-2-Clause", "BSD-3-Clause", "ISC", "Zlib", "Unicode-3.0", "Unicode-DFS-2016",
           "CC0-1.0", "0BSD", "BSL-1.0", "CDLA-Permissive-2.0", "MIT-0", "Unlicense", "LicenseRef-Proprietary"}
REVIEW = {"MPL-2.0", "OpenSSL", "LGPL-2.1", "LGPL-3.0", "LGPL-2.1-or-later", "LGPL-3.0-or-later"}


def licence_ok(expr):
    """An SPDX expression is acceptable if one alternative is entirely allowed."""
    if not expr:
        return "unknown"
    for alt in re.split(r"\s+OR\s+|/", expr.replace("(", "").replace(")", "")):
        parts = [p.strip() for p in re.split(r"\s+AND\s+", alt)]
        parts = [re.sub(r"\s+WITH\s+.*", "", p) for p in parts]
        if all(p in ALLOWED for p in parts):
            return "ok"
    if any(p.strip() in REVIEW for p in re.split(r"\s+(?:OR|AND)\s+|/", expr.replace("(", "").replace(")", ""))):
        return "review"
    return "denied"


def cargo_components(manifest):
    r = subprocess.run(["cargo", "metadata", "--format-version", "1", "--locked", "--manifest-path", manifest],
                       capture_output=True, text=True, cwd=ROOT)
    if r.returncode != 0:
        return None, r.stderr[-400:]
    meta = json.loads(r.stdout)
    return [{"type": "library", "name": p["name"], "version": p["version"],
             "purl": f"pkg:cargo/{p['name']}@{p['version']}",
             "licenses": [{"expression": p.get("license") or "NOASSERTION"}]}
            for p in meta["packages"] if p.get("source")], None


def gradle_components():
    comps = []
    t = read("android/app/build.gradle.kts")
    for g, a, v in re.findall(r'implementation\(\s*(?:platform\()?"([\w.\-]+):([\w.\-]+):([\w.\-@]+)"', t):
        comps.append({"type": "library", "name": f"{g}:{a}", "version": v.split("@")[0],
                      "purl": f"pkg:maven/{g}/{a}@{v.split('@')[0]}", "licenses": [{"expression": "NOASSERTION"}]})
    return comps


def scan_sbom():
    problems, comps = [], []
    for m in ("Cargo.toml", "desktop/Cargo.toml"):
        c, err = cargo_components(os.path.join(ROOT, m))
        if c is None:
            problems.append(f"cargo metadata failed for {m}: {err}")
            continue
        for x in c:
            x["properties"] = [{"name": "sentinel:workspace", "value": m}]
        comps += c
    comps += gradle_components()
    uniq = {}
    for c in comps:
        uniq.setdefault(c["purl"], c)
    comps = sorted(uniq.values(), key=lambda c: c["purl"])
    for c in comps:
        expr = c["licenses"][0]["expression"]
        if c["purl"].startswith("pkg:maven/"):
            continue  # licences for Android libraries come from their POMs: GAP, see docs/ASSURANCE.md
        verdict = licence_ok(expr if expr != "NOASSERTION" else "")
        if verdict != "ok":
            problems.append(f"licence {verdict}: {c['name']} {c['version']} ({expr})")
    bom = {"bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1,
           "metadata": {"component": {"type": "application", "name": "sentinel"}}, "components": comps}
    path = os.path.join(BASE, "sbom.cdx.json")
    os.makedirs(BASE, exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as h:
        h.write(json.dumps(bom, indent=1, sort_keys=True) + "\n")
    print(f"  {len(comps)} components written to {rel(path)}")
    d = baseline_diff("sbom-components.json", sorted(c["purl"] for c in comps))
    for x in d:
        print(f"  dependency change: {x}")
    hard = [p for p in problems if not p.startswith("licence review")]
    review = sorted(p for p in problems if p.startswith("licence review"))
    for r in review:
        print(f"  awaiting licence review (docs/ASSURANCE.md): {r[len('licence review: '):]}")
    d = baseline_diff("licence-reviews.json", review)
    return hard + [f"new licence to review: {x}" for x in d if x.startswith("added")]


# ---------------------------------------------------------------- CBOM

CRYPTO = [
    # (algorithm, crate, purpose, use pattern). Patterns find the files that use each one.
    ("ECDSA P-256 with SHA-256", "p256", "signatures: institution keys, Sender Pass, beacon, receipts, device keys",
     r"ecdsa::|SigningKey|VerifyingKey|sig::verify|KeyPair::generate"),
    ("ECDH P-256", "p256", "guardian alert sealing, caller verification", r"ecdh::|diffie_hellman"),
    ("ML-DSA-65 and ML-DSA-87 (FIPS 204)", "fips204", "post-quantum half of the registry root signature", r"fips204|ml_dsa"),
    ("SHA-256", "sha2", "hashes, commitments, key ids", r"Sha256|sha2::|sha256\("),
    ("HMAC-SHA-256", "hmac", "key derivation, beacon tokens, tags, fingerprints", r"Hmac<|hmac256|HmacSha256"),
    ("AES-256-GCM", "aes-gcm", "guardian alert and secret sealing", r"Aes256Gcm|aes_gcm"),
    ("HPKE: X25519, HKDF-SHA-256, AES-128-GCM (RFC 9180)", "ohttp", "Oblivious HTTP requests",
     r"ohttp::|Kem::X25519Sha256"),
    ("Pedersen commitments and Bulletproofs over Ristretto255", "bulletproofs", "guardian summary range proofs",
     r"bulletproofs::|RangeProof|sentinel_zk::(prove|verify)"),
    ("Salted HMAC rounds for the caller code word", "hmac", "caller code word", r"code_word"),
]


def scan_cbom():
    rs = [f for f in tracked() if f.endswith(".rs") and not f.startswith(("third_party/", "fuzz/"))]
    lock = read("Cargo.lock") + read("desktop/Cargo.lock")
    assets = []
    for alg, crate, purpose, pat in CRYPTO:
        files = sorted({f for f in rs if re.search(pat, read(f))})
        versions = sorted(set(re.findall(rf'name = "{re.escape(crate)}"\nversion = "([^"]+)"', lock)))
        assets.append({"algorithm": alg, "crate": crate, "versions": versions, "purpose": purpose, "used_in": files})
    path = os.path.join(BASE, "cbom.json")
    os.makedirs(BASE, exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as h:
        h.write(json.dumps({"format": "sentinel-cbom/v1", "assets": assets}, indent=1) + "\n")
    print(f"  {len(assets)} cryptographic assets written to {rel(path)}")
    d = baseline_diff("cbom.json", assets)
    return [f"cryptography change (needs a person): {x}" for x in d]


# ---------------------------------------------------------------- advisories


def cargo_audit(workspace):
    """cargo audit as JSON for one workspace. Uses the local advisory database when the
    latest cannot be fetched, and says so."""
    cwd = os.path.join(ROOT, workspace)
    notes = []
    for extra in ([], ["--no-fetch"]):
        try:
            r = subprocess.run(["cargo", "audit", "--json", "-q", *extra], cwd=cwd, capture_output=True, timeout=600)
        except FileNotFoundError:
            return None, ["cargo audit is not installed (cargo install cargo-audit --locked)"]
        except subprocess.TimeoutExpired:
            notes.append("cargo audit timed out")
            continue
        try:
            return json.loads(r.stdout.decode("utf-8", "replace")), notes
        except ValueError:
            notes.append(f"advisory database not updated ({workspace or '.'}); used the local copy")
    return None, notes + [f"cargo audit gave no result for {workspace or '.'}"]


def osv_android():
    """Known vulnerabilities in the Android app's release runtime libraries (the list the
    notices check keeps, scripts/notices/android-libraries.json), from the OSV database
    (api.osv.dev, which carries the GitHub advisories for Maven). Only library names and
    versions are sent. Returns ([(library, advisory id, summary)], note) or (None, why)."""
    path = os.path.join(ROOT, "scripts", "notices", "android-libraries.json")
    try:
        libs = [x["library"] for x in json.load(open(path, encoding="utf-8"))["libraries"]]
    except (OSError, ValueError, KeyError) as e:
        return None, f"Android library list unreadable ({e})"
    queries = []
    for lib in libs:
        g, a, v = lib.split(":")
        queries.append({"package": {"name": f"{g}:{a}", "ecosystem": "Maven"}, "version": v})
    try:
        req = urllib.request.Request("https://api.osv.dev/v1/querybatch", data=json.dumps({"queries": queries}).encode(),
                                     headers={"content-type": "application/json"})
        results = json.load(urllib.request.urlopen(req, timeout=60))["results"]
        found = []
        for lib, res in zip(libs, results):
            for v in res.get("vulns", []):
                detail = json.load(urllib.request.urlopen(f"https://api.osv.dev/v1/vulns/{v['id']}", timeout=60))
                found.append((lib, v["id"], detail.get("summary") or detail.get("details", "")[:90]))
    except Exception as e:  # network or service failure: say so, never report "none found"
        return None, f"OSV database not reachable ({type(e).__name__})"
    return found, f"{len(libs)} Android libraries checked against OSV, {len(found)} advisories"


def scan_advisories():
    path = os.path.join(BASE, "advisories-reviewed.json")
    reviewed = {r["id"]: r for r in json.load(open(path, encoding="utf-8"))["reviewed"]} if os.path.exists(path) else {}
    today = datetime.date.today().isoformat()
    problems, seen = [], set()
    for ws in ("", "desktop"):
        report, notes = cargo_audit(ws)
        for n in notes:
            print(f"  note: {n}")
        if report is None:
            problems.append(f"advisories not checked for {ws or 'the main workspace'}: {notes[-1]}")
            continue
        found = [("vulnerability", v) for v in report["vulnerabilities"]["list"]]
        found += [(kind, w) for kind, ws_ in report.get("warnings", {}).items() for w in ws_ if w.get("advisory")]
        for kind, v in found:
            a, pkg = v["advisory"], v["package"]
            key = (a["id"], pkg["name"], pkg["version"])
            if key in seen:
                continue
            seen.add(key)
            r = reviewed.get(a["id"])
            where = f"{a['id']} {pkg['name']} {pkg['version']} ({kind}): {a['title'][:90]}"
            if r is None:
                problems.append(f"advisory not reviewed (needs a person): {where}")
            elif r.get("review_by", "") < today:
                problems.append(f"advisory review expired {r.get('review_by')} (needs a person): {where}")
            else:
                print(f"  reviewed, {r['verdict']} until {r['review_by']}: {where}")
        # yanked crates carry no advisory; a lockfile update usually fixes them
        for w in report.get("warnings", {}).get("yanked", []):
            p = w["package"]
            problems.append(f"yanked crate in {ws or 'main'} Cargo.lock: {p['name']} {p['version']}")
    android, note = osv_android()
    if android is None:
        problems.append(f"advisories not checked for the Android libraries: {note}")
    else:
        print(f"  note: {note}")
        for lib, vid, summary in android:
            key = (vid, lib, "")
            if key in seen:
                continue
            seen.add(key)
            r = reviewed.get(vid)
            where = f"{vid} {lib} (Android): {summary[:90]}"
            if r is None:
                problems.append(f"advisory not reviewed (needs a person): {where}")
            elif r.get("review_by", "") < today:
                problems.append(f"advisory review expired {r.get('review_by')} (needs a person): {where}")
            else:
                print(f"  reviewed, {r['verdict']} until {r['review_by']}: {where}")
    live = {k[0] for k in seen}
    for gone in sorted(set(reviewed) - live):
        print(f"  no longer present, remove the review: {gone}")
    return problems


# ---------------------------------------------------------------- notices


def scan_notices():
    r = subprocess.run([sys.executable, os.path.join(ROOT, "scripts", "notices", "generate.py"), "--check"],
                       capture_output=True, text=True)
    for line in r.stdout.splitlines():
        print(line)
    if r.returncode:
        detail = (r.stdout.strip().splitlines() or r.stderr.strip().splitlines() or ["failed"])[-1]
        return [f"open-source notices out of date (needs regenerating and review): {detail.strip()}"]
    return []


CHECKS = {"secrets": scan_secrets, "unsafe": scan_unsafe, "surface": scan_surface, "storage": scan_storage,
          "sbom": scan_sbom, "cbom": scan_cbom, "advisories": scan_advisories,
          "notices": scan_notices}

if __name__ == "__main__":
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    which = list(CHECKS) if args[:1] == ["all"] else args
    if not which or any(w not in CHECKS for w in which):
        sys.exit(__doc__)
    total = 0
    report = {}
    for w in which:
        print(f"== {w}")
        hits = CHECKS[w]()
        report[w] = hits
        for h in hits:
            print("  " + h)
        print(f"  {len(hits)} item(s) need a person")
        total += len(hits)
    out = os.environ.get("SENTINEL_SCAN_REPORT")
    if out:
        with open(out, "w", encoding="utf-8") as h:
            json.dump(report, h, indent=2)
    sys.exit(1 if total and not ACCEPT else 0)
