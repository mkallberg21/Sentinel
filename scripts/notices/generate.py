#!/usr/bin/env python3
"""Open-source notices for each app, from the dependencies actually built into it.

  python scripts/notices/generate.py            write the notices files
  python scripts/notices/generate.py --check    exit 1 if any file is out of date
  python scripts/notices/generate.py --android-libraries
                                                 refresh the Android library list from Gradle
                                                 (needs JAVA_HOME and the Android SDK)

Rust crates come from `cargo metadata` for every target the app ships to, following normal
dependencies only (build scripts and procedural macros are not in the app). Licence and
notice files are copied from each crate's package; a crate that ships none gets the
standard text of its licence from scripts/notices/<SPDX id>.txt. Standard library only.
"""
import hashlib
import json
import os
import re
import subprocess
import sys
import urllib.request

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
HERE = os.path.dirname(os.path.abspath(__file__))
LIB_LIST = os.path.join(HERE, "android-libraries.json")
GRADLE_INPUTS = ["android/app/build.gradle.kts", "android/build.gradle.kts", "android/settings.gradle.kts"]

APPS = {
    "android": {
        "title": "Sentinel for Android",
        "out": "android/app/src/main/assets/third-party-notices.txt",
        "manifest_dir": ".", "root": "sentinel-ffi", "features": [],
        "targets": ["aarch64-linux-android", "x86_64-linux-android"],
        "android_libraries": True,
    },
    "iphone": {
        "title": "Sentinel for iPhone",
        "out": "apple/App/Notices/third-party-notices.txt",
        "manifest_dir": ".", "root": "sentinel-ffi", "features": ["mail"],
        "targets": ["aarch64-apple-ios", "aarch64-apple-ios-sim", "x86_64-apple-ios"],
    },
    "desktop": {
        "title": "Sentinel for desktop (Windows, macOS, Linux)",
        "out": "desktop/third-party-notices.txt",
        "manifest_dir": "desktop", "root": "sentinel-desktop", "features": [],
        "targets": ["x86_64-pc-windows-msvc", "x86_64-pc-windows-gnu", "aarch64-apple-darwin",
                    "x86_64-apple-darwin", "x86_64-unknown-linux-gnu"],
    },
}

LICENCE_FILE = re.compile(r"^(LICEN[CS]E|COPYING|NOTICE|COPYRIGHT|UNLICENSE)([-_.].*)?$", re.I)
# preference when an expression offers a choice and the crate ships no licence file
PREFER = ["MIT", "Apache-2.0", "BSD-3-Clause", "BSD-2-Clause", "ISC", "Zlib", "Unicode-3.0", "Unlicense",
          "BSL-1.0", "0BSD", "CC0-1.0", "MPL-2.0"]


def shipped_crates(app):
    """(name, version) -> package, the union over the app's targets."""
    out = {}
    for target in app["targets"]:
        cmd = ["cargo", "metadata", "--format-version", "1", "--locked", "--filter-platform", target]
        if app["features"]:
            cmd += ["--features", ",".join(app["features"])]
        meta = json.loads(subprocess.run(cmd, cwd=os.path.join(ROOT, app["manifest_dir"]), capture_output=True,
                                         text=True, check=True).stdout)
        pkgs = {p["id"]: p for p in meta["packages"]}
        nodes = {n["id"]: n for n in meta["resolve"]["nodes"]}
        start = next(i for i, p in pkgs.items() if p["name"] == app["root"])
        seen, stack = set(), [start]
        while stack:
            i = stack.pop()
            if i in seen:
                continue
            seen.add(i)
            for d in nodes[i]["deps"]:
                if not any(k["kind"] is None for k in d["dep_kinds"]):
                    continue  # dev and build dependencies are not in the app
                p = pkgs[d["pkg"]]
                if any("proc-macro" in t["kind"] for t in p["targets"]):
                    continue  # runs in the compiler, not in the app
                stack.append(d["pkg"])
        for i in seen:
            p = pkgs[i]
            if p["source"]:  # our own crates are not third-party
                out[(p["name"], p["version"])] = p
    return out


def spdx_ids(expr):
    return [x for x in re.split(r"[\s()/]+|\bOR\b|\bAND\b|\bWITH\b", expr or "") if x and x not in ("OR", "AND", "WITH")]


def standard_texts(expr):
    """Texts for a crate that ships no licence file: the preferred alternative of an OR,
    every part of an AND."""
    expr = (expr or "").replace("/", " OR ")
    alts = [a.strip(" ()") for a in re.split(r"\bOR\b", expr)]
    def ids(a):
        return [x for x in spdx_ids(a)]
    best = min(alts, key=lambda a: max((PREFER.index(i) if i in PREFER else 99) for i in ids(a)) if ids(a) else 99)
    texts = []
    for i in ids(best):
        path = os.path.join(HERE, f"{i}.txt")
        if not os.path.exists(path):
            raise SystemExit(f"no standard text for {i} (licence {expr}); add scripts/notices/{i}.txt from SPDX")
        texts.append((f"{i} (standard text)", open(path, encoding="utf-8").read()))
    return texts


def crate_texts(p):
    d = os.path.dirname(p["manifest_path"])
    files = sorted(f for f in os.listdir(d) if LICENCE_FILE.match(f) and os.path.isfile(os.path.join(d, f)))
    texts = [(f, open(os.path.join(d, f), encoding="utf-8", errors="replace").read()) for f in files]
    if not texts:
        texts = standard_texts(p.get("license"))
        authors = ", ".join(p.get("authors") or []) or "the authors listed at the repository below"
        texts.insert(0, ("Copyright", f"Copyright (c) {authors}\n"))
    return texts


def android_libraries():
    if not os.path.exists(LIB_LIST):
        return None, "Android library list not generated yet (run with --android-libraries)"
    data = json.load(open(LIB_LIST, encoding="utf-8"))
    if data.get("gradle_inputs") != gradle_hash():
        return data, "Android build files changed since the library list was made (run with --android-libraries)"
    return data, None


def gradle_hash():
    h = hashlib.sha256()
    for f in GRADLE_INPUTS:
        p = os.path.join(ROOT, f)
        if os.path.exists(p):
            h.update(f.encode() + b"\0" + open(p, "rb").read().replace(b"\r\n", b"\n"))
    return h.hexdigest()


# libraries offered under a choice of licences: the one Sentinel uses
CHOSEN = {("net.java.dev.jna", "jna"): "Apache-2.0 (JNA is offered under LGPL-2.1-or-later or Apache-2.0; used under Apache-2.0)"}
REPOS = ["https://dl.google.com/android/maven2", "https://repo1.maven.org/maven2"]


def pom_text(g, a, v):
    """The POM from the Gradle cache, else from Google Maven or Maven Central (Gradle does not
    download POMs for libraries it resolves from Gradle module metadata)."""
    cache = os.path.join(os.path.expanduser("~"), ".gradle", "caches", "modules-2", "files-2.1", g, a, v)
    if os.path.isdir(cache):
        for dp, _, fs in os.walk(cache):
            for f in fs:
                if f.endswith(".pom"):
                    return open(os.path.join(dp, f), encoding="utf-8", errors="replace").read()
    for repo in REPOS:
        url = f"{repo}/{g.replace('.', '/')}/{a}/{v}/{a}-{v}.pom"
        try:
            with urllib.request.urlopen(url, timeout=30) as r:
                return r.read().decode("utf-8", "replace")
        except Exception:
            continue
    return ""


def pom_licences(g, a, v, depth=0):
    t = pom_text(g, a, v)
    lic = [" ".join(n.split()) for n in re.findall(r"<license>\s*<name>([^<]+)</name>", t)]
    if lic or depth >= 3:
        return lic
    parent = re.search(r"<parent>(.*?)</parent>", t, re.S)
    if not parent:
        return []
    get = lambda tag: (re.search(rf"<{tag}>([^<]+)</{tag}>", parent.group(1)) or [None, ""])[1].strip()
    return pom_licences(get("groupId"), get("artifactId"), get("version"), depth + 1)


def refresh_android_libraries():
    """Release runtime libraries of the app, with licences from their Maven POM files."""
    gw = "gradlew.bat" if os.name == "nt" else "./gradlew"
    r = subprocess.run([os.path.join(ROOT, "android", gw) if os.name == "nt" else gw, ":app:dependencies",
                        "--configuration", "releaseRuntimeClasspath", "-q", "--no-daemon"],
                       cwd=os.path.join(ROOT, "android"), capture_output=True, text=True)
    if r.returncode:
        raise SystemExit(r.stderr[-2000:])
    coords = set()
    for line in r.stdout.splitlines():
        m = re.search(r"[+\\]--- ([\w.\-]+):([\w.\-]+):([\w.\-]+)(?: -> ([\w.\-]+))?", line)
        if m and not line.rstrip().endswith("(n)"):
            coords.add((m.group(1), m.group(2), m.group(4) or m.group(3)))
    libs = []
    for g, a, v in sorted(coords):
        lic = pom_licences(g, a, v)
        if (g, a) in CHOSEN:
            lic = [CHOSEN[(g, a)]]
        libs.append({"library": f"{g}:{a}:{v}", "licences": lic or ["unknown (no licence in POM; see the project)"]})
    data = {"gradle_inputs": gradle_hash(), "libraries": libs}
    with open(LIB_LIST, "w", encoding="utf-8", newline="\n") as h:
        h.write(json.dumps(data, indent=1) + "\n")
    print(f"{len(libs)} Android libraries written to {os.path.relpath(LIB_LIST, ROOT)}")


def render(name, app):
    crates = shipped_crates(app)
    lines = [
        f"{app['title']}: open-source software notices",
        "",
        "Sentinel includes the open-source software listed below. Each component is used under",
        "the licence shown, and the licence and notice texts follow the list. Components under",
        "the Mozilla Public License 2.0 are used unmodified; their source code is available at",
        "the addresses given and from crates.io.",
        "",
        f"Generated by scripts/notices/generate.py from the dependencies built into this app",
        "(normal dependencies for every target it ships to).",
        "",
        f"== Rust components ({len(crates)}) ==",
        "",
    ]
    groups = {}
    for (n, v), p in sorted(crates.items()):
        src = p.get("repository") or f"https://crates.io/crates/{n}/{v}"
        lines.append(f"{n} {v}: {p.get('license') or 'see texts'}; {src}")
        for fname, text in crate_texts(p):
            # texts that differ only in spacing or line breaks are shown once
            key = hashlib.sha256(" ".join(text.split()).encode()).hexdigest()
            g = groups.setdefault(key, {"text": text.strip(), "who": []})
            g["who"].append(f"{n} {v} ({fname})")
    if app.get("android_libraries"):
        data, problem = android_libraries()
        if problem:
            raise SystemExit(problem)
        lines += ["", f"== Android libraries ({len(data['libraries'])}) ==", ""]
        needs = set()
        for lib in data["libraries"]:
            lines.append(f"{lib['library']}: {', '.join(lib['licences'])}")
            for l in lib["licences"]:
                if "apache" in l.lower():
                    needs.add("Apache-2.0")
                elif "mit" in l.lower():
                    needs.add("MIT")
                elif "bsd" in l.lower():
                    needs.add("BSD-3-Clause")
        for i in sorted(needs):
            text = open(os.path.join(HERE, f"{i}.txt"), encoding="utf-8").read().strip()
            key = hashlib.sha256(" ".join(text.split()).encode()).hexdigest()
            groups.setdefault(key, {"text": text, "who": []})["who"].append(f"Android libraries under {i}")
    lines += ["", "== Licence and notice texts ==", ""]
    for g in sorted(groups.values(), key=lambda g: g["who"][0]):
        lines.append("-" * 72)
        lines.append("Applies to: " + "; ".join(sorted(g["who"])))
        lines.append("-" * 72)
        lines.append(g["text"])
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"


def main():
    if "--android-libraries" in sys.argv:
        refresh_android_libraries()
    check = "--check" in sys.argv
    stale = []
    for name, app in APPS.items():
        text = render(name, app)
        path = os.path.join(ROOT, app["out"])
        old = open(path, encoding="utf-8").read() if os.path.exists(path) else None
        if old == text:
            print(f"  {name}: up to date ({app['out']})")
            continue
        if check:
            stale.append(app["out"])
            continue
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8", newline="\n") as h:
            h.write(text)
        print(f"  {name}: written {app['out']} ({len(text) // 1024} KB)")
    if stale:
        print("  out of date: " + ", ".join(stale) + " (run python scripts/notices/generate.py)")
        sys.exit(1)


if __name__ == "__main__":
    main()
