# Continuous assurance

How Sentinel finds bugs and vulnerabilities in its own code before anyone else does, and how
automated helpers are kept on a short leash while doing it. Part A of the assurance brief.

The rule over all of it: **agents propose, people merge.** No automated step merges, deploys,
publishes to the registry or touches a signing key. Everything an agent produces arrives as a
draft pull request with the reproducer, the root cause, a test and a findings entry, and a
person decides.

Status words as elsewhere: **Built** (in the repository and run), **Partial**, **GAP** (not done,
with what closes it).

## 1. Coverage-guided fuzzing

| Item | Status |
|---|---|
| libFuzzer targets for every parser that reads outside bytes | **Built**: 15 targets in `fuzz/` (table below) |
| Seed corpus from real formats and edge cases | **Built**: `fuzz-seeds corpus`, from the fixture's signed objects, real email header shapes (multipart, quoted-printable, base64, nested messages, forged `Authentication-Results`), IDN and userinfo URLs, real QR codes, a binary HTTP request and a real oblivious request |
| Crashes deduplicated | **Built**: `fuzz/assurance.py triage` buckets by failure kind, location and the first frames in our crates |
| Every crash becomes a regression test | **Built**: the minimized input goes to `fuzz/regressions/<target>/<signature>`; `cargo test` in `fuzz/` (stable compiler, no libFuzzer) replays all of them |
| Per-target coverage over time | **Built**: `scripts/fuzz.sh cov` appends line coverage of our crates per target to `history/coverage.jsonl`; every run's executions, edges and corpus size go to `history/runs.jsonl` |
| Running continuously | **Partial**: `scripts/fuzz.sh loop SECS` runs, triages and measures coverage daily until a `STOP` file appears. It runs on this development PC when started; there is no dedicated runner yet (GAP, section 6) |

Targets and what each one asserts beyond "no panic":

| Target | Input | Extra invariant |
|---|---|---|
| `engine_item` | raw item JSON, as apps and the share sheet deliver it | afterwards the engine still delivers an ordinary text, and every receipt is signed and read back with zero residue |
| `engine_text` | free text on every channel (texts, chat, email, links, QR payloads, pasted and screenshot text) | same |
| `engine_surfaces` | actions, store pages, caller checks, safe codes, alert kinds, call audio | same |
| `mail_raw` | raw RFC 5322 and MIME through the patched mail parser, then the engine | same |
| `imap_server` | whatever an IMAP server replies, through a whole Inbox Check session (`sentinel_mail::imap`) | no message handed back is larger than the response cap |
| `links` | URLs, domains, numbers, enrollment and guardian pairing links | a signed enrollment link is accepted only for Harbor with the exact signed secret |
| `qr_image` | greyscale images through the QR decoder the desktop uses | |
| `registry` | signed registry releases | accepted only if the signed content is exactly what the root signed |
| `beacon_stop` | contact beacons and emergency stop notices | same |
| `sender_pass` | Sender Passes | same |
| `advisories` | threat advisories | same |
| `guardian` | sealed guardian alerts, including summaries with range proofs | only envelopes the paired device sealed may open |
| `range_proof` | Bulletproofs range proofs from untrusted bytes | |
| `ohttp` | oblivious HTTP: hostile bytes at the gateway, hostile binary HTTP inside a valid encryption, hostile responses at the device | |
| `ffi_boundary` | the UniFFI surface the apps call (18 entry points), with the allocator the apps use | |

All signed objects come from `fuzz/fixture.json`, made once with fuzzing-only keys, so a stored
crash reproduces in any later run. No app, service or registry release trusts those keys.

The targets run in a Linux container (`fuzz/Dockerfile`: the pinned stable compiler, a pinned
nightly, cargo-fuzz 0.13.2). After the one-time `fetch`, fuzz runs have **no network at all**
(`--network none`), no keys beyond the fixture, and no customer data; memory and CPU are capped.

```
scripts/fuzz.sh image && scripts/fuzz.sh fetch && scripts/fuzz.sh seed
scripts/fuzz.sh run 300          # five minutes per target
scripts/fuzz.sh triage
scripts/fuzz.sh test             # replay every stored crash on the stable compiler
```

Results of the first campaign: section 7.

## 2. Security scanning on every change and nightly

`python scripts/assurance/scan.py all` (standard library only; exits 1 when a person is needed).
Each check compares with a committed baseline in `assurance/baselines/`; a change to a baseline is
part of the pull request, so a person sees and approves it.

| Check | What it does | Status |
|---|---|---|
| `secrets` | private key blocks, cloud, GitHub, Stripe, Slack, Google and Twilio tokens, secret-looking assignments, key files; `--history` scans all of git history | **Built**. Allowlist `assurance/secrets-allowlist.txt`, one reason per line |
| `unsafe` | every `unsafe` in our Rust needs a `SAFETY` comment; new undocumented ones fail; lists crates that could `forbid(unsafe_code)` | **Built**. All 55 sites documented (F-20, fixed; the review found F-24); the baseline is empty, so any new undocumented one fails |
| `surface` | Android permissions, exported components, intent filters, backup and cleartext settings, network security config; iPhone entitlements, extension points, usage descriptions, privacy manifest; browser extension permissions and CSP; desktop CSP and capabilities | **Built**. Any drift fails until a person updates the baseline |
| `storage` | world-readable files, WebView bridges, trust-all certificate code, backups, secrets in plain preferences or `UserDefaults`, disabled App Transport Security, `eval` in the extension, disabled TLS checks | **Built**, rule-based |
| `sbom` | CycloneDX 1.5 SBOM of the Rust workspaces and Android libraries (`assurance/sbom.cdx.json`), licence policy, dependency diff | **Built**. Android licences come from their POMs: GAP |
| `cbom` | which cryptography is used where, with crate versions (`assurance/cbom.json`), diffed | **Built** |
| `advisories` | known vulnerabilities, unsound and unmaintained crates and yanked versions in both Rust workspaces (`cargo audit` against the RustSec database; the local copy when the latest cannot be fetched, with a note). Each one present must be reviewed in `assurance/advisories-reviewed.json` with a reason, an action and a review-by date; an unreviewed or expired one fails | **Built** on this PC (cargo-audit installed). First run: FINDINGS F-23. The Android app's release runtime libraries (the 84 in `scripts/notices/android-libraries.json`) are checked against the OSV database (`api.osv.dev`; only names and versions are sent; an unreachable database is reported as not checked, never as clean). GAP: cargo-audit in the scan image through the egress proxy (section 5); the browser extension's test-only npm packages |
| `notices` | each app's open-source notices (`android/app/src/main/assets/third-party-notices.txt`, `apple/App/Notices/`, `desktop/third-party-notices.txt`) match the third-party code built into it: Rust crates for every target the app ships to, from `cargo metadata`, with each crate's own licence and notice files (the standard SPDX text where a crate ships none), and on Android the release runtime libraries with licences from their Maven POMs. Shown in each app under "Open-source licences" | **Built** (`scripts/notices/generate.py`; `--android-libraries` refreshes the Android list from Gradle, and the check fails when the Android build files changed since). The iPhone screen is not yet run (CI) |
| Strict lints | `clippy -D warnings` in the gate | **Built** (existing gate); a stricter pedantic set is GAP |
| Mobile analyzers | Android lint in the gate | **Built** for Android; iPhone static analysis needs Xcode, so CI (paused until 2027-01-01) |

Certificate pinning: the apps do not pin TLS certificates. Everything a device trusts (registry,
beacons, passes, stop notices, advisories) is signed and checked on the device, so a hostile
TLS endpoint can withhold data but not forge it. The scan reports the missing pin-set as a note,
not a failure.

## 3. Mutation testing

`.cargo/mutants.toml` lists the security-critical files: registry verification, signatures and
passes (`sentinel-trust`), claims and proof of origin, beacons, advisories, safe codes, the
scam-chain interlock (`sentinel-core`), range proofs (`sentinel-zk`, guardian summaries) and the
erasure gate (`sentinel-erasure`). 1,107 mutants in all: 189 in `sentinel-trust`, 595 in
`sentinel-core`, 160 in `sentinel-zk`, 163 in `sentinel-erasure`.

```
cargo mutants -p sentinel-trust -j 2 --timeout 300 --output <dir>
```

A surviving mutant (`MISSED`) is a test gap. Results so far: section 7.

## 4. Triage and fix agents

Two halves, kept apart on purpose:

**Triage (built, no model).** `fuzz/assurance.py triage` reproduces each crash, deduplicates it,
minimizes it (`cargo fuzz tmin`), classifies severity by fixed rules with the reason written
out, and writes a proposal folder: the minimized input, a draft findings row and the steps.
Severity rules:

| Severity | When |
|---|---|
| Critical | an altered signed object was accepted; or memory corruption (out-of-bounds, use after free) |
| High | the erasure check failed, or one input disabled protection for later items |
| Medium | a panic, hang or memory exhaustion on outside input (the item goes unchecked) |
| Low | anything else, for a person to read |

**Fix agent (harness built; model not chosen).** `scripts/assurance/brief.py` turns a proposal
into the agent's brief: the rules first, then the evidence inside fences labelled as data, with
control characters removed and a size limit. The agent works in a throwaway checkout and writes
`patch.diff` and `proposal.json`.

**Publisher (built, no model).** `scripts/assurance/publish.py` is the only step that touches
GitHub. The agent never holds a credential. The publisher refuses a patch that touches the
registry, keys, signing, CI, the assurance scripts and baselines, the fuzz fixture, app
manifests or signed documents; that lacks a regression test or a findings entry; that is larger
than 20 files or 600 lines; that contains a secret, a dash or an AI tool's name; or that does not
apply to its base. Otherwise it pushes `assurance/<id>` and opens a **draft** pull request
labelled `assurance`, with the agent's text quoted as data. It cannot merge.

Every publisher action is appended to an audit log in which each record carries the SHA-256 of
the one before, so a removed or edited record is detected (`publish.py` refuses to run on a
broken log). This detects tampering by a later process; it does not stop someone with full
control of this PC.

Prompt injection: crash inputs, logs, dependency code, issue text and crawled pages are data.
The triage step only hashes, pattern-matches and copies them; the brief fences them and says so
before showing them; the publisher quotes the agent's text and enforces its rules in ordinary
code, so an agent talked into misbehaving still cannot merge, push another branch or touch a
protected path.

## 5. The agent sandbox

| Requirement | How | Status |
|---|---|---|
| No production keys, secrets or customer data | containers mount only the source and fuzz data; the only keys are the fuzzing fixture's | **Built** for fuzzing and triage |
| Network egress allowlisted | `scripts/assurance/egress.sh up`: an internal Docker network with no route out, plus a proxy that forwards only to hosts in `assurance/egress/allowlist.txt` and logs every request. Tested: crates.io reached through the proxy; example.com refused by the proxy; crates.io refused without it | **Built**. Fuzz runs use no network at all |
| Short-lived token scoped to one repository | the agent has none; the publisher uses the owner's `gh` login today | **GAP**: a fine-grained token or GitHub App for `mkallberg21/Sentinel` only (pull requests and contents), expiring in 7 days, held by the publisher alone. Owner decision |
| Agent cannot reach `main` | the publisher pushes only `assurance/*` | **Partial**: `main` has no branch protection, so any credential that can push could push there. Owner decision: a ruleset limiting pushes to `main` to the owner |
| Full audit log of agent actions | publisher log (chained), proxy log, container output | **Built** for publisher and proxy; capture of the model session is part of the model decision |

## 6. What needs an owner decision

1. **Where it runs around the clock.** Today everything runs on this development PC, which other
   work shares. Options: a small always-on Linux machine or cloud VM for fuzzing and nightly
   scans; or the CI runners once Actions return on 2027-01-01 (nightly only, not 24/7).
2. **Which model the fix agent uses**, and that the egress allowlist gets its API host.
3. **A repository token for the publisher** and a ruleset on `main` (section 5).
4. **Licence review** of the MPL-2.0 dependencies (UniFFI, and the CSS parser and `option-ext`
   pulled in by the desktop app): file-level copyleft, normally fine for unmodified use. The
   apps now carry open-source notices that list each MPL-2.0 component with its source address
   and say it is used unmodified (`notices` check); counsel should confirm that wording
   satisfies MPL-2.0 section 3.2 before launch.

## 7. First results (16 December 2026)

All on this development PC, in the container capped at 3 CPUs, with the address sanitizer on.

**Fuzzing.** Two campaigns of 5 minutes per target: all 14 targets, then the 6 slowest again
after a speed fix. 854,608 inputs in all; 2 distinct crashes.

| Target | Inputs per second | Edges reached | Corpus |
|---|---|---|---|
| `engine_item` | 19 | 6,512 | 344 |
| `engine_text` | 5 | 7,391 | 296 |
| `engine_surfaces` | 16 | 8,932 | 436 |
| `mail_raw` | 10 | 9,496 | 618 |
| `links` | 48 | 1,444 | 269 |
| `qr_image` | 62 | 1,308 | 377 |
| `registry` | 76 | 3,550 | 423 |
| `beacon_stop` | 83 | 2,486 | 421 |
| `sender_pass` | 303 | 2,088 | 707 |
| `advisories` | 476 | 2,271 | 979 |
| `guardian` | 1,097 | 2,664 | 829 |
| `range_proof` | 226 | 3,513 | 628 |
| `ohttp` | 230 | 1,893 | 188 |
| `ffi_boundary` | 24 | 11,435 | 730 |
| `imap_server` (17 December, two 15-minute runs) | 24 | 1,594 | 516 |

| Crash | Triage said | What it was | Now |
|---|---|---|---|
| `qr_image` d2692931204c | medium: panic on outside input | A real defect in the QR decoder the desktop uses (rqrr 0.11.0): a crafted 37 by 37 image panics it | **Fixed**, F-22: the desktop catches it and still zeroes the screenshot; input stored as a regression |
| `guardian` b0a445fdbb53 | **critical**: an envelope the device never sent was accepted | A mistake in the fuzz target, not in Sentinel: the fuzzer changed one hex digit to upper case, which decodes to the same ciphertext, and the target compared text instead of bytes | Target fixed to compare bytes; input stored as a regression |
| `imap_server` 6c9830ebefd0 (17 December) | medium: panic on outside input | A real defect in the IMAP response parser the new Inbox Check client uses (imap-proto 0.17.0): an 8-bit byte after a response code panics it | **Fixed** before merge, F-25: the client masks 8-bit bytes outside literals; second run of 22,160 inputs found nothing; input stored as a regression |
| `engine_surfaces` (timeout) | not reproduced | 2 seconds of call audio took over 10 s under the sanitizer and 0.63 s without it | Target limited to half a second of audio; triage now times every hang without the sanitizer before calling it a product hang |

The second row is why severity from fixed rules is only a starting point: a person read the
input before anything was reported as a vulnerability.

The engine targets are slow (5 to 19 inputs a second) because every input runs the whole check
through the erasure gate under the sanitizer. The first campaign also built a fresh engine per
input (1 to 3 a second); one engine now serves 512 inputs, with the receipt of every input and
an ordinary control text every 64 inputs checked. Hours, not minutes, per target are needed
before these numbers mean much; that is what the continuous runner is for.

**Mutation testing, `sentinel-trust`.** 189 mutants in 2 hours: 129 caught, 25 did not compile,
**35 survived** with the crate's own tests (21% of those that compiled). Many of the 35 are
probably caught by `sentinel-core`'s tests, which exercise passes, stops and the registry
end to end; a second run with both crates' tests is in progress and will be added here. One
survivor was a real gap and is closed (F-21): the classical half of a hybrid signature could
have stopped binding the body without any test noticing.

**Scans.** No secrets in tracked files (two allowlisted test fixtures). 55 `unsafe` sites with
no `SAFETY` comment (F-20; since documented, and F-24 fixed). No insecure storage or transport pattern. App surfaces,
749 dependencies and 9 cryptographic assets recorded as baselines. 14 MPL-2.0 dependencies
await licence review (section 6). The iPhone app had no privacy manifest; it now has two (docs/APP-PRIVACY.md), and
`surface` records what each declares.
