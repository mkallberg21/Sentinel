#!/usr/bin/env bash
# Coverage-guided fuzzing in a Linux container (docs/ASSURANCE.md).
#
#   scripts/fuzz.sh image                 build the fuzzing image (needs network)
#   scripts/fuzz.sh fetch                 download crates into the cache volume (needs network)
#   scripts/fuzz.sh fixture               make fuzz/fixture.json once (fuzzing-only keys and signed objects)
#   scripts/fuzz.sh seed                  write the seed corpus from fuzz/fixture.json
#   scripts/fuzz.sh run SECS [TARGET...]  fuzz each target for SECS seconds (no network)
#   scripts/fuzz.sh triage                reproduce, bucket, minimize and classify crashes
#   scripts/fuzz.sh cov [TARGET...]       line coverage of our code per target, appended to history
#   scripts/fuzz.sh test                  replay stored crash inputs on the stable compiler
#   scripts/fuzz.sh loop SECS             run, triage and (daily) coverage until stopped
#
# Fuzz data (corpus, crashes, logs, history) lives in $SENTINEL_FUZZ_DATA, default
# $LOCALAPPDATA/sentinel-tools/fuzz, outside the repository. Runs after `fetch` have no
# network at all. FUZZ_CPUS and FUZZ_MEM cap the container (default 2 CPUs, 4 GB).
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
data="${SENTINEL_FUZZ_DATA:-${LOCALAPPDATA:-$HOME}/sentinel-tools/fuzz}"
img=sentinel-fuzz:1
mkdir -p "$data"
native() { if command -v cygpath >/dev/null; then cygpath -m "$1"; else echo "$1"; fi; }
SRC="$(native "$root")"
DATA="$(native "$data")"

dock() {
  local net="$1"; shift
  docker run --rm --ulimit memlock=-1:-1 --cpus "${FUZZ_CPUS:-2}" --memory "${FUZZ_MEM:-4g}" \
    --network "$net" --security-opt no-new-privileges \
    -v "$SRC:/src" -v "$DATA:/data" \
    -v sentinel-fuzz-cargo:/usr/local/cargo/registry -v sentinel-fuzz-target:/target \
    -e CARGO_TARGET_DIR=/target -e CARGO_NET_OFFLINE="$([ "$net" = none ] && echo true || echo false)" \
    -w /src/fuzz "$img" bash -c "$*"
}
targets() {
  if [ $# -gt 0 ]; then echo "$@"; else
    sed -n 's/^name = "\([a-z_]*\)"$/\1/p' "$root/fuzz/Cargo.toml" | grep -v '^sentinel_fuzz$\|^fuzz-seeds$' | tr '\n' ' '
  fi
}
FUZZ='cargo +$NIGHTLY fuzz'
FLAGS='--features libfuzzer --target-dir /target'

case "${1:-}" in
  image) docker build -t "$img" "$root/fuzz" ;;
  fetch) dock bridge "cargo fetch && cargo +\$NIGHTLY fetch" ;;
  fixture) dock none "cargo run --release --bin fuzz-seeds -- new-fixture fixture.json" ;;
  seed) dock none "cargo run --release --bin fuzz-seeds -- corpus /data/corpus" ;;
  run)
    secs="${2:?seconds}"; shift 2
    for t in $(targets "$@"); do
      stamp=$(date -u +%Y%m%dT%H%M%SZ)
      mkdir -p "$data/crashes/$t" "$data/logs" "$data/corpus/$t"
      echo "== $t for ${secs}s"
      dock none "$FUZZ run $FLAGS $t /data/corpus/$t -- -max_total_time=$secs -timeout=10 -rss_limit_mb=2048 \
        -artifact_prefix=/data/crashes/$t/ -print_final_stats=1 > /data/logs/run-$stamp-$t.log 2>&1; \
        echo \"exit \$?\" >> /data/logs/run-$stamp-$t.log; python3 /src/fuzz/assurance.py record-run $t /data/logs/run-$stamp-$t.log" \
        || echo "$t: container failed"
    done ;;
  triage) dock none "python3 /src/fuzz/assurance.py triage" ;;
  cov)
    shift
    for t in $(targets "$@"); do
      dock none "$FUZZ coverage $FLAGS $t /data/corpus/$t > /data/logs/cov-$t.log 2>&1 && python3 /src/fuzz/assurance.py record-cov $t" \
        || echo "$t: coverage failed (see logs/cov-$t.log)"
    done ;;
  test) dock none "cargo test --release" ;;
  loop)
    secs="${2:?seconds}"
    while true; do
      "$0" run "$secs"
      "$0" triage
      day=$(date -u +%Y%m%d)
      if [ ! -f "$data/cov-$day" ]; then "$0" cov && touch "$data/cov-$day"; fi
      [ -f "$data/STOP" ] && { echo "stop file found"; exit 0; }
    done ;;
  *) sed -n '2,20p' "$0"; exit 2 ;;
esac
