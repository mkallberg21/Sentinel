#!/usr/bin/env bash
# Reproducible build check (docs/SECURITY-POSTURE.md): build the command-line tool and the
# two services twice, in two separate target folders, with build paths mapped to fixed
# names, and compare the binaries' SHA-256. Prints one line per binary and exits 1 if any
# differ. Usage: scripts/repro-check.sh [workdir]   (default: a folder under $TMPDIR)
set -u
root="$(cd "$(dirname "$0")/.." && pwd)"
work="${1:-${TMPDIR:-/tmp}/sentinel-repro}"
mkdir -p "$work"
cargo_home="${CARGO_HOME:-$HOME/.cargo}"
bins="sentinel sentinel-beacon-svc sentinel-relay-svc"
ext=""
windows=""
case "$(uname -s)" in MINGW*|MSYS*|CYGWIN*) ext=".exe"; windows=1 ;; esac

# rustc sees native paths: on Windows map the C:\ and C:/ spellings, not the /c/ one
paths() {
  if [ -n "$windows" ]; then cygpath -w "$1"; cygpath -m "$1"; else echo "$1"; fi
}
remap() {
  local from="$1" to="$2" p
  for p in $(paths "$from"); do printf -- ' --remap-path-prefix=%s=%s' "$p" "$to"; done
}

for run in a b; do
  export CARGO_TARGET_DIR="$work/$run"
  flags="$(remap "$root" /sentinel)$(remap "$cargo_home" /cargo)$(remap "$CARGO_TARGET_DIR" /target)"
  # the GNU linker on Windows writes the build time into the executable header
  [ -n "$windows" ] && flags="$flags -C link-arg=-Wl,--no-insert-timestamp"
  # the linker's symbol table (not loaded at run time) lists symbols in a varying order;
  # the check compares binaries without it (docs/SECURITY-POSTURE.md)
  flags="$flags -C strip=symbols"
  export RUSTFLAGS="${flags# }"
  export SOURCE_DATE_EPOCH=1767225600
  (cd "$root" && cargo build --release --locked -p sentinel-cli -p sentinel-beacon-svc -p sentinel-relay-svc) || exit 2
done

fail=0
for b in $bins; do
  ha=$(sha256sum < "$work/a/release/$b$ext" | cut -d' ' -f1)
  hb=$(sha256sum < "$work/b/release/$b$ext" | cut -d' ' -f1)
  if [ "$ha" = "$hb" ]; then echo "same      $b $ha"; else echo "DIFFERENT $b $ha $hb"; fail=1; fi
done
exit $fail
