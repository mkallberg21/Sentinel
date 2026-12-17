#!/usr/bin/env bash
# Start (or check) the egress allowlist for assurance containers (docs/ASSURANCE.md).
#   scripts/assurance/egress.sh up      build the proxy, create the internal network, start it
#   scripts/assurance/egress.sh test    prove an allowed host is reached and others are not
#   scripts/assurance/egress.sh down
# Containers that need the network join `--network sentinel-assure` with
# HTTPS_PROXY and https_proxy set to http://sentinel-egress:8888; they have no other route out.
set -euo pipefail
root="$(cd "$(dirname "$0")/../.." && pwd)"
if command -v cygpath >/dev/null; then root="$(cygpath -m "$root")"; fi
case "${1:-}" in
  up)
    docker build -q -t sentinel-egress:1 "$root/assurance/egress" >/dev/null
    docker network inspect sentinel-assure >/dev/null 2>&1 || docker network create --internal sentinel-assure >/dev/null
    docker rm -f sentinel-egress >/dev/null 2>&1 || true
    docker run -d --name sentinel-egress --network sentinel-assure --restart no sentinel-egress:1 >/dev/null
    docker network connect bridge sentinel-egress
    echo "egress proxy up" ;;
  test)
    # python's urllib tunnels https through the proxy (busybox wget does not)
    probe='import sys,urllib.request
try:
    urllib.request.urlopen(sys.argv[1], timeout=15); print("reached")
except Exception:
    print("refused")'
    run() { docker run --rm --network sentinel-assure -e https_proxy="$2" sentinel-fuzz:1 python3 -c "$probe" "$1"; }
    p=http://sentinel-egress:8888
    a=$(run https://index.crates.io/config.json $p); b=$(run https://example.com/ $p); c=$(run https://index.crates.io/config.json "")
    echo "allowed host through proxy: $a"
    echo "other host through proxy:   $b"
    echo "allowed host, no proxy:     $c"
    [ "$a" = reached ] && [ "$b" = refused ] && [ "$c" = refused ] && echo "egress allowlist works" ;;
  down) docker rm -f sentinel-egress >/dev/null 2>&1 || true; docker network rm sentinel-assure >/dev/null 2>&1 || true ;;
  *) sed -n '2,8p' "$0"; exit 2 ;;
esac
