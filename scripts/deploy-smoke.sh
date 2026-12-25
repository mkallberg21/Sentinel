#!/usr/bin/env bash
# Smoke test of the hosting package (docs/OPERATIONS.md), run in CI on Linux:
#   1. build the image from deploy/Dockerfile;
#   2. run the pilot test environment (11 checks: beacon service, Sentinel service, oblivious
#      relay, verify-call through the relay) with the binaries taken OUT of the image;
#   3. start the service and oblivious roles with deploy/compose.yaml behind Caddy (local
#      certificates) and check health, the OHTTP key through both proxies, the signed
#      registry, and that the containers run as a non-root user on a read-only filesystem.
# Writes only under a temporary folder and deploy/config/ (git-ignored); removes the stack.
set -euo pipefail
cd "$(dirname "$0")/.."
ROOT=$PWD
W=$(mktemp -d)
IMAGE=sentinel-services:smoke
export SENTINEL_IMAGE=$IMAGE COMPOSE_PROJECT_NAME=sentinel-smoke
fail() { echo "FAIL: $*"; exit 1; }
ok() { echo "PASS $*"; }

echo "== 1. image"
docker build -f deploy/Dockerfile -t "$IMAGE" .
cid=$(docker create "$IMAGE")
docker cp "$cid:/usr/local/bin/." "$W/bin"
docker rm "$cid" > /dev/null
for b in sentinel sentinel-relay-svc sentinel-oblivious-relay sentinel-beacon-svc; do
  [ -x "$W/bin/$b" ] || fail "image lacks $b"
done
ok "image has the four binaries"

echo "== 2. pilot test environment with the image's binaries"
python3 scripts/pilot-test-env.py --bin "$W/bin"

echo "== 3. compose: service and oblivious roles behind TLS"
C=deploy/config
rm -rf "$C"; mkdir -p "$C/service" "$C/oblivious"
"$W/bin/sentinel" registry keygen --out "$W/root.key" > /dev/null
"$W/bin/sentinel" registry sign --root-key "$W/root.key" --source registry/us-starter.json \
  --serial 1 --days 7 --out "$C/service/registry.json" > /dev/null
echo '{}' > "$C/service/beacon-sources.json"
head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n' > "$C/service/relay.secret"
cp "$C/service/relay.secret" "$C/oblivious/relay.secret"
head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n' > "$C/service/relay-state.key"
echo "smoke-test-no-mail" > "$C/service/postmark.token"
chmod -R a+rX "$C"

cat > "$W/override.yaml" <<'EOF'
services:
  oblivious:
    # in the smoke test the relay reaches the gateway inside the stack, not over the internet
    command: [sentinel-oblivious-relay, --listen=0.0.0.0:8790, --gateway=http://service:8788,
              --secret-file=/config/relay.secret, --trusted-proxy=172.30.0.0/24]
  service-tls:
    ports: !override ["127.0.0.1:8443:443"]
  oblivious-tls:
    ports: !override ["127.0.0.1:9443:443"]
EOF
dc() { SERVICE_DOMAIN=localhost OBLIVIOUS_DOMAIN=localhost docker compose -f deploy/compose.yaml -f "$W/override.yaml" --profile service --profile oblivious "$@"; }
trap 'dc logs --no-color > "$W/compose.log" 2>&1 || true; dc down -v > /dev/null 2>&1 || true; rm -rf "$ROOT/$C"' EXIT
dc up -d

for i in $(seq 60); do
  s=$(curl -ks -o /dev/null -w '%{http_code}' https://localhost:8443/healthz || true)
  o=$(curl -ks -o /dev/null -w '%{http_code}' https://localhost:9443/healthz || true)
  [ "$s$o" = 200200 ] && break
  sleep 2
done
[ "$s$o" = 200200 ] || { dc logs --no-color | tail -40; fail "health through TLS: service $s, oblivious $o"; }
ok "service and oblivious relay healthy through TLS"

curl -ks https://localhost:8443/ohttp-keys -o "$W/keys-direct"
curl -ks https://localhost:9443/ohttp-keys -o "$W/keys-relayed"
[ -s "$W/keys-direct" ] && cmp -s "$W/keys-direct" "$W/keys-relayed" || fail "OHTTP key differs through the oblivious relay"
ok "the oblivious relay serves the gateway's OHTTP key ($(wc -c < "$W/keys-direct") bytes)"

curl -ks https://localhost:8443/v1/registry -o "$W/registry.json"
"$W/bin/sentinel" registry verify --root "$W/root.key.pub.json" "$W/registry.json" > "$W/verify.txt" 2>&1 \
  || { cat "$W/verify.txt"; fail "registry served by the stack does not verify"; }
ok "signed registry served and verified against the root key"

hdr=$(curl -ksI https://localhost:8443/healthz)
echo "$hdr" | grep -qi '^strict-transport-security' || fail "no HSTS header"
echo "$hdr" | grep -qi '^server:' && fail "Server header not removed"
ok "TLS headers (HSTS, no Server)"

for svc in service oblivious; do
  u=$(dc exec -T "$svc" id -u)
  [ "$u" = 10001 ] || fail "$svc runs as uid $u"
  ro=$(docker inspect -f '{{.HostConfig.ReadonlyRootfs}}' "$(dc ps -q "$svc")")
  [ "$ro" = true ] || fail "$svc root filesystem is writable"
done
ok "services run as uid 10001 on a read-only filesystem"

dc restart service > /dev/null
sleep 3
curl -ks https://localhost:8443/ohttp-keys -o "$W/keys-after"
cmp -s "$W/keys-direct" "$W/keys-after" || fail "OHTTP key changed on restart (gateway.seed not kept in the volume)"
ok "OHTTP key survives a restart (state in the volume)"

echo "deploy smoke: all checks passed"
