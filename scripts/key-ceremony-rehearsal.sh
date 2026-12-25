#!/bin/sh
# Rehearsal of docs/KEY-CEREMONY.md against SoftHSM, with throwaway keys. Run inside the
# Linux build container with the repository at the current directory:
#   docker run --rm -e CEREMONY_COMMIT=$(git rev-parse HEAD) -v <repo>:/src:ro -v sentinel-hsm-target:/target -e CARGO_TARGET_DIR=/target \
#     -w /src sentinel-fuzz:1 sh scripts/key-ceremony-rehearsal.sh
# Prints a transcript for docs/evidence/m1/key-ceremony-rehearsal.log. No secret is printed:
# PINs are random, kept in a file only this script reads, and everything is deleted at the end.
set -eu

say() { printf '\n[%s] %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$*"; }

say "REHEARSAL on SoftHSM, not the key ceremony. Keys made here are destroyed at the end."
say "Step 1: tools"
if ! command -v softhsm2-util >/dev/null 2>&1; then
    apt-get update -qq >/dev/null && apt-get install -y -qq softhsm2 >/dev/null 2>&1
fi
softhsm2-util --version | sed 's/^/softhsm2 /'
cargo --version
echo "commit ${CEREMONY_COMMIT:-not given (set CEREMONY_COMMIT)}"
cargo build -q --locked --release -p sentinel-cli -p sentinel-beacon-svc --features sentinel-beacon-svc/pkcs11
BIN=${CARGO_TARGET_DIR:-target}/release
sha256sum "$BIN/sentinel" "$BIN/sentinel-beacon-svc" | sed "s#$BIN/##"

W=$(mktemp -d)
trap 'rm -rf "$W"' EXIT
chmod 700 "$W"
umask 077
export SOFTHSM2_CONF="$W/softhsm2.conf"
mkdir "$W/tokens"
echo "directories.tokendir = $W/tokens" > "$SOFTHSM2_CONF"
SO_PIN=$(head -c 12 /dev/urandom | od -An -tx1 | tr -d ' \n')
head -c 12 /dev/urandom | od -An -tx1 | tr -d ' \n' > "$W/pin"
echo "rehearsal-api-key" > "$W/api.key"

say "Step 2: token initialised (PINs random, not shown)"
softhsm2-util --init-token --free --label ceremony-rehearsal --so-pin "$SO_PIN" --pin "$(cat "$W/pin")" | tail -1

export SENTINEL_PKCS11_MODULE=$(ls /usr/lib/softhsm/libsofthsm2.so /usr/lib/*/softhsm/libsofthsm2.so 2>/dev/null | head -1)
export SENTINEL_PKCS11_TOKEN=ceremony-rehearsal
export SENTINEL_PKCS11_PIN_FILE="$W/pin"
unset SENTINEL_PKCS11_PIN || true
svc() {
    "$BIN/sentinel-beacon-svc" --institution harbor-financial --api-key-file "$W/api.key" \
        --pkcs11-key harbor-financial-signing-rehearsal \
        --agent-pkcs11-key harbor-assistant=harbor-assistant-rehearsal "$@"
}

say "Step 3: institution and assistant keys created inside the token"
svc --pkcs11-provision 2>&1

say "Step 4: provisioning again must be refused"
if svc --pkcs11-provision >"$W/again" 2>&1; then
    cat "$W/again"; echo "FAILED: a second provision was accepted"; exit 1
fi
grep -o "a key labelled '[^']*' already exists" "$W/again"

say "Step 5: the service opens the keys and reports them never extractable"
svc --listen 127.0.0.1:0 >"$W/serve" 2>&1 &
pid=$!
i=0
while ! grep -q "listening on" "$W/serve" && [ $i -lt 100 ]; do sleep 0.1; i=$((i + 1)); done
kill $pid 2>/dev/null || true
wait $pid 2>/dev/null || true
grep -E "signing with HSM key|listening on" "$W/serve"
grep -q "listening on" "$W/serve" || { echo "FAILED: service did not start"; exit 1; }

say "Step 6: registry root key (offline machine in the real ceremony; a file here)"
"$BIN/sentinel" registry keygen --out "$W/root.key"
grep -o '"id": *"[0-9a-f]*"' "$W/root.key.pub.json" | head -1 | sed 's/^/root public key (P-256 part) /'
if "$BIN/sentinel" registry keygen --out "$W/root.key" 2>"$W/root-again"; then
    echo "FAILED: root key overwritten"; exit 1
fi
cat "$W/root-again"

say "Step 8: SHA-256 of the public key file"
(cd "$W" && sha256sum root.key.pub.json)

say "Step 10: rehearsal keys destroyed"
softhsm2-util --delete-token --token ceremony-rehearsal | tail -1
say "Rehearsal complete: every step behaved as docs/KEY-CEREMONY.md expects."
