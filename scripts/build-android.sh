#!/usr/bin/env bash
# Build the Rust engine for Android and generate the Kotlin bindings into the app.
#   ANDROID_NDK_HOME must point at an NDK (r27 tested).
# Usage: scripts/build-android.sh [release|debug]
set -euo pipefail
PROFILE="${1:-release}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
APP="$ROOT/android/app/build/generated"
# native tools on Windows need C:/ paths, not /c/
command -v cygpath > /dev/null && APP="$(cygpath -m "$APP")"
mkdir -p "$APP/jniLibs" "$APP/uniffi"
cd "$ROOT"
FLAG=""; [ "$PROFILE" = "release" ] && FLAG="--release"
# mail-stream: Inbox Check over a TLS connection the app opens (change order 2)
cargo ndk -t arm64-v8a -t x86_64 -P 29 -o "$APP/jniLibs" build $FLAG -p sentinel-ffi --features mail-stream
LIB="target/aarch64-linux-android/$PROFILE/libsentinel_ffi.so"
cargo run -q -p sentinel-ffi --features cli --bin uniffi-bindgen -- \
  generate --library "$LIB" --language kotlin --no-format --out-dir "$APP/uniffi"
ls -R "$APP/jniLibs" | head -20
echo "bindings: $(find "$APP/uniffi" -name '*.kt')"
# the SDK library module builds from the same generated sources (docs/SDK.md)
SDK="$ROOT/android/sentinel-sdk/build/generated"
rm -rf "$SDK" && mkdir -p "$SDK" && cp -r "$ROOT/android/app/build/generated/jniLibs" "$ROOT/android/app/build/generated/uniffi" "$SDK/"
