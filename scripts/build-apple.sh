#!/usr/bin/env bash
# macOS only. Builds the engine for macOS, iOS and the iOS Simulator (Apple Silicon),
# generates the Swift bindings and packages an XCFramework for apple/ (Swift package).
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
TARGETS="aarch64-apple-darwin aarch64-apple-ios aarch64-apple-ios-sim"
for t in $TARGETS; do
  rustup target add "$t" > /dev/null
  cargo build --release -p sentinel-ffi --features mail --target "$t"
done

GEN="$ROOT/apple/generated"
rm -rf "$GEN" && mkdir -p "$GEN/headers"
cargo run -q -p sentinel-ffi --features cli,mail --bin uniffi-bindgen -- \
  generate --library target/aarch64-apple-darwin/release/libsentinel_ffi.dylib \
  --language swift --no-format --out-dir "$GEN"
mv "$GEN/sentinel_ffiFFI.h" "$GEN/headers/"
mv "$GEN/sentinel_ffiFFI.modulemap" "$GEN/headers/module.modulemap"
mkdir -p "$ROOT/apple/Sources/SentinelKit"
cp "$GEN/sentinel_ffi.swift" "$ROOT/apple/Sources/SentinelKit/sentinel_ffi.swift"

XC="$ROOT/apple/SentinelFFI.xcframework"
rm -rf "$XC"
ARGS=()
for t in $TARGETS; do
  ARGS+=(-library "target/$t/release/libsentinel_ffi.a" -headers "$GEN/headers")
done
xcodebuild -create-xcframework "${ARGS[@]}" -output "$XC"
ls "$XC"
