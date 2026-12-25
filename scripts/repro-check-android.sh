#!/usr/bin/env bash
# Android reproducible build check (change order 14, docs/SECURITY-POSTURE.md): build the
# shared core for Android (arm64-v8a, release) twice in two separate target folders with
# build paths mapped to fixed names, then the unsigned release APK twice from clean Gradle
# outputs, and compare SHA-256 of the native library and of the APK. Prints one line per
# artifact and exits 1 if any differ.
# Usage: scripts/repro-check-android.sh [workdir]   (needs ANDROID_NDK_HOME and JAVA_HOME)
set -u
root="$(cd "$(dirname "$0")/.." && pwd)"
work="${1:-${TMPDIR:-/tmp}/sentinel-repro-android}"
mkdir -p "$work"
work="$(cd "$work" && pwd)"
cargo_home="${CARGO_HOME:-$HOME/.cargo}"
windows=""
case "$(uname -s)" in MINGW*|MSYS*|CYGWIN*) windows=1 ;; esac
# cargo is a native program: give it a native path for the target folder
native() { if [ -n "$windows" ]; then cygpath -m "$1"; else echo "$1"; fi; }
paths() {
  if [ -n "$windows" ]; then cygpath -w "$1"; cygpath -m "$1"; else echo "$1"; fi
}
remap() {
  local from="$1" to="$2" p
  for p in $(paths "$from"); do printf -- ' --remap-path-prefix=%s=%s' "$p" "$to"; done
}
export SOURCE_DATE_EPOCH=1767225600
lib=libsentinel_ffi.so

for run in a b; do
  export CARGO_TARGET_DIR="$(native "$work/$run")"
  flags="$(remap "$root" /sentinel)$(remap "$cargo_home" /cargo)$(remap "$CARGO_TARGET_DIR" /target)"
  [ -n "${ANDROID_NDK_HOME:-}" ] && flags="$flags$(remap "$ANDROID_NDK_HOME" /ndk)"
  export RUSTFLAGS="${flags# } -C strip=symbols"
  (cd "$root" && cargo ndk -t arm64-v8a -P 29 build --release --locked -p sentinel-ffi --features mail-stream) || exit 2
done
unset RUSTFLAGS CARGO_TARGET_DIR

fail=0
same() { # name file-a file-b
  local ha hb
  if [ ! -f "$2" ] || [ ! -f "$3" ]; then echo "MISSING   $1 ($2 or $3)"; fail=1; return; fi
  ha=$(sha256sum < "$2" | cut -d' ' -f1); hb=$(sha256sum < "$3" | cut -d' ' -f1)
  if [ "$ha" = "$hb" ]; then echo "same      $1 $ha"; else echo "DIFFERENT $1 $ha $hb"; fail=1; fi
}
same "$lib (arm64-v8a)" "$work/a/aarch64-linux-android/release/$lib" "$work/b/aarch64-linux-android/release/$lib"

# The APK, built twice from clean Gradle outputs around the same native library.
jni="$root/android/app/build/generated/jniLibs/arm64-v8a"
mkdir -p "$jni"
cp "$work/a/aarch64-linux-android/release/$lib" "$jni/$lib"
for run in a b; do
  (cd "$root/android" && rm -rf app/build/outputs app/build/intermediates app/build/tmp &&
    ./gradlew :app:assembleRelease --no-daemon --no-build-cache -q -Dorg.gradle.workers.max=2) || exit 3
  apk=$(ls "$root"/android/app/build/outputs/apk/release/*.apk | head -1)
  cp "$apk" "$work/app-$run.apk"
done
same "app-release (unsigned)" "$work/app-a.apk" "$work/app-b.apk"
exit $fail
