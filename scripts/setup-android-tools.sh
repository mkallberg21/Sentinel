#!/usr/bin/env bash
# Portable Android toolchain under %LOCALAPPDATA%\sentinel-tools (no admin rights needed).
set -euo pipefail
ROOT="$LOCALAPPDATA/sentinel-tools"
mkdir -p "$ROOT" && cd "$ROOT"
if [ ! -d jdk ]; then
  curl -sSL -o jdk.zip "https://api.adoptium.net/v3/binary/latest/17/ga/windows/x64/jdk/hotspot/normal/eclipse"
  unzip -q jdk.zip && rm jdk.zip && mv jdk-17* jdk
fi
export JAVA_HOME="$ROOT/jdk"
if [ ! -d sdk/cmdline-tools/latest ]; then
  curl -sSL -o clt.zip "https://dl.google.com/android/repository/commandlinetools-win-11076708_latest.zip"
  mkdir -p sdk/cmdline-tools && unzip -q clt.zip -d sdk/cmdline-tools && rm clt.zip
  mv sdk/cmdline-tools/cmdline-tools sdk/cmdline-tools/latest
fi
SDKM="$ROOT/sdk/cmdline-tools/latest/bin/sdkmanager.bat"
yes | "$SDKM" --sdk_root="$ROOT/sdk" --licenses > /dev/null 2>&1 || true
"$SDKM" --sdk_root="$ROOT/sdk" "platform-tools" "platforms;android-35" "build-tools;35.0.0" "ndk;27.2.12479018" > "$ROOT/sdkmanager.log" 2>&1
echo "done"; ls "$ROOT/sdk"
