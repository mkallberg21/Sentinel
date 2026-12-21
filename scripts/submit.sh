#!/usr/bin/env bash
# submit.sh — archive, sign and upload Sentinel to App Store Connect.
#
# Usage:
#   TEAM_ID=XXXXXXXXXX bash scripts/submit.sh
#
# What it does:
#   1. Patches the team ID into project.yml and regenerates the Xcode project.
#   2. Builds and archives the app (unsigned until the team ID is set).
#   3. Exports a signed IPA using App Store distribution.
#   4. Uploads to App Store Connect via xcrun altool (or Transporter if altool is gone).
#
# Prerequisites (run once, before this script):
#   - Apple Developer account approved, team ID in hand.
#   - App Store Connect: app record created, IAP products configured, screenshots uploaded.
#   - Xcode signed in with your Apple ID: Xcode > Settings > Accounts > + > Apple ID.
#   - App-specific password at https://appleid.apple.com (for the altool upload step).
#     Export it: export ASC_PASSWORD="xxxx-xxxx-xxxx-xxxx"
#   - Xcode command-line tools: xcode-select --install
#
# Environment variables:
#   TEAM_ID      Required. 10-character Apple Development Team ID.
#   APPLE_ID     Optional. Apple ID email for upload (defaults to mkallberg@k6-labs.com).
#   ASC_PASSWORD Optional. App-specific password. If not set, altool prompts interactively.
#   SCHEME       Optional. Defaults to Sentinel.
#   BUILD_DIR    Optional. Where to put the archive. Defaults to /tmp/sentinel-build.
#
set -euo pipefail

TEAM_ID="${TEAM_ID:?Set TEAM_ID to your 10-character Apple Development Team ID}"
APPLE_ID="${APPLE_ID:-mkallberg@k6-labs.com}"
SCHEME="${SCHEME:-Sentinel}"
BUILD_DIR="${BUILD_DIR:-/tmp/sentinel-build}"
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PROJECT_YML="$REPO_ROOT/apple/App/project.yml"
PROJECT="$REPO_ROOT/apple/App/Sentinel.xcodeproj"
ARCHIVE="$BUILD_DIR/Sentinel.xcarchive"
EXPORT_DIR="$BUILD_DIR/export"
EXPORT_PLIST="$BUILD_DIR/ExportOptions.plist"
XCODEGEN="${XCODEGEN:-/tmp/xcodegen/bin/xcodegen}"

echo "==> Sentinel submission script"
echo "    Team ID : $TEAM_ID"
echo "    Apple ID: $APPLE_ID"
echo "    Scheme  : $SCHEME"
echo "    Build   : $BUILD_DIR"
echo ""

# ── 1. Patch team ID ──────────────────────────────────────────────────────────
echo "==> Patching team ID into project.yml"
# Replace any existing DEVELOPMENT_TEAM line or add it under settings:
if grep -q "DEVELOPMENT_TEAM" "$PROJECT_YML"; then
  sed -i '' "s/DEVELOPMENT_TEAM:.*/DEVELOPMENT_TEAM: $TEAM_ID/" "$PROJECT_YML"
else
  # Insert after the first 'settings:' line in the Sentinel target block
  sed -i '' "/^    settings:$/a\\
      DEVELOPMENT_TEAM: $TEAM_ID" "$PROJECT_YML"
fi

# ── 2. Regenerate Xcode project ───────────────────────────────────────────────
echo "==> Regenerating Xcode project"
if [ ! -x "$XCODEGEN" ]; then
  echo "ERROR: xcodegen not found at $XCODEGEN"
  echo "       Download it: https://github.com/yonaskolb/XcodeGen/releases"
  exit 1
fi
(cd "$REPO_ROOT/apple/App" && "$XCODEGEN" generate --quiet)

# ── 3. Build Rust XCFramework ────────────────────────────────────────────────
echo "==> Building Rust XCFramework (this takes ~3 minutes)"
bash "$REPO_ROOT/scripts/build-apple.sh"

# ── 4. Archive ───────────────────────────────────────────────────────────────
mkdir -p "$BUILD_DIR"
echo "==> Archiving (this takes ~5 minutes)"
xcodebuild archive \
  -project "$PROJECT" \
  -scheme "$SCHEME" \
  -configuration Release \
  -destination "generic/platform=iOS" \
  -archivePath "$ARCHIVE" \
  -allowProvisioningUpdates \
  DEVELOPMENT_TEAM="$TEAM_ID" \
  CODE_SIGN_STYLE=Automatic \
  2>&1 | grep -E "error:|warning:|Archive|BUILD (SUCCEEDED|FAILED)" | grep -v "^$"

echo "==> Archive at $ARCHIVE"

# ── 5. Export IPA ────────────────────────────────────────────────────────────
cat > "$EXPORT_PLIST" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>method</key>
  <string>app-store-connect</string>
  <key>teamID</key>
  <string>$TEAM_ID</string>
  <key>uploadBitcode</key>
  <false/>
  <key>uploadSymbols</key>
  <true/>
  <key>signingStyle</key>
  <string>automatic</string>
</dict>
</plist>
PLIST

echo "==> Exporting IPA"
xcodebuild -exportArchive \
  -archivePath "$ARCHIVE" \
  -exportPath "$EXPORT_DIR" \
  -exportOptionsPlist "$EXPORT_PLIST" \
  -allowProvisioningUpdates \
  2>&1 | grep -E "error:|IPA|Export|SUCCEEDED|FAILED"

IPA="$EXPORT_DIR/$SCHEME.ipa"
[ -f "$IPA" ] || IPA=$(find "$EXPORT_DIR" -name "*.ipa" | head -1)
echo "==> IPA at $IPA"

# ── 6. Upload to App Store Connect ───────────────────────────────────────────
echo "==> Uploading to App Store Connect"
echo "    (This uploads to TestFlight. Go to App Store Connect to submit for review.)"

if command -v xcrun &>/dev/null && xcrun altool --version &>/dev/null 2>&1; then
  # altool is available (Xcode 15 and earlier)
  UPLOAD_CMD=(xcrun altool --upload-app --file "$IPA"
    --type ios --apple-id "$APPLE_ID"
    --asc-public-id com.projectrobz.sentinel)
  if [ -n "${ASC_PASSWORD:-}" ]; then
    UPLOAD_CMD+=(--password "$ASC_PASSWORD")
  fi
  "${UPLOAD_CMD[@]}"
else
  # Xcode 16+: use xcrun notarytool or point to Transporter
  echo ""
  echo "NOTE: altool is not available (Xcode 16+ removed it)."
  echo "Upload the IPA manually:"
  echo "  1. Open Transporter.app (free on the Mac App Store)"
  echo "  2. Drag $IPA into Transporter"
  echo "  3. Click Deliver"
  echo ""
  echo "Or use the App Store Connect API:"
  echo "  xcrun altool --upload-app -f '$IPA' -t ios --apiKey KEY --apiIssuer ISSUER"
fi

echo ""
echo "==> Done. Next steps in App Store Connect (appstoreconnect.apple.com):"
echo "    1. TestFlight > wait for processing (~10 minutes)"
echo "    2. App Store > + Version > 1.0"
echo "    3. Add build, fill release notes, submit for review"
