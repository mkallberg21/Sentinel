# App Store Readiness — iOS

**Status: Pre-submission. The app builds clean for real iPhones (unsigned). The Apple Developer account is the next blocker.**

Last verified: unsigned `xcodebuild` for `generic/platform=iOS` → `BUILD SUCCEEDED` (commit `eddcbbb`).

---

## What was just done (commit eddcbbb)

| Fix | Detail |
|---|---|
| **Entitlements created** | `Sentinel.entitlements`, `MessageFilter.entitlements`, `CallDirectory.entitlements` — App Group `group.com.projectrobz.sentinel` for all three targets that share the container |
| **App icon placeholder** | `Sources/Assets.xcassets/AppIcon.appiconset/AppIcon-1024.png` — 1024×1024 dark-navy shield graphic; **replace with final art before submission** |
| **Asset catalog wired** | `project.yml` now includes `Sources/Assets.xcassets` as a resource so Xcode compiles the icon into `Assets.car` |
| **Gitignore tightened** | `App/ShareExtension/Info.plist` added to `.gitignore` (XcodeGen generates all five Info.plists from `project.yml` at build time) |
| **Build verified** | `scripts/build-apple.sh` → XCFramework; `xcodegen generate` → `Sentinel.xcodeproj`; `xcodebuild` → `BUILD SUCCEEDED` (iOS, unsigned) |

---

## Blockers in order

### 1. Apple Developer account — Project ROBZ action required
See `docs/STORE-ACCOUNTS.md` for the full step-by-step. Short version:

1. Enroll at developer.apple.com/programs/enroll as an **organization** ($99/yr). Needs the D-U-N-S number for Project ROBZ.
2. Once approved, follow `docs/TESTFLIGHT.md` to add secrets to GitHub and trigger the TestFlight workflow (`testflight.yml`). The workflow signs and uploads automatically.
3. Create the app record in App Store Connect (one manual step; the API cannot do it).

### 2. App icon — final art needed
- Replace `apple/App/Sources/Assets.xcassets/AppIcon.appiconset/AppIcon-1024.png` with the final 1024×1024 PNG (no alpha, no rounded corners — the OS rounds them).
- Xcode generates all required sizes from this single file.

### 3. Privacy manifest confirmation
Per `docs/APP-PRIVACY.md`: build a signed archive in Xcode, open the archive's privacy report, and confirm the two manifests (`SentinelKit/PrivacyInfo.xcprivacy` and `App/PrivacyManifest/PrivacyInfo.xcprivacy`) merge with nothing missing. Needs the developer account first.

### 4. App Store Connect privacy label
Answer the privacy questions in App Store Connect to match `docs/APP-PRIVACY.md`. Two rows need owner confirmation before submission (the two VERIFY rows in that doc).

### 5. Live Caller ID Lookup entitlement (optional for first submission)
File Apple's request form after the developer account is approved. Answers are in `docs/STORE-ACCOUNTS.md` §2. This entitlement is not required for the message filter, call directory labels, or any other feature in the first build.

### 6. App icon — real design
See §2 above.

---

## Features not yet built on iPhone (do not advertise before they ship)

Tracked in `docs/MILESTONE-STATUS.md` milestone 4:

| Feature | Status |
|---|---|
| Safe code (agent reads 6 digits, app checks them) | Not built on iPhone |
| Panic help (hang up, call the verified number) | Not built on iPhone |
| "Is this really you?" / "I've been scammed" fraud-team alerts | Not built on iPhone |
| Household (caregiver looks after up to 5 people) | Not built on iPhone |
| Caller verification screens for contact centers | Not built on iPhone |
| Encrypted DNS (Link Guard without Safari) | Not built |
| OAuth mail sign-in (Gmail, Outlook) | Not built |
| Push notifications (Firebase / Apple push) | Not built |
| StoreKit in-app purchases | Not built (needs account + pricing decision) |

The current submission covers: message filter, call directory labels, Safari Link Guard, share-to-check (links, text, screenshots), inbox check, verify caller, challenge a caller, device safety scan, family guardian, enrollment, and the worked example.

---

## Build instructions (local Mac or CI)

```bash
# 1. Build the Rust engine and package the XCFramework
bash scripts/build-apple.sh       # macOS only; outputs apple/SentinelFFI.xcframework

# 2. Generate the Xcode project
cd apple/App
xcodegen generate                  # brew install xcodegen  or  download from GitHub releases

# 3. Build unsigned (checks device build without a certificate)
xcodebuild build \
  -project Sentinel.xcodeproj -scheme Sentinel -configuration Release \
  -destination "generic/platform=iOS" CODE_SIGNING_ALLOWED=NO

# 4. Sign and upload to TestFlight (needs Apple secrets in GitHub)
# → trigger .github/workflows/testflight.yml manually from Actions
```

---

## App Store Connect checklist (do once the account exists)

- [ ] App record created (`com.projectrobz.sentinel`, iOS, name "Sentinel")
- [ ] GitHub secrets set: `APPLE_TEAM_ID`, `ASC_KEY_ID`, `ASC_ISSUER_ID`, `ASC_KEY_P8`
- [ ] TestFlight workflow run successfully; build shows in App Store Connect
- [ ] Export compliance answered (uses standard encryption: TLS, AES — answer "yes" to standard encryption, "no" to proprietary)
- [ ] Privacy manifest confirmed in Xcode's archive report
- [ ] Privacy label answered in App Store Connect (matches `docs/APP-PRIVACY.md`)
- [ ] Final app icon in place (1024×1024 PNG, no alpha)
- [ ] Screenshots prepared (at minimum: 6.9" iPhone — 1320×2868 or 1290×2796)
- [ ] App description, keywords, support URL, marketing URL filled in
- [ ] Age rating completed (IARC questionnaire — this app: 4+)
- [ ] Submit for App Review
