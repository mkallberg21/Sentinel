# Desktop app (Windows, macOS, Linux)

`desktop/` is a Tauri 2 app with a static page (`desktop/ui/`) and no web build step. It uses the same engine and JSON surface as the phone apps (`sentinel-ffi` as a Rust library), so a verdict on the desktop is the same verdict as on a phone.

What it does today:
- **Check a message or link**: paste text or a link; a lone link is checked as "about to open" (S7), anything else as an incoming message (S1 to S8). The text is cleared from the box on submit and the result never quotes it.
- **Link Guard** (off by default): watches the clipboard; each new link copied is checked and the verdict shown. Only a fingerprint of the last link is kept, to avoid re-checking it.
- **Check a screenshot** (Windows and macOS): a screenshot copied to the clipboard (Win+Shift+S) is read with the text recognition built into Windows (`Windows.Media.Ocr`, on this computer, no network) and its text is checked like pasted text; the result never quotes it. The clipboard picture, the greyscale copy and the two copies handed to Windows are zeroed after reading; the recognised lines come back as Windows strings, which Sentinel cannot overwrite (GAP, as for text the operating system hands over elsewhere). Needs the Windows optical character recognition feature for a language (present with English on Windows 11 by default). macOS: the same check with Apple's Vision framework (`VNRecognizeTextRequest`, accurate level, on this computer, no network; Control+Shift+Command+4 copies a screenshot); Sentinel's own copy of the picture is zeroed when Core Graphics releases it, and copies Vision makes inside itself cannot be reached (GAP). Type-checked for Apple Silicon on the Windows PC; written, not run until CI's macOS job runs it after 1 January. Linux: not built (GAP: no reader is built into Linux). Test: `screentext::tests` draws two lines with Arial and reads them back (skipped, and says so, where Windows has no recognition language); on macOS the same test runs with Arial from the system fonts.
- **Protection status**: whether inspection memory is locked in RAM on this computer, and erasure receipts.
- **Enroll** with an institution from its enrollment link; **mode** (Balanced, Fortress); registry institutions with their safe phone numbers; the worked example.

Build: `cd desktop && cargo build --release` (Windows needs WebView2, present on Windows 10 and 11; Linux needs `libwebkit2gtk-4.1-dev`). Installers: `npx @tauri-apps/cli@2 build` (NSIS `.exe` on Windows, `.dmg` and `.app` on macOS, `.deb` and AppImage on Linux). CI builds all of them and runs `sentinel-desktop --self-test` on each OS; the installers are attached to each CI run as artifacts.

Verified locally on Windows 11: release build, `--self-test` (all worked example checks, three verdict checks, `VirtualLock ok`), and the window renders with live status from the engine.

What is built and missing since: docs/MILESTONE-STATUS.md (milestone 2, desktop app row), which is kept up to date; this page describes the first build.
