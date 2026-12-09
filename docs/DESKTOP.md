# Desktop app (Windows, macOS, Linux)

`desktop/` is a Tauri 2 app with a static page (`desktop/ui/`) and no web build step. It uses the same engine and JSON surface as the phone apps (`sentinel-ffi` as a Rust library), so a verdict on the desktop is the same verdict as on a phone.

What it does today:
- **Check a message or link**: paste text or a link; a lone link is checked as "about to open" (S7), anything else as an incoming message (S1 to S8). The text is cleared from the box on submit and the result never quotes it.
- **Link Guard** (off by default): watches the clipboard; each new link copied is checked and the verdict shown. Only a fingerprint of the last link is kept, to avoid re-checking it.
- **Protection status**: whether inspection memory is locked in RAM on this computer, and erasure receipts.
- **Enroll** with an institution from its enrollment link; **mode** (Balanced, Fortress); registry institutions with their safe phone numbers; the worked example.

Build: `cd desktop && cargo build --release` (Windows needs WebView2, present on Windows 10 and 11; Linux needs `libwebkit2gtk-4.1-dev`). Installers: `npx @tauri-apps/cli@2 build` (NSIS `.exe` on Windows, `.dmg` and `.app` on macOS, `.deb` and AppImage on Linux). CI builds all of them and runs `sentinel-desktop --self-test` on each OS; the installers are attached to each CI run as artifacts.

Verified locally on Windows 11: release build, `--self-test` (29 of 29 worked example checks, three verdict checks, `VirtualLock ok`), and the window renders with live status from the engine.

Not built yet (milestone 2): mail client (IMAP/OAuth), browser extension, system notifications, start at login, signed registry download, code signing and notarization of installers.
