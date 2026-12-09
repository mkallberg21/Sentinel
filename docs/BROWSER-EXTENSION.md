# Link Guard browser extension

`browser-extension/` is a Manifest V3 extension for Chrome, Edge, Brave and Firefox (121+). It checks every page you open in a tab against the institution it claims to be, using the Sentinel desktop app on the same computer.

How it works:
1. On each top-level page load (`webNavigation.onBeforeNavigate`), the extension sends the address to the desktop app over native messaging (`com.projectrobz.sentinel`). Nothing goes to a server.
2. The app runs the same S7 check as the phones ("about to open this link") inside the erasure gate and answers with a verdict.
3. **Danger**: the tab is switched to the extension's warning page, which names the institution being impersonated and its real contact. "Open it anyway" allows that site for the rest of the session. **Caution**: the page loads and the toolbar icon shows "?". **OK** or **verified**: nothing changes.
4. If the app is not installed or does not answer within 3 seconds, browsing is not blocked; the icon shows "off".

Kept in memory for the session only: verdicts per origin (scheme and host, never the path) and the sites the user chose to open anyway.

Connecting: in the desktop app, **Browser protection > Connect browsers** (or `sentinel-desktop --install-browser-host`) registers the app as the native host for Chrome, Edge, Chromium, Brave and Firefox for the current user. The extension ID is fixed by the public key in `manifest.json` (`pdodfgndkgpnamcplicmmiknebnhepig`); the signing key is kept outside the repository.

Tests:
- `node --test browser-extension/test/*.test.mjs`: decision logic, request matching, and that the extension ID the manifest produces is the one the app registers.
- `node browser-extension/e2e/run.mjs <sentinel-desktop>`: real Chromium with the extension loaded and the real app as native host. A harmless local page loads; `https://harbor-secure-login.example/verify` is replaced by the warning page naming Harbor Financial. Runs in CI on Windows, macOS and Linux.

Limits:
- The check runs as the navigation starts, in parallel with the page request; the warning replaces the page within milliseconds, before the user can type, but the site does receive the request.
- The native host process uses the bundled registry and does not yet share enrollments with the open app window.
- Not yet published in the Chrome Web Store, Edge Add-ons or Firefox Add-ons.
