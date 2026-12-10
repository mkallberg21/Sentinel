# Inbox Check (desktop and iPhone mail)

The desktop app and the iPhone app check your newest emails for messages that impersonate an institution. It signs in to your mailbox over IMAP (TLS, port 993), reads the newest messages (25 by default) and runs each through the engine as an email item. It uses:
- the sender address and display name, the subject and the text (links from the HTML part are kept, because phishing hides the real address in a link);
- the **DKIM** and **DMARC** results your own provider recorded when the message arrived (the topmost `Authentication-Results` header). A DKIM signature that passes for the institution's registered domain proves the sender; a pass for any other domain proves only that domain;
- a **Sender Pass**, when an institution attaches one in a `Sentinel-Pass` header (base64url of the pass JSON).

A message "from" an institution's own registered domain whose DMARC check failed at your provider is treated as a spoof (contradiction `own-domain-failed-dmarc`): the domain's owner has published that it did not send it. No DMARC result at all is not treated as a failure.

Read-only: the mailbox is opened with `EXAMINE` and messages are fetched with `BODY.PEEK`, so nothing is marked read, moved or deleted. The app shows the sender, date and verdict for each message; it never shows or keeps the subject or body. The password is used for that sign-in and not stored.

Providers: Gmail, Yahoo, AOL and iCloud work with an app password; Fastmail with an app password. Outlook.com and Microsoft 365 no longer accept passwords over IMAP and need OAuth sign-in, which is not built yet (it needs a registered app with Microsoft, and Google for Gmail OAuth).

Memory: the inspection itself runs inside the erasure gate. The IMAP library holds the fetched bytes in ordinary memory while reading them; Sentinel overwrites its own copies (raw message and item JSON) once the engine has them.

## Tests
- The IMAP and email-to-item code is one crate, `crates/sentinel-mail`, used by the desktop app directly and by the iPhone app through the engine's FFI (`SentinelEngine::mail_scan`, feature `mail`, Apple builds only; it uses the system's TLS). The iPhone keeps the mailbox password in the Keychain; the desktop does not store it.
- Unit tests (`crates/sentinel-mail`): Authentication-Results parsing, item building with links from HTML, Sender Pass header, verdicts that never carry subject or body, plain IMAP refused for anything but this computer.
- End to end (`scripts/test-mail-e2e.py`, CI on Linux): a real IMAP server (GreenMail in Docker) receives five messages over SMTP; `sentinel-desktop --mail-check` checks them; the test asserts each verdict, that the output contains no subject or body, and that all five messages are still unread afterwards.
- iPhone code path (CI on macOS): GreenMail runs from its Java release, `scripts/test-mail-e2e.py --seed` delivers the same five messages, the Swift test `testInboxCheckAgainstARealServer` scans them through `SentinelService.scanMail` and checks each verdict and that no subject or body comes back, then `--unread` checks all five are still unread. The same check runs in Rust (`sentinel-ffi` test `mail_scan_against_a_real_server`) against a local GreenMail.

## Not built yet
OAuth sign-in (Gmail, Outlook), remembering the desktop account in the system keychain, checking new mail as it arrives, moving impersonations to a quarantine folder, tracking-pixel stripping for a clean reading view, the daily digest of low-priority mail (patent claim 10).
