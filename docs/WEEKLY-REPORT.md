# Weekly protection report

Once a week each subscriber gets an email of what Sentinel caught: how many scams, through which route, what they pretended to be, how far the worst one got, the amount at stake, the change from the week before, the total since the trial began, and how many trial weeks are left.

Code: `crates/sentinel-core/src/report.rs` (the weekly record, the tally, the email), `crates/sentinel-relay-svc/src/report.rs` (subscriptions and sending). Sample: `cargo run --release -p sentinel-core --example weekly_report -- out` writes `sample-week.html`, `sample-week.txt` and `quiet-week.html`.

## What it covers

Every route Sentinel can see feeds the same weekly record:

| Row in the report | Comes from | Platforms |
|---|---|---|
| Calls | Call screening, Verify caller | Android, desktop, iPhone (Verify caller only) |
| Texts | Text checks | Android, desktop share-to-check; iPhone only for texts shared to the app (Apple does not let the Messages filter report back, feasibility test V1) |
| Emails | Inbox Check, share-to-check | Desktop; all platforms by share |
| Chat apps and social media | Messages in WhatsApp, Messenger, Instagram, Telegram, Signal, dating apps and 20 others (engine channel `chat`) | Android reads their notifications as they arrive, once the user grants notification access (`ChatNotificationListener`); every platform by share. Not possible on iPhone: Apple gives no app access to other apps' messages or notifications |
| Links, websites and QR codes | Link Guard, the browser extension, the QR scanner | Android, desktop |
| Online stores | Shop Check | Android, desktop, iPhone |
| AI-cloned voices on calls | Desktop call voice check | Desktop |
| Actions paused | A payment, call back, link or code share that would continue a scam | All |

Chat apps carry no sender proof Sentinel can check, so a message there that claims to be a bank is never treated as proven, even from the bank's own number; the claim, stage, link and model checks apply as for texts (worked-example checks CH1).

## Privacy

- The device sends a `Finished` record once a week, through the oblivious relay: integers and one stage word, no string field, unknown fields refused (`a_body_has_no_room_for_content_and_rejects_unknown_fields`). Message text, numbers, names, links and the names of impersonated institutions cannot be put in it; impersonation is counted by kind (bank or card company, government agency, payment app), so the report does not reveal which bank the subscriber uses.
- The service learns the weekly counts it emails, tied to the email address. It does not learn the device's network address (oblivious relay) or anything about individual messages.
- The service keeps per subscription: the address, a hash of the device's token, the confirm and stop codes, the start date and the last week sent. Not the token, not the reports (`subscribe_confirm_and_receive_a_counts_only_report` checks the saved file).
- Every email ends with a stop link that deletes the address at once.

## "At stake": what the dollar figure is, and is not

It is **not money saved**. Sentinel cannot know that a stopped scam would have worked, and most do not, so a "you saved $X" claim could not be backed up. The report instead shows what scams of the same kind cost the people who lost money to them: for each scam caught, the FTC's median reported loss for its contact method, added up.

| Contact method (FTC) | Median loss | Used for |
|---|---|---|
| Phone call | $1,500 | Calls, AI-cloned voices |
| Text | $1,000 | Texts |
| Email | $600 | Emails |
| Social media | $409 | Chat apps and social media, online stores (advertised on social media) |
| Website or apps | $200 | Links, websites and QR codes |

Source: Federal Trade Commission, Consumer Sentinel Network Data Book 2024 (March 2025), page 12, "Number of Reports and Amount Lost by Contact Method", among reports with a loss. Read from the PDF (SHA-256 `5973ae476c645cbf660de4f22a07097e09ee7cde899ba63d8b287cc1546de78c`, archived copy of ftc.gov, which refuses automated downloads). Every email states the method and source next to the figure. Update the figures in `report.rs` (`FTC_2024`) when the FTC publishes the 2025 data book.

## Subscription flow

1. In the app the subscriber enters an email address. The device calls `POST /v1/report/subscribe` and keeps the returned subscription id and token.
2. The service emails a confirmation link (double opt-in). An address gets at most one confirmation email per 24 hours and the service sends at most 200 per hour, so the route cannot be used to flood someone's inbox.
3. After the week ends (Monday 00:00 UTC) the device sends the finished week to `POST /v1/report/week`. The service checks it (consistent counts, a week that has ended, not already sent) and emails the report.
4. The stop link in any email, or `POST /v1/report/unsubscribe` from the app, deletes the address.

Run the service with reports: `sentinel-relay-svc --report-state-file subs.json --report-public-url https://service.example --postmark-token-file postmark.token --report-from "Sentinel <reports@projectrobz.com>" --trial-weeks 8` (or `--report-outbox dir` to write emails to files).

## On Android

- `WeeklyReports` keeps the tally in the app's no-backup folder, feeds it from every check (texts, calls, chat apps, shared items, links opened from Sentinel, sites Link Guard stopped, Shop Check, paused actions), rolls the week every minute, and sends each finished week through the service and the oblivious relay. Unsent weeks are kept (at most four) until the service is reachable; a week sent before the subscriber confirms waits.
- `ChatNotificationListener` reads only the apps in its list (not SMS apps, which the SMS receiver covers), takes the newest message from each notification, checks it once (re-posted notifications are recognised by a hash kept in memory), and warns with a notification that names the app but never the message or the sender.
- The "Weekly report" card shows this week so far, a button to turn on chat-app checks (Android's notification access screen), and the email sign-up and stop.
- Google Play: notification access needs no declaration form, but the listing and the in-app text must say what is read and why; Play reviews apps that use it.

## On the desktop

`desktop/src/weekly.rs` keeps the tally in the app's data folder, next to the engine state, and feeds it from pasted checks, Inbox Check (email), Verify caller (calls), the call voice check (one count per checked call), the clipboard Link Guard, QR from screen, and the browser extension (links and store pages). The browser extension's helper is a separate process, so the tally is kept in a file and updated under a lock; two processes writing at the same instant can lose one count. The subscription token is kept in the OS key store. The "Weekly report" card shows this week so far and the email sign-up. The week is ended and sent by a timer every minute.

## Tests

- `cargo test -p sentinel-core report::`: week boundaries, the dollar arithmetic, no room for content, inconsistent records refused, week rollover and totals, the wording of the figure.
- Worked example (`sentinel demo`): CH1 (a chat-app message posing as Harbor is flagged, Harbor's own number is not proof in a chat app, an ordinary chat is delivered) and R1 (the chat scam is counted under chat apps as a bank impersonation; no text, number or name in the record or the email).
- On the device (`ChatAndReportOnDeviceTest`, in the emulator job and Firebase Test Lab): the newest message is read from a WhatsApp-style notification and only from chat apps (not SMS apps, not group summaries); a chat scam posing as Harbor is flagged, counted once even when re-posted, a friend's message is delivered, and the weekly record holds no message, number or name.
- Desktop (`sentinel-desktop --weekly-check <service> <outbox>`, in CI on Windows): subscribes, confirms from the emailed link, sends a finished week of real checks (a text and a chat-app scam, and a friend's text) and reads the email: "Sentinel stopped 2 scams aimed at you this week", $1,409 at stake with its source, no message word, number or name; the stop forgets the subscription.
- `cargo test -p sentinel-relay-svc --test report`: a device tallies real engine outcomes, subscribes and sends its week through the oblivious gateway; bad addresses, repeat confirmations, wrong tokens, inconsistent counts, extra fields and unfinished weeks are refused; the week is mailed once; no message word, number or name reaches the email; the stop link deletes the address.

## Not built yet

| Item | Needs |
|---|---|
| The tally and the weekly email on iPhone | After the Apple Developer account (Android and desktop are built) |
| Chat apps on desktop (Windows can share notifications with an app that asks; macOS cannot) | Later |
| Sending real email | A Postmark (or Amazon SES) account, and SPF, DKIM and DMARC records for the sending domain |
| A trial start date from billing rather than from the subscription date | Subscription billing (milestone 6) |
| Weeks by the subscriber's time zone rather than UTC | Small change once the apps send it |
| Scope | Not in the signed milestone plan; a written change order if K6 Labs bills for it |
