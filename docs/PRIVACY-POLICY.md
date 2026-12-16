# Sentinel privacy policy (draft)

**Draft for review by counsel before publication.** Items in [brackets] are for Project ROBZ to fill in. Every statement below describes what the code does today; if a feature changes, this policy must change with it.

Effective date: [date]. Sentinel is provided by [Project ROBZ legal name], [address]. Contact: [privacy email].

## The short version

Sentinel checks your calls, texts, chat-app messages, links and online stores **on your device**. The content of your messages, the numbers that contact you, your contacts and the sites you visit are not sent to us or to anyone else. We receive only what you choose to send: your email address if you ask for the weekly report, and the address of a store you report as a scam.

## What Sentinel reads on your device, and why

| Feature | What it reads | What happens to it |
|---|---|---|
| Warn on texts (Android) | Incoming text messages: sender and text | Checked on the device for impersonation of banks, agencies and companies, then erased from memory. Not stored, not sent |
| Chat app checks (Android) | Notifications from the chat and social apps Sentinel lists: sender name and message preview | Same as texts. Notifications from other apps are not read. Sentinel never dismisses or replies to notifications |
| Screen my calls | The incoming caller's number | Checked on the device against the institution registry and, for institutions that take part, against a list the institution publishes of calls it really made. Not stored, not sent |
| Link Guard | Names of sites apps on the device look up (for example "example.com") | Checked on the device against known scam and lookalike sites. Lookups that are not stopped go to your usual lookup service, as they would without Sentinel. Not stored, not sent to us |
| Shop Check, QR scan, links shared to Sentinel | The web address, and on desktop the visible text of a store page | Checked on the device. Not stored, not sent |
| Desktop: Inbox Check, call voice check | Email you choose to scan; call audio while the voice check is on | Checked on the computer and erased. Not stored, not sent |

Sentinel keeps a short list of recent results as labels only (for example "text: likely scam") and weekly counts of what it checked and stopped. These stay on your device.

## What we receive

- **Weekly report (optional).** If you sign up, we receive your email address and, once a week, counts only: how many items of each kind (calls, texts, email, chat apps, links, stores, voice) were checked, warned about and stopped. No message content, numbers, names, sites or contacts. We use your address only to send the report and its confirmation. "Stop the weekly email" in the app, or the link in any report, deletes your address and subscription. Reports go through a privacy relay, so the service receiving the counts does not see your device's internet address.
- **Scam-store reports (optional).** When you tap Report on a store, the store's web address is sent to the Sentinel service so other users can be warned once enough people report it. It is not linked to you.
- **Family Guardian (optional).** If you pair with a family member, alerts are encrypted on your device so that only their device can read them. Our relay holds the sealed alert until their device collects it (at most 14 days) and cannot read it.
- **Registry and institution checks.** Your device downloads the signed list of institutions, and for calls, the call list of a participating institution. These downloads go through a privacy relay and contain nothing about you; the institution does not learn which customer or phone asked.
- **Confirming it is you when you call your institution (only if you set up that institution in Sentinel).** When you set it up, your phone makes a key that stays on the phone and sends the institution the public half, so the institution can later check that an answer came from your phone. When an agent reads you a code and you answer in the app, your answer (the code and "it's me", "not me" or "they called me") goes to that institution, signed by the key. Both pass through our service with a tag that changes every minute, so we cannot tell who sent them; the institution can, because it set you up. A separate key is made for each institution, so institutions cannot match you to each other by key.
- **Scam pressure signal (only for an institution you set up, and only when its own app asks during a payment).** The institution's app may ask Sentinel whether you have been targeted by a scam in the last 30 minutes. Sentinel answers with one of three levels (none, elevated, high) and one general category (for example "impersonation contact"), valid for 5 minutes and for that one payment. It never includes what a message said, who sent it, numbers, links or other institutions.

We do not sell data, show ads, or use analytics or crash-reporting services.

## Storage and security

Data we receive is stored by [hosting provider, region] and sent over encrypted connections (HTTPS). Weekly report subscriptions are kept until you stop them. Scam-store reports are kept [period]. Device-side keys are kept in the device's secure key store.

## Your choices

Each feature that reads data on your device asks first and can be turned off in Sentinel or in your device's settings. Uninstalling Sentinel removes everything it kept on the device. To ask about or delete data we hold, contact [privacy email].

## Children

Sentinel is not directed to children under 13 [or the age set by local law].

## Changes

We will post changes here and, for material changes, notify weekly report subscribers by email.
