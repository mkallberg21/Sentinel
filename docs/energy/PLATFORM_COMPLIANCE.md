# Platform compliance: background work, permissions and APIs

13 December 2026. Basis: `android/app/src/main/AndroidManifest.xml`, `apple/App/project.yml`, `docs/GOOGLE-PLAY.md`. Apple guideline text was quoted from the App Store Review Guidelines on 13 December 2026. Google Play policy text is quoted in `docs/GOOGLE-PLAY.md`. **Not reviewed by counsel or by either store**: no Sentinel build has been submitted to the App Store or Google Play.

## What Sentinel uses today

### Android

| Item | Used for | Background behaviour | Review risk | Justify or remove |
|---|---|---|---|---|
| `RECEIVE_SMS` | Check each incoming text | Broadcast per text; branch also moves the check off the main thread (`goAsync`) | **High.** Restricted permission: only the default SMS app or an approved exception. The fitting exception is "Caller ID, spam detection, and/or spam blocking"; exceptions are "temporary" and granted only when no alternative exists | Declare as spam detection (text drafted in `GOOGLE-PLAY.md`). **In an embedded SDK, a bank app asking for SMS access will very likely be refused**: the core function of a banking app is not spam detection. Remove from the SDK; keep it only in the standalone Sentinel app |
| Call screening role (`CallScreeningService`) | Check calls as they ring | System binds it per call | Low: a role, not a restricted permission. Only one app can hold it | **Not available to an embedded SDK in practice**: the bank app would have to ask the customer to make it the call screening app, displacing the carrier's or Google's. Standalone app only |
| Notification listener (`ChatNotificationListener`) | Check chat app messages | System binds it per notification | Medium: no declaration form, but reviewers check the prominent disclosure | Standalone app only. Not suitable for a banking app's SDK (reads other apps' notifications) |
| `VpnService` (Link Guard) | Local DNS check of sites | **Persistent while on** (user-enabled). Not yet measured | Medium: allowed for device security apps; must be described in the listing | Standalone app only |
| JobScheduler (`GuardianJob`) | Family Guardian | Periodic 15 minutes, network required, only while paired, persisted (`RECEIVE_BOOT_COMPLETED`) | Low: OS-scheduled and batched, which the platform prefers | Keep. Consider 60 minutes for the guardian side as a risk-adaptive option (decision) |
| `POST_NOTIFICATIONS`, `INTERNET`, `ACCESS_NETWORK_STATE` | Warnings, service calls | None | Low | Keep |
| Foreground services | **None declared** | None | n/a | Keep it that way: Android 14+ requires a declared type and Play review for each |
| Wake locks, alarms, `SCHEDULE_EXACT_ALARM` | **None** | None | n/a | Keep |
| 60-second beacon loop (`main` only) | Beacon freshness | Thread loop while the process is alive | Medium: drains battery with nothing to show for it; shows up as Android vitals wake-ups and CPU | **Removed on branch `energy-event-driven`** (needs your decision, see SUMMARY.md) |
| Accessibility API | **Not used** | n/a | n/a | Keep it unused. If coverage row 14 is built, only *read* the list of enabled services (`AccessibilityManager`); never declare an `AccessibilityService`. Play restricts the AccessibilityService API to tools for people with disabilities |

### iOS

| Item | Used for | Background behaviour | Review risk | Justify or remove |
|---|---|---|---|---|
| Messages filter extension (`com.apple.identitylookup.message-filter`) | Unknown-sender texts | Runs per text, sandboxed, no network | Low: purpose-built API | Standalone app. An embedded SDK cannot add an extension to the host app without the host shipping it, and the user must pick one filter app in Settings |
| Call Directory extension | Labels for registered numbers | Runs only when the app asks iOS to reload it | Low | Same as above |
| Share extension, Safari web extension | Check shared items and links | On use only | Low | Standalone app |
| `UIBackgroundModes` | **None declared** | None | n/a | Keep. Guideline 2.5.4: "apps may only use background services for their intended purposes: VoIP, audio playback, location, task completion, local notifications, etc." Sentinel's work fits none of them |
| Push notifications | **None** today | n/a | Guideline 4.5.4: "must not be required for the app to function, and should not be used to send sensitive personal or confidential information" | When push is built (coverage plan), the payload carries no customer data: only "check now" and an opaque id, with the detail fetched in the app |

## What the embedded SDK may use (proposal)

| Capability | Android | iOS | Permission or declaration | Reviewer risk |
|---|---|---|---|---|
| Event checks in the host app (open, login, payment) | Plain calls from the host | Same | None | Low |
| Device integrity | Play Integrity API (standard request) | App Attest and DeviceCheck | None; App Attest needs the host's entitlement | Low |
| Push-triggered checks | Host's FCM token, data message handed to the SDK | Host's APNs token; a visible alert or a background notification (`content-available`, throttled by iOS) | Host already has push | Low if the payload has no personal data (4.5.4) |
| OS-scheduled background | WorkManager or JobScheduler, batched, unmetered network for deferrable work | `BGAppRefreshTask` (needs the `fetch` background mode and permitted identifiers), only if a gap needs it | Background mode declared by the host | **Medium on iOS**: the host must justify the mode; propose none until a gap is proven |
| Payment-time signals | `AudioManager` mode, `setHideOverlayWindows`, enabled accessibility services list, `<queries>` for named remote-access apps | `CXCallObserver`, `UIScreen.isCaptured` | `HIDE_OVERLAY_WINDOWS` (normal permission); `<queries>` entries, **not** `QUERY_ALL_PACKAGES` (Play restricts it) | Low |
| Calls, texts, chats as they arrive | **Not in the SDK** (roles and restricted permissions belong to the standalone app) | **Not in the SDK** | n/a | n/a |

Guideline 2.5.14 ("explicit user consent and a clear visual and/or audible indication when recording... user activity") rules out any screen or input recording in the SDK. Detecting that *someone else* is sharing the screen (`isCaptured`) is not recording, and is fine.

## What the institution must declare in its own listing

| Item | Google Play (Data safety form) | App Store (privacy "nutrition" label) |
|---|---|---|
| Device integrity verdicts | "App info and performance" / device or other IDs, if the verdict or attestation key is sent to the server; purpose: fraud prevention, security | "Identifiers: Device ID" if linked; purpose: App Functionality / fraud prevention |
| Counts-only telemetry (TELEMETRY.md) | "App activity" or "App info and performance: diagnostics"; not shared | "Diagnostics: Performance Data"; not linked to the user |
| Push token use for security checks | Covered by the host's existing declaration | Same |
| Beacon fetches (oblivious relay) | None collected: the relay sees the phone's IP but not the request, and the institution sees the request but not the IP (once the relay is run by an independent operator, GAP in workstream 2) | Same |
| SDK third-party disclosure | K6 listed as a service provider (processor) | "Third-party SDK" listed; Apple requires a **privacy manifest** (`PrivacyInfo.xcprivacy`) in the SDK declaring required-reason APIs. **GAP: none exists** |

## GAPs found by this review

1. **No iOS privacy manifest** (`PrivacyInfo.xcprivacy`) for SentinelKit. Required for SDKs that use required-reason APIs (for example file timestamps or `UserDefaults`). Must be added before any host app ships it.
2. **SMS, call screening, notification access and VPN are standalone-app capabilities.** An SDK built from today's Android app would carry permissions a bank app cannot justify. The SDK needs its own manifest with none of them.
3. **No store submission yet.** Every "Low" above is our reading, not a reviewer's.
