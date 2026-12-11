# Installing Sentinel on a test iPhone (TestFlight)

The iOS app is built and signed on GitHub's Mac machines and sent to the test iPhone through TestFlight, so no Mac is needed. Workflow: `.github/workflows/testflight.yml`, manual runs only (Actions, testflight, Run workflow).

Until the Apple secrets exist, the workflow builds the app for real iPhones without signing and uploads nothing. That checks the device build now.

## One-time setup, once the Apple Developer account is approved

1. **Team ID**: developer.apple.com, Account, Membership details. Add it as the repository secret `APPLE_TEAM_ID`.
2. **App Store Connect API key**: App Store Connect, Users and Access, Integrations, App Store Connect API, Team Keys, `+`, access **Admin** (needed so the build can register the app, its extensions and the App Group). Download the `.p8` file (it can only be downloaded once) and keep it outside the repository. Secrets: `ASC_KEY_ID` (Key ID), `ASC_ISSUER_ID` (Issuer ID, shown above the key list), `ASC_KEY_P8` (the file's contents).
3. **App record**: App Store Connect, Apps, `+`, New App: platform iOS, name Sentinel (or any free name), bundle ID `com.projectrobz.sentinel` (it appears in the list after the first signed build registers it, or register it under developer.apple.com, Identifiers), SKU `sentinel`. Apple's API cannot create the app record, so this one step is by hand.
4. **Internal testers**: App Store Connect, the app, TestFlight, Internal Testing, `+` group, add the tester's Apple ID. Internal builds need no Apple review.

## Each build

1. Run the workflow. It archives, signs (automatic signing with the API key) and uploads build number = the run number.
2. In App Store Connect, the build shows under TestFlight after processing (5 to 30 minutes). The first time, answer the export compliance question.
3. On the iPhone, the TestFlight app offers the build. Install it.

## Notes

- The App Group `group.com.projectrobz.sentinel` is shared by the app, the message filter and the caller ID extension; automatic signing registers it on the first signed build.
- Live Caller ID Lookup needs a separate entitlement that Apple grants on request (developer.apple.com, Live Caller ID Lookup request form). It is not in this build.
- TestFlight builds expire after 90 days.
