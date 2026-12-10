# Secrets at rest

What the apps keep that would let someone impersonate the user or read their guardian alerts, and where it is kept.

| Secret | Android | iPhone | Desktop |
|---|---|---|---|
| Enrollment links (the pairwise secret with each institution) | SecureStore: AES-256-GCM under an Android Keystore key, ciphertext in no-backup app storage; replayed into the engine at start | Keychain, this device only | not kept (enroll again after a restart) |
| Guardian keys (either role) | SecureStore | Keychain | app data folder (not yet in the system keychain) |
| Scam-store report key | SecureStore | Keychain | app data folder |
| Mailbox password | no mail client | Keychain | not kept |

Android: the Keystore key never leaves the Keystore (hardware-backed where the phone has it). Each value is bound to its name (the name is the AES-GCM associated data), so a value moved to another name does not decrypt, and a tampered value is refused. Values saved in plain form by earlier builds are moved into SecureStore the first time they are read.

iPhone: generic-password items with `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`, so they are not restored to another device. Values earlier builds kept in UserDefaults are moved the first time they are read.

## Tests

- Android emulator (`SecureStoreOnDeviceTest`): round trip; nothing readable in the stored form; bound to its name; tampering refused; an enrollment is kept without its secret visible.
- Swift (`testSecretsLiveInTheKeychainNotInSettings`, on macOS in CI): enrollment and guardian key survive a restart through the Keychain and nothing secret is in UserDefaults. Package tests in the iOS Simulator have no app host and so no Keychain access group (error -34018); that test is skipped there and runs on macOS.

## Not built yet

- Desktop: Windows Credential Manager and macOS Keychain for the guardian and report keys.
- Sharing enrollments with the iPhone's message filter and caller ID extensions needs an App Group, which needs the Apple developer account.
