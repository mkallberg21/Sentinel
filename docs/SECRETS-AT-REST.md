# Secrets at rest

What the apps keep that would let someone impersonate the user or read their guardian alerts, and where it is kept.

| Secret | Android | iPhone | Desktop |
|---|---|---|---|
| Enrollment links (the pairwise secret with each institution) | SecureStore: AES-256-GCM under an Android Keystore key, ciphertext in no-backup app storage; replayed into the engine at start | Keychain, this device only | OS key store (only the institution ids are in a plain file) |
| Guardian keys (either role) | SecureStore | Keychain | OS key store |
| Scam-store report key | SecureStore | Keychain | OS key store |
| Mailbox password | no mail client | Keychain | OS key store, only while new-mail watching is on |
| Family code word (slow salted hash, never the word) | SecureStore | Keychain | OS key store |

Android: the Keystore key never leaves the Keystore (hardware-backed where the phone has it). Each value is bound to its name (the name is the AES-GCM associated data), so a value moved to another name does not decrypt, and a tampered value is refused. Values saved in plain form by earlier builds are moved into SecureStore the first time they are read.

Desktop: the OS key store is Windows Credential Manager, the macOS Keychain or the Secret Service on Linux (`desktop/src/keystore.rs`). Guardian keys and the report key that an earlier build kept in the app data folder are moved into it at the next start, and the file is rewritten without them. A Linux desktop with no keyring running has no key store: there the keys stay in the app data folder, and the guardian status reports `keys_in_os_key_store: false`.

iPhone: generic-password items with `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`, so they are not restored to another device. Values earlier builds kept in UserDefaults are moved the first time they are read.

## Tests

- Android emulator (`SecureStoreOnDeviceTest`): round trip; nothing readable in the stored form; bound to its name; tampering refused; an enrollment is kept without its secret visible.
- Swift (`testSecretsLiveInTheKeychainNotInSettings`, on macOS in CI): enrollment and guardian key survive a restart through the Keychain and nothing secret is in UserDefaults. Package tests in the iOS Simulator have no app host and so no Keychain access group (error -34018); that test is skipped there and runs on macOS.
- Desktop (`--keystore-check`, in CI on Windows and macOS): round trip through the real key store; the report key is read from it and no `reporter.key` file is left. `--guardian-check` on Windows in CI: after pairing, the keys are in Credential Manager and not in `guardian.json`; a `guardian.json` written by an older build with the keys in it is migrated and both roles stay paired. The same check on Linux in CI (no keyring) confirms the fallback: keys in the file and the status says so.

## Not built yet

- Sharing enrollments with the iPhone's message filter and caller ID extensions needs an App Group, which needs the Apple developer account.
