import CryptoKit
import Foundation
import LocalAuthentication

/// Caller verification for contact centers (docs/CALLER-VERIFICATION.md).
///
/// One P-256 key per institution lives in the Secure Enclave. The key's encrypted
/// data representation (a blob only this phone's Secure Enclave can use) is stored in
/// the Keychain as kSecClassGenericPassword. Loading the key requires biometrics and
/// passes the same authenticated LAContext to CryptoKit, so the member sees exactly
/// one Face ID prompt. The passcode alone cannot approve a caller.
///
/// Network calls go through the Sentinel service (and the oblivious relay) when one is
/// set; call them off the main actor.
///
/// Note: the Secure Enclave path cannot run on the Simulator or on hardware without
/// a Secure Enclave. Full end-to-end testing (register, wait, answer) requires a real
/// iPhone with Face ID or Touch ID and a matching pilot service deployment.
public enum CallerVerification {

    // MARK: - Keychain constants

    private static let keychainService = "com.projectrobz.sentinel.member"

    // MARK: - Public API

    /// True when this device has a registered (saved) key blob for the institution.
    public static func isRegistered(institutionId: String) -> Bool {
        (try? loadBlob(institutionId: institutionId)) != nil
    }

    /// True when the device has a secure lock screen. Required before registration.
    public static func deviceHasLockScreen() -> Bool {
        let ctx = LAContext()
        var error: NSError?
        return ctx.canEvaluatePolicy(.deviceOwnerAuthentication, error: &error)
    }

    // MARK: - Registration

    /// Generate a P-256 Secure Enclave key for the institution and register it with the
    /// Sentinel service. Reuses an existing saved key rather than creating a second one
    /// (which would restart the institution's 72-hour cooling period). Call once right
    /// after enrollment. The returned body must be POSTed to /v1/member-key/{institution}.
    ///
    /// `keyMaker` is injectable for tests; use `.live` in production.
    ///
    /// Throws `CallerVerificationError.secureEnclaveUnavailable` on hardware that lacks
    /// a Secure Enclave (all Simulators and hardware older than iPhone 5s).
    public static func register(
        institutionId: String,
        engine: SentinelEngine,
        now: UInt64,
        keyMaker: KeyMaker = .live
    ) throws -> String {
        guard SecureEnclave.isAvailable else {
            throw CallerVerificationError.secureEnclaveUnavailable
        }

        // Reuse an existing key so the 72-hour cooling period is not restarted.
        let key: SecureEnclave.P256.Signing.PrivateKey
        if let saved = try? loadBlob(institutionId: institutionId),
           let loaded = try? SecureEnclave.P256.Signing.PrivateKey(dataRepresentation: saved) {
            key = loaded
        } else {
            key = try keyMaker.make()
            // Save the blob so loadBlob can retrieve it later.
            try saveBlob(key.dataRepresentation, institutionId: institutionId)
        }

        return try engine.memberKeyRequest(
            institution: institutionId,
            sec1Hex: sec1Hex(key.publicKey),
            hardware: true,
            now: now
        )
    }

    // MARK: - Answering a verification challenge

    /// Present a biometric-only prompt and sign the institution's challenge code.
    ///
    /// `code` is the 6-digit number on the contact-center agent's screen.
    /// `decision` is "approve", "deny" or "they-called-me".
    /// Returns the sealed answer JSON to POST to /v1/member-verify/answer/{institution}.
    ///
    /// One LAContext is created, evaluated with .deviceOwnerAuthenticationWithBiometrics,
    /// and then passed to CryptoKit when loading the key. The member sees exactly one
    /// Face ID prompt. The device passcode alone cannot approve a caller.
    ///
    /// Throws `CallerVerificationError.notRegistered` when no blob is in the Keychain.
    /// Throws `CallerVerificationError.authFailed` when Face ID is cancelled or fails.
    public static func answer(
        institutionId: String,
        code: String,
        decision: String,
        engine: SentinelEngine,
        now: UInt64
    ) async throws -> String {
        guard let blob = try? loadBlob(institutionId: institutionId) else {
            throw CallerVerificationError.notRegistered
        }

        // One context, one biometric-only prompt. Passcode alone does not satisfy
        // .deviceOwnerAuthenticationWithBiometrics.
        let ctx = LAContext()
        try await biometricAuthenticate(context: ctx, reason: "Confirm you are speaking with your institution.")

        // Load the key with the authenticated context so CryptoKit does not prompt again.
        let key = try SecureEnclave.P256.Signing.PrivateKey(
            dataRepresentation: blob,
            authenticationContext: ctx
        )

        // Build the unsigned body from the FFI.
        let unsealedJson = try engine.memberAnswerBody(
            institution: institutionId,
            code: code,
            decision: decision,
            sec1Hex: sec1Hex(key.publicKey),
            now: now
        )

        guard
            let parsed = try? JSONSerialization.jsonObject(with: Data(unsealedJson.utf8)) as? [String: Any],
            let signingHex = parsed["signing_bytes"] as? String,
            let signingBytes = Data(hexString: signingHex),
            let bodyDict = parsed["body"]
        else {
            throw CallerVerificationError.signingFailed("Could not parse signing bytes from FFI")
        }

        let sig = try key.signature(for: signingBytes)
        let bodyJson = String(
            decoding: (try? JSONSerialization.data(withJSONObject: bodyDict)) ?? Data(),
            as: UTF8.self
        )
        return try engine.memberAnswerSeal(bodyJson: bodyJson, derSigHex: sig.derRepresentation.hexString)
    }

    /// Remove the saved key blob for this institution. Call on unenroll.
    public static func removeKey(institutionId: String) {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: keychainService,
            kSecAttrAccount as String: institutionId,
        ]
        SecItemDelete(query as CFDictionary)
    }

    // MARK: - Keychain helpers (internal; exposed for Simulator tests)

    /// Save `blob` as a generic password in the Keychain under the institution account.
    static func saveBlob(_ blob: Data, institutionId: String) throws {
        removeKey(institutionId: institutionId) // delete stale entry first
        let attrs: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: keychainService,
            kSecAttrAccount as String: institutionId,
            kSecValueData as String: blob,
            kSecAttrAccessible as String: kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly,
        ]
        let status = SecItemAdd(attrs as CFDictionary, nil)
        guard status == errSecSuccess else {
            throw CallerVerificationError.keychainError(status)
        }
    }

    /// Load the saved blob for the institution, or throw `notRegistered`.
    static func loadBlob(institutionId: String) throws -> Data {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: keychainService,
            kSecAttrAccount as String: institutionId,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne,
        ]
        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        guard status == errSecSuccess, let data = item as? Data else {
            throw CallerVerificationError.notRegistered
        }
        return data
    }

    // MARK: - Private

    @MainActor
    private static func biometricAuthenticate(context: LAContext, reason: String) async throws {
        return try await withCheckedThrowingContinuation { cont in
            context.evaluatePolicy(
                .deviceOwnerAuthenticationWithBiometrics,
                localizedReason: reason
            ) { success, error in
                if success {
                    cont.resume()
                } else {
                    cont.resume(throwing: CallerVerificationError.authFailed(
                        error?.localizedDescription ?? "Cancelled"
                    ))
                }
            }
        }
    }

    /// Compressed SEC1 encoding: 02 or 03 prefix, then x in 32 bytes.
    static func sec1Hex(_ key: P256.Signing.PublicKey) -> String {
        let raw = key.x963Representation // 04 || x (32) || y (32)
        let x = raw[1...32]
        let y = raw[33...64]
        let prefix: UInt8 = (y.last ?? 0) & 1 == 0 ? 0x02 : 0x03
        return ([prefix] + x).map { String(format: "%02x", $0) }.joined()
    }
}

// MARK: - KeyMaker (injectable for tests)

/// Wraps Secure Enclave key creation so tests can inject a stand-in blob.
public struct KeyMaker {
    let make: () throws -> SecureEnclave.P256.Signing.PrivateKey

    /// Creates a real Secure Enclave key with biometric-current-set access control.
    public static let live = KeyMaker {
        let rights = try SecAccessControl.create(
            protection: kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly,
            flags: [.privateKeyUsage, .biometryCurrentSet]
        )
        return try SecureEnclave.P256.Signing.PrivateKey(accessControl: rights)
    }
}

// MARK: - Errors

public enum CallerVerificationError: Error, LocalizedError {
    case secureEnclaveUnavailable
    case notRegistered
    case authFailed(String)
    case signingFailed(String)
    case keychainError(OSStatus)

    public var errorDescription: String? {
        switch self {
        case .secureEnclaveUnavailable:
            return "This device does not have a Secure Enclave. Caller verification requires Face ID or Touch ID hardware."
        case .notRegistered:
            return "This device is not registered for caller verification with this institution. Enroll first."
        case .authFailed(let reason):
            return "Authentication failed: \(reason)"
        case .signingFailed(let detail):
            return "Could not sign the verification: \(detail)"
        case .keychainError(let status):
            return "Keychain error \(status). Try re-enrolling."
        }
    }
}

// MARK: - SecAccessControl helper

extension SecAccessControl {
    fileprivate static func create(
        protection: CFString,
        flags: SecAccessControlCreateFlags
    ) throws -> SecAccessControl {
        var error: Unmanaged<CFError>?
        guard let ctrl = SecAccessControlCreateWithFlags(
            kCFAllocatorDefault, protection, flags, &error
        ) else {
            throw error?.takeRetainedValue() as Error? ?? CallerVerificationError.secureEnclaveUnavailable
        }
        return ctrl
    }
}

// MARK: - Data / hex helpers

extension Data {
    init?(hexString: String) {
        let chars = Array(hexString)
        guard hexString.count % 2 == 0 else { return nil }
        var bytes = [UInt8]()
        bytes.reserveCapacity(chars.count / 2)
        for i in stride(from: 0, to: chars.count, by: 2) {
            guard let high = hexNibble(chars[i]), let low = hexNibble(chars[i + 1]) else { return nil }
            bytes.append((high << 4) | low)
        }
        self = Data(bytes)
    }

    var hexString: String { map { String(format: "%02x", $0) }.joined() }
}

private func hexNibble(_ c: Character) -> UInt8? {
    switch c {
    case "0"..."9": return UInt8(c.asciiValue! - 48)
    case "a"..."f": return UInt8(c.asciiValue! - 87)
    case "A"..."F": return UInt8(c.asciiValue! - 55)
    default: return nil
    }
}
