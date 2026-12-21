import CryptoKit
import Foundation
import LocalAuthentication

/// Caller verification for contact centers (docs/CALLER-VERIFICATION.md).
///
/// One P-256 key per institution lives in the Secure Enclave, cannot be exported,
/// and can sign only after the member's biometric or device PIN. The key is registered
/// immediately after enrollment; a 72-hour cooling period on the institution's side
/// prevents a just-enrolled attacker from bypassing it. Two institutions use separate
/// keys so they cannot link the same member across keys.
///
/// Network calls go through the Sentinel service (and the oblivious relay) when one is
/// set; call them off the main actor.
public enum CallerVerification {

    // MARK: - Key management

    /// True when this device has a registered key for the institution and the caller can
    /// present the biometric prompt to sign an answer.
    public static func isRegistered(institutionId: String) -> Bool {
        (try? loadKey(institutionId: institutionId)) != nil
    }

    /// True when the device has a secure lock screen set up. Required before registration.
    public static func deviceHasLockScreen() -> Bool {
        let ctx = LAContext()
        var error: NSError?
        return ctx.canEvaluatePolicy(.deviceOwnerAuthentication, error: &error)
    }

    // MARK: - Registration

    /// Generate a P-256 Secure Enclave key for the institution and register it with the
    /// Sentinel service. Call once, right after enrollment. The returned body must be
    /// POSTed to /v1/member-key/{institution}.
    ///
    /// Returns the registration JSON body, or throws if the Secure Enclave is unavailable.
    public static func register(
        institutionId: String,
        engine: SentinelEngine,
        now: UInt64
    ) throws -> String {
        guard SecureEnclave.isAvailable else {
            throw CallerVerificationError.secureEnclaveUnavailable
        }
        // Generate (or load existing) key.
        let key = try ensureKey(institutionId: institutionId)
        let sec1 = sec1Hex(key.publicKey)
        let inHardware = true // Secure Enclave keys are always hardware-backed.
        return try engine.memberKeyRequest(
            institution: institutionId,
            sec1Hex: sec1,
            hardware: inHardware,
            now: now
        )
    }

    // MARK: - Answering a verification challenge

    /// Present a biometric / device-PIN prompt and sign the institution's challenge code.
    ///
    /// `code` is the 6-digit number on the contact-center agent's screen.
    /// `decision` is "approve", "deny" or "they-called-me".
    /// Returns the sealed answer JSON to POST to /v1/member-verify/answer/{institution}.
    ///
    /// Throws `CallerVerificationError.notRegistered` when no key exists for this institution.
    /// Throws `CallerVerificationError.authFailed` when the biometric prompt is cancelled or fails.
    public static func answer(
        institutionId: String,
        code: String,
        decision: String,
        engine: SentinelEngine,
        now: UInt64
    ) async throws -> String {
        guard let key = try? loadKey(institutionId: institutionId) else {
            throw CallerVerificationError.notRegistered
        }

        // Authenticate before accessing the key.
        try await authenticate(reason: "Confirm you are speaking with your institution.")

        // Build the unsigned body from the FFI.
        let sec1 = sec1Hex(key.publicKey)
        let unsealedJson = try engine.memberAnswerBody(
            institution: institutionId,
            code: code,
            decision: decision,
            sec1Hex: sec1,
            now: now
        )

        // Parse out the bytes to sign.
        guard
            let parsed = try? JSONSerialization.jsonObject(with: Data(unsealedJson.utf8)) as? [String: Any],
            let signingHex = parsed["signing_bytes"] as? String,
            let signingBytes = Data(hexString: signingHex)
        else {
            throw CallerVerificationError.signingFailed("Could not parse signing bytes from FFI")
        }

        // Sign with the Secure Enclave key.
        let sig = try key.signature(for: signingBytes)
        let derHex = sig.derRepresentation.hexString

        // Extract just the body for sealing.
        guard let bodyDict = parsed["body"] else {
            throw CallerVerificationError.signingFailed("No body in FFI response")
        }
        let bodyJson = String(
            decoding: (try? JSONSerialization.data(withJSONObject: bodyDict)) ?? Data(),
            as: UTF8.self
        )

        return try engine.memberAnswerSeal(bodyJson: bodyJson, derSigHex: derHex)
    }

    /// Remove the key for this institution from the Secure Enclave. Called on unenroll.
    public static func removeKey(institutionId: String) {
        let tag = keyTag(institutionId: institutionId)
        let query: [String: Any] = [
            kSecClass as String: kSecClassKey,
            kSecAttrApplicationTag as String: tag,
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
        ]
        SecItemDelete(query as CFDictionary)
    }

    // MARK: - Internal

    private static func keyTag(institutionId: String) -> Data {
        "com.projectrobz.sentinel.member.\(institutionId)".data(using: .utf8)!
    }

    private static func ensureKey(
        institutionId: String
    ) throws -> SecureEnclave.P256.Signing.PrivateKey {
        // Try to load an existing key first.
        if let existing = try? loadKey(institutionId: institutionId) { return existing }

        // Generate a new key with biometric authentication required.
        let ctx = LAContext()
        let rights = try SecAccessControl.create(
            protection: kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly,
            flags: [.privateKeyUsage, .biometryCurrentSet]
        )
        return try SecureEnclave.P256.Signing.PrivateKey(
            accessControl: rights,
            authenticationContext: ctx
        )
    }

    private static func loadKey(
        institutionId: String
    ) throws -> SecureEnclave.P256.Signing.PrivateKey {
        let tag = keyTag(institutionId: institutionId)
        let query: [String: Any] = [
            kSecClass as String: kSecClassKey,
            kSecAttrApplicationTag as String: tag,
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecReturnRef as String: true,
        ]
        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        guard status == errSecSuccess, let ref = item else {
            throw CallerVerificationError.notRegistered
        }
        return try SecureEnclave.P256.Signing.PrivateKey(dataRepresentation: (ref as! SecKey).dataRepresentation)
    }

    @MainActor
    private static func authenticate(reason: String) async throws {
        return try await withCheckedThrowingContinuation { cont in
            let ctx = LAContext()
            ctx.evaluatePolicy(
                .deviceOwnerAuthentication,
                localizedReason: reason
            ) { success, error in
                if success {
                    cont.resume()
                } else {
                    cont.resume(throwing: CallerVerificationError.authFailed(error?.localizedDescription ?? "Cancelled"))
                }
            }
        }
    }

    /// Compressed SEC1 encoding: 02 or 03 prefix, then x in 32 bytes.
    private static func sec1Hex(_ key: P256.Signing.PublicKey) -> String {
        // CryptoKit's x963Representation is 65 bytes: 04 || x || y (uncompressed).
        // Compress it: prefix 02 if y is even, 03 if odd.
        let raw = key.x963Representation
        let x = raw[1...32]
        let y = raw[33...64]
        let prefix: UInt8 = (y.last ?? 0) & 1 == 0 ? 0x02 : 0x03
        return ([prefix] + x).map { String(format: "%02x", $0) }.joined()
    }
}

// Overload for Secure Enclave keys.
extension CallerVerification {
    fileprivate static func sec1Hex(_ key: SecureEnclave.P256.Signing.PrivateKey) -> String {
        sec1Hex(key.publicKey)
    }

    fileprivate static func signature(
        key: SecureEnclave.P256.Signing.PrivateKey,
        for data: Data
    ) throws -> P256.Signing.ECDSASignature {
        try key.signature(for: data)
    }
}

// MARK: - Errors

public enum CallerVerificationError: Error, LocalizedError {
    case secureEnclaveUnavailable
    case notRegistered
    case authFailed(String)
    case signingFailed(String)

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
            throw error?.takeRetainedValue() ?? CallerVerificationError.secureEnclaveUnavailable
        }
        return ctrl
    }
}

// MARK: - Data / hex helpers

extension Data {
    fileprivate init?(hexString: String) {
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

    fileprivate var hexString: String {
        map { String(format: "%02x", $0) }.joined()
    }
}

private func hexNibble(_ c: Character) -> UInt8? {
    switch c {
    case "0"..."9": return UInt8(c.asciiValue! - 48)
    case "a"..."f": return UInt8(c.asciiValue! - 87)
    case "A"..."F": return UInt8(c.asciiValue! - 55)
    default: return nil
    }
}

// MARK: - SecKey data representation

extension SecKey {
    fileprivate var dataRepresentation: Data {
        var error: Unmanaged<CFError>?
        guard let data = SecKeyCopyExternalRepresentation(self, &error) as Data? else {
            return Data()
        }
        return data
    }
}
