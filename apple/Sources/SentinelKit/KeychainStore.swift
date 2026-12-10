import Foundation
import Security

/// Secrets at rest (enrollment links, guardian keys, the report key) in the Keychain,
/// readable only on this device after its first unlock and never included in backups
/// that move to another device (`...ThisDeviceOnly`).
public struct KeychainStore {
    public let service: String

    public init(service: String = "com.projectrobz.sentinel.secrets") {
        self.service = service
    }

    public enum Failure: Error, CustomStringConvertible {
        case status(OSStatus)
        public var description: String {
            "Keychain error \(self.code): \(SecCopyErrorMessageString(self.code, nil) as String? ?? "")"
        }
        var code: OSStatus { if case .status(let s) = self { return s }; return 0 }
    }

    private func query(_ name: String) -> [String: Any] {
        [kSecClass as String: kSecClassGenericPassword,
         kSecAttrService as String: service,
         kSecAttrAccount as String: name]
    }

    public func get(_ name: String) throws -> String? {
        var q = query(name)
        q[kSecReturnData as String] = true
        q[kSecMatchLimit as String] = kSecMatchLimitOne
        var out: CFTypeRef?
        let s = SecItemCopyMatching(q as CFDictionary, &out)
        if s == errSecItemNotFound { return nil }
        guard s == errSecSuccess, let d = out as? Data else { throw Failure.status(s) }
        return String(decoding: d, as: UTF8.self)
    }

    public func set(_ name: String, _ value: String?) throws {
        let q = query(name)
        guard let value else {
            let s = SecItemDelete(q as CFDictionary)
            guard s == errSecSuccess || s == errSecItemNotFound else { throw Failure.status(s) }
            return
        }
        let attrs: [String: Any] = [kSecValueData as String: Data(value.utf8),
                                    kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly]
        var s = SecItemUpdate(q as CFDictionary, attrs as CFDictionary)
        if s == errSecItemNotFound {
            s = SecItemAdd(q.merging(attrs) { $1 } as CFDictionary, nil)
        }
        guard s == errSecSuccess else { throw Failure.status(s) }
    }
}
