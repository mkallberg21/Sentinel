import Foundation

/// Data the app shares with its extensions through the App Group container
/// (`group.com.projectrobz.sentinel`). Apple's documentation says a Message Filter
/// extension cannot write to containers shared with its app, so data flows one way:
/// the app writes (registry, reported-number list, a feasibility probe), the extensions
/// read. Nothing secret is put here: enrollment secrets stay in the app's Keychain.
public enum SharedState {
    public static let group = "group.com.projectrobz.sentinel"
    static var store: UserDefaults? { UserDefaults(suiteName: group) }

    /// Milestone 1 device test: the app writes a fresh probe word; the message filter files
    /// a text reading "SENTINEL-PROBE <word>" as junk, and the call directory labels
    /// +1 202 555 0100 "Sentinel probe <word>", only if they can read it.
    @discardableResult
    public static func writeProbe() -> String {
        let word = String(UUID().uuidString.prefix(8)).lowercased()
        store?.set(word, forKey: "probe")
        return word
    }

    public static func readProbe() -> String? { store?.string(forKey: "probe") }

    /// True when `body` is the probe text for the word the app wrote.
    public static func isProbe(_ body: String) -> Bool {
        guard let w = readProbe() else { return false }
        return body.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() == "sentinel-probe \(w)"
    }

    public static let probeNumber: Int64 = 12_025_550_100

    // MARK: - Call Directory blocking numbers

    /// Phone numbers (E.164 strings) that have been reported and confirmed as scam
    /// numbers, written by the app after refreshing reported-number lists so that
    /// the Call Directory extension can block them without network access.
    public static func writeBlockingNumbers(_ numbers: [String]) {
        store?.set(numbers, forKey: "blocking-numbers")
    }

    public static func readBlockingNumbers() -> [String] {
        store?.stringArray(forKey: "blocking-numbers") ?? []
    }

    /// Converts an E.164 or formatted number string to the Int64 required by iOS
    /// Call Directory blocking. Returns nil when the string contains fewer than
    /// 7 digits (not a valid phone number).
    public static func blockingNumber(from string: String) -> Int64? {
        let digits = string.filter(\.isNumber)
        guard digits.count >= 7, let v = Int64(digits.suffix(15)) else { return nil }
        return v
    }
}
