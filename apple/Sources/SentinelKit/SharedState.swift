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
}
