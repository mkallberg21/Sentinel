import Foundation

/// Account security check (change order 4) on iPhone: the member answers a short checklist
/// about their bank and email settings. Nothing is read from those accounts and nothing
/// leaves the phone; answers are kept in this app's own defaults only. Questions and the
/// report come from the shared Rust core (`sentinel-shield` `accounts`), as on Android and
/// desktop.
public struct AccountCheck {
    public struct Choice: Hashable {
        public let value: String
        public let label: String
    }

    public static let choices = [Choice(value: "yes", label: "Yes"), Choice(value: "no", label: "No"), Choice(value: "not-sure", label: "Not sure")]
    private let defaults: UserDefaults
    private let key = "account-check.answers"

    /// `defaults` is injectable so tests use their own suite and never touch the app's.
    public init(defaults: UserDefaults = .standard) { self.defaults = defaults }

    /// Stored answers: id to "yes", "no" or "not-sure".
    public func answers() -> [String: String] {
        guard let s = defaults.string(forKey: key),
              let o = try? JSONSerialization.jsonObject(with: Data(s.utf8)) as? [String: Any],
              let a = o["answers"] as? [String: String] else { return [:] }
        return a
    }

    public func answer(_ id: String, _ value: String) {
        var a = answers()
        a[id] = value
        save(a)
    }

    public func clear() { defaults.removeObject(forKey: key) }

    /// The report: summary, done, total, urgent, unanswered and lines (to-do first).
    public func report() throws -> [String: Any] {
        let r = try accountCheckReport(answersJson: json(answers()))
        return try JSONSerialization.jsonObject(with: Data(r.utf8)) as! [String: Any]
    }

    private func save(_ a: [String: String]) { defaults.set(json(a), forKey: key) }

    private func json(_ a: [String: String]) -> String {
        let d = try! JSONSerialization.data(withJSONObject: ["format": 1, "answers": a], options: [.sortedKeys])
        return String(decoding: d, as: UTF8.self)
    }
}
