import Foundation

/// Swift-side helpers over the generated bindings (`sentinel_ffi.swift`).
public enum Sentinel {
    public static func now() -> UInt64 { UInt64(Date().timeIntervalSince1970) }

    /// Item JSON for the engine. Build it as late as possible and drop it right after.
    public static func message(channel: String, from: String, body: String, stir: String? = nil) -> String {
        var o: [String: Any] = ["channel": channel, "from": from, "body": body]
        if let stir { o["evidence"] = ["stir": stir] }
        let d = try! JSONSerialization.data(withJSONObject: o)
        return String(decoding: d, as: UTF8.self)
    }

    public static func action(kind: String, target: String) -> String {
        let d = try! JSONSerialization.data(withJSONObject: ["kind": kind, "target": target])
        return String(decoding: d, as: UTF8.self)
    }

    /// Parsed outcome: the fields the app shows. No content is ever part of an outcome.
    public struct Verdict {
        public let decision: String
        public let tier: String
        public let institution: String?
        public let reasons: [String]
        public let safePhone: String?
        public let erased: Bool

        public init(json: String) throws {
            let o = try JSONSerialization.jsonObject(with: Data(json.utf8)) as! [String: Any]
            decision = (o["decision"] as? String) ?? (o["intervention"] as? String) ?? "hold"
            tier = o["tier"] as? String ?? "no-claim"
            institution = o["institution"] as? String
            reasons = o["contradictions"] as? [String] ?? []
            safePhone = (o["safe_route"] as? [String: Any])?["phone"] as? String
            let receipt = o["receipt"] as? [String: Any]
            erased = ((receipt?["report"] as? [String: Any])?["verified"] as? Bool) ?? false
        }
    }
}
