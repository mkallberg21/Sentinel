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

    /// One line for the user. Never quotes the message.
    public static func headline(_ v: Verdict) -> String {
        let who = v.institution ?? "who it claims to be"
        var h: String
        switch v.decision {
        case "deliver-verified": h = "Verified: \(v.institution ?? "sender")"
        case "deliver", "allow": h = "No problems found"
        case "warn": h = v.institution != nil ? "Caution: this claims to be \(who) and is not proven" : "Caution: risky pattern"
        case "quarantine", "hold": h = "Blocked: this is not \(who)"
        case "block": h = "Call blocked: not \(who)"
        case "silence": h = "Silenced"
        default: h = v.decision
        }
        if let p = v.safePhone { h += ". Contact them at \(p)" }
        return h
    }

    /// Link Guard verdict for the Safari extension, in the same shape the desktop app gives
    /// the browser extension: level (danger, caution, ok, verified), headline, institution,
    /// erased. Never includes the address.
    public static func linkVerdict(engine: SentinelEngine?, url: String) -> [String: Any] {
        guard url.hasPrefix("http://") || url.hasPrefix("https://"), url.utf8.count <= 8192 else {
            return ["level": "ok", "headline": "Not a web link", "erased": true]
        }
        guard let e = engine,
              let out = try? e.checkAction(actionJson: action(kind: "open-link", target: url), now: now()),
              let v = try? Verdict(json: out) else { return ["error": "engine unavailable"] }
        let level: String
        switch v.decision {
        case "deliver-verified": level = "verified"
        case "deliver", "allow": level = "ok"
        case "warn", "silence": level = "caution"
        default: level = "danger"
        }
        var r: [String: Any] = ["level": level, "headline": headline(v), "erased": v.erased]
        if let i = v.institution { r["institution"] = i }
        return r
    }

    /// Labels for the iOS Call Directory, ascending by number (as iOS requires).
    public static func callDirectoryEntries(engine: SentinelEngine?) -> [(Int64, String)] {
        guard let e = engine,
              let a = try? JSONSerialization.jsonObject(with: Data(e.callDirectoryEntries().utf8)) as? [[Any]]
        else { return [] }
        return a.compactMap { pair in
            guard pair.count == 2, let n = (pair[0] as? NSNumber)?.int64Value, let l = pair[1] as? String else { return nil }
            return (n, l)
        }
    }

    /// How the iOS Messages filter files a text from an unknown sender.
    public enum FilterCategory { case junk, transaction, none }

    /// Junk for impersonation (and a held item), transaction for a proven sender, none
    /// otherwise. iOS has no "warning" category for filtered texts, so an unproven claim
    /// is left in the normal inbox; the in-app check explains it.
    public static func filterCategory(engine: SentinelEngine?, sender: String, body: String) -> FilterCategory {
        guard let e = engine,
              let out = try? e.receive(itemJson: message(channel: "sms", from: sender, body: body), now: now()),
              let v = try? Verdict(json: out) else { return .none }
        switch v.decision {
        case "quarantine", "block", "hold": return .junk
        case "deliver-verified": return .transaction
        default: return .none
        }
    }
}
