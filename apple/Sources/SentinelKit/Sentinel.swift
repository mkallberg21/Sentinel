import Foundation

/// Swift-side helpers over the generated bindings (`sentinel_ffi.swift`).
public enum Sentinel {
    public static func now() -> UInt64 { UInt64(Date().timeIntervalSince1970) }

    /// Shown while the institution registry has expired and no newer one could be downloaded
    /// (docs/RESILIENCE.md). Protection keeps running; nothing is shown as verified. Same
    /// words as Android and the desktop.
    public static let registryOutOfDate = "Sentinel's list of institutions is out of date. Scam checks still run, but no call, text or email can be shown as verified until a newer list downloads. Connect to the internet and open Sentinel to update it."

    public static func registryNotice(_ engine: SentinelEngine, now: UInt64 = now()) -> String? {
        engine.registryExpired(now: now) ? registryOutOfDate : nil
    }

    /// Shown when the signed registry names a minimum iPhone build above this one
    /// (docs/REGISTRY-RELEASES.md, "Minimum app versions"). Same words as Android and desktop.
    public static let updateNeeded = "This version of Sentinel is out of date. Checks still run, but some protections need the newest version. Update Sentinel from the App Store."

    /// The app's `CFBundleVersion` as a number (0 if it is missing or not a whole number).
    public static func appBuild(_ bundle: Bundle = .main) -> UInt64 {
        UInt64(bundle.object(forInfoDictionaryKey: "CFBundleVersion") as? String ?? "") ?? 0
    }

    public static func updateNotice(_ engine: SentinelEngine, build: UInt64 = appBuild()) -> String? {
        engine.updateRequired(platform: "ios", build: build) ? updateNeeded : nil
    }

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

    /// Why, in words, for a contradiction code. Never quotes the message.
    public static func reasonText(_ code: String) -> String {
        switch code {
        case "sender-number-not-theirs": return "sent from a number they do not use"
        case "sender-domain-not-theirs": return "sent from an address they do not use"
        case "link-not-theirs": return "the link goes to a site they do not own"
        case "callback-not-theirs": return "the number to call is not theirs"
        case "proven-someone-else": return "it is provably from someone else"
        case "beacon-denied": return "they confirmed they did not contact you"
        case "pass-refused": return "its Sender Pass is invalid or reused"
        case "own-domain-failed-dmarc": return "their own email system says they did not send it"
        case "carrier-says-spoofed": return "your phone carrier says this caller ID was faked"
        case "unproven-agent-claim": return "it claims to be their automated assistant and cannot prove it"
        case "agent-out-of-scope": return "their assistant is asking for something it is never allowed to ask for"
        default: return code
        }
    }

    /// A single link (no spaces, starting http or www.) is checked as a link; anything else
    /// as a message.
    public static func isSingleLink(_ text: String) -> Bool {
        let t = text.trimmingCharacters(in: .whitespacesAndNewlines)
        return !t.isEmpty && !t.contains(where: { $0.isWhitespace }) && (t.hasPrefix("http://") || t.hasPrefix("https://") || t.hasPrefix("www."))
    }

    /// Share sheet: text shared from Mail, WhatsApp or any app, checked as a message on the
    /// phone. Same shape as `linkVerdict`: level (danger, caution, ok, verified), headline,
    /// why, erased. Never quotes the text.
    public static func sharedTextVerdict(engine: SentinelEngine?, text: String) -> [String: Any] {
        guard let engine else { return ["level": "caution", "headline": "Sentinel could not start its check.", "why": [], "erased": false] }
        do {
            let v = try Verdict(json: try engine.receive(itemJson: message(channel: "sms", from: "", body: text), now: now()))
            let level: String
            switch v.decision {
            case "deliver-verified": level = "verified"
            case "deliver": level = "ok"
            case "warn": level = "caution"
            default: level = "danger"
            }
            return ["level": level, "headline": headline(v), "why": v.reasons.map(reasonText), "institution": v.institution as Any, "erased": v.erased]
        } catch {
            return ["level": "caution", "headline": "Sentinel could not check this text.", "why": [], "erased": false]
        }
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

    /// Shop Check verdict for a store page or a link, in the shape the browser extension
    /// expects: kind "shop", level, headline, why, brand_site, erased. `page` holds `url`
    /// and, from the extension's content script, `title`, `text` and `checkout_hosts`.
    public static func shopVerdict(engine: SentinelEngine?, page: [String: Any]) -> [String: Any] {
        guard let url = page["url"] as? String, url.hasPrefix("http://") || url.hasPrefix("https://"), url.utf8.count <= 8192 else {
            return ["level": "ok", "headline": "Not a web link", "erased": true]
        }
        var p: [String: Any] = ["url": url]
        if let t = page["title"] as? String { p["title"] = String(t.prefix(300)) }
        if let t = page["text"] as? String { p["text"] = String(t.prefix(20000)) }
        if let h = page["checkout_hosts"] as? [String] { p["checkout_hosts"] = Array(h.prefix(20)) }
        if let d = page["domain_age_days"] as? Int { p["domain_age_days"] = d }
        guard let e = engine,
              let json = try? JSONSerialization.data(withJSONObject: p),
              let out = try? e.checkShop(pageJson: String(decoding: json, as: UTF8.self)),
              let o = try? JSONSerialization.jsonObject(with: Data(out.utf8)) as? [String: Any],
              let v = o["verdict"] as? [String: Any] else { return ["error": "engine unavailable"] }
        let receipt = (o["receipt"] as? [String: Any])?["report"] as? [String: Any]
        var r: [String: Any] = [
            "kind": "shop",
            "level": v["level"] as? String ?? "ok",
            "headline": v["headline"] as? String ?? "",
            "why": o["why"] as? [String] ?? [],
            "erased": receipt?["verified"] as? Bool ?? false,
        ]
        if let b = v["brand_site"] as? String { r["brand_site"] = b }
        return r
    }

    /// The more serious of the link check and the Shop Check address check.
    public static func linkOrShopVerdict(engine: SentinelEngine?, url: String) -> [String: Any] {
        let link = linkVerdict(engine: engine, url: url)
        let shop = shopVerdict(engine: engine, page: ["url": url])
        let rank = { (l: Any?) -> Int in ["danger": 3, "caution": 2][l as? String ?? ""] ?? 0 }
        return rank(shop["level"]) > rank(link["level"]) ? shop : link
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
