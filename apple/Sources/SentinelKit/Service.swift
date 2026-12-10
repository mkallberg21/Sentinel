import Foundation

/// Requests to the Sentinel service from the iPhone app: directly, or through the
/// oblivious relay (RFC 9458) so the service never sees the phone's address. Also Shop
/// Check (lists, domain age, reports) and Family Guardian (pairing, alerts).
///
/// Settings and pairing state live in `UserDefaults` in this build; the private keys in
/// them belong in the Keychain before release.
public final class SentinelService {
    public let defaults: UserDefaults
    public let engine: SentinelEngine?
    private var keys: (String, Data)?
    private var list: String?

    public init(engine: SentinelEngine?, defaults: UserDefaults = .standard) {
        self.engine = engine
        self.defaults = defaults
    }

    // MARK: settings

    public var relay: String {
        get { defaults.string(forKey: "sentinel.relay") ?? "" }
        set { defaults.set(Self.clean(newValue) ?? "", forKey: "sentinel.relay") }
    }
    /// Oblivious relay in front of the service; empty to talk to it directly.
    public var oblivious: String {
        get { defaults.string(forKey: "sentinel.oblivious") ?? "" }
        set { defaults.set(Self.clean(newValue) ?? "", forKey: "sentinel.oblivious") }
    }

    /// https only, except this computer or the simulator's host for testing.
    public static func clean(_ url: String) -> String? {
        var u = url.trimmingCharacters(in: .whitespaces)
        while u.hasSuffix("/") { u.removeLast() }
        if u.isEmpty { return "" }
        return (u.hasPrefix("https://") || u.hasPrefix("http://127.0.0.1") || u.hasPrefix("http://localhost")) ? u : nil
    }

    public enum Failure: Error, CustomStringConvertible {
        case noRelay, status(Int), network(String)
        public var description: String {
            switch self {
            case .noRelay: return "Set the relay address first."
            case .status(let s): return "The service answered \(s)."
            case .network(let m): return m
            }
        }
    }

    // MARK: requests

    private func raw(_ url: String, method: String = "GET", type: String? = nil, body: Data? = nil, auth: String? = nil) async throws -> (Int, Data) {
        guard let u = URL(string: url) else { throw Failure.network("bad address") }
        var r = URLRequest(url: u, timeoutInterval: 15)
        r.httpMethod = method
        if let body { r.httpBody = body; r.setValue(type ?? "application/json", forHTTPHeaderField: "content-type") }
        if let auth { r.setValue("Bearer \(auth)", forHTTPHeaderField: "authorization") }
        do {
            let (d, resp) = try await URLSession.shared.data(for: r)
            return ((resp as? HTTPURLResponse)?.statusCode ?? 0, d)
        } catch {
            throw Failure.network(error.localizedDescription)
        }
    }

    /// One request to the service. Through the oblivious relay when one is set.
    public func call(_ method: String, _ path: String, auth: String? = nil, body: String? = nil) async throws -> (Int, String) {
        let o = oblivious
        if !o.isEmpty {
            let k: Data
            if let (url, cached) = keys, url == o {
                k = cached
            } else {
                let (s, d) = try await raw("\(o)/ohttp-keys")
                guard s == 200 else { throw Failure.status(s) }
                keys = (o, d)
                k = d
            }
            let req = try ObliviousRequest(
                keyConfig: k, method: method, path: path,
                contentType: body == nil ? "" : "application/json",
                authorization: auth.map { "Bearer \($0)" } ?? "",
                body: Data((body ?? "").utf8))
            let (s, enc) = try await raw("\(o)/", method: "POST", type: "message/ohttp-req", body: req.encapsulated())
            guard s == 200 else { throw Failure.status(s) }
            let r = try req.open(response: enc)
            return (Int(r.status), String(decoding: r.body, as: UTF8.self))
        }
        guard !relay.isEmpty else { throw Failure.noRelay }
        let (s, d) = try await raw("\(relay)\(path)", method: method, body: body.map { Data($0.utf8) }, auth: auth)
        return (s, String(decoding: d, as: UTF8.self))
    }

    private func ok(_ method: String, _ path: String, auth: String? = nil, body: String? = nil) async throws -> String {
        let (s, b) = try await call(method, path, auth: auth, body: body)
        guard (200..<300).contains(s) else { throw Failure.status(s) }
        return b
    }

    // MARK: Shop Check

    /// Load the reported-store and lookalike-watch lists into the engine.
    @discardableResult
    public func refreshShopLists() async throws -> UInt32 {
        let l = try await ok("GET", "/v1/intel/shops")
        list = l
        return try engine?.setShopIntel(listJson: l) ?? 0
    }

    public func domainAgeDays(_ url: String) async -> Int? {
        guard let site = siteOf(url: url),
              let b = try? await ok("GET", "/v1/domain-age/\(site)"),
              let o = try? JSONSerialization.jsonObject(with: Data(b.utf8)) as? [String: Any],
              let reg = (o["registered"] as? NSNumber)?.int64Value else { return nil }
        return max(0, Int((Int64(Sentinel.now()) - reg) / 86_400))
    }

    /// A link's Shop Check verdict, with the domain's age when the service is reachable.
    public func checkStoreLink(_ url: String) async -> [String: Any] {
        var page: [String: Any] = ["url": url]
        if let d = await domainAgeDays(url) { page["domain_age_days"] = d }
        let shop = Sentinel.shopVerdict(engine: engine, page: page)
        let link = Sentinel.linkVerdict(engine: engine, url: url)
        let rank = { (l: Any?) -> Int in ["danger": 3, "caution": 2][l as? String ?? ""] ?? 0 }
        return rank(shop["level"]) > rank(link["level"]) ? shop : link
    }

    private var reporterSecret: String {
        if let s = defaults.string(forKey: "sentinel.reporter") { return s }
        let s = newReporterSecret()
        defaults.set(s, forKey: "sentinel.reporter")
        return s
    }

    /// Register this phone's report key once (proof of work). Do it early: the service
    /// counts a key's reports only once the key is a day old.
    public func ensureRegistered() async throws {
        let marker = relay + "|" + oblivious
        if defaults.string(forKey: "sentinel.registered") == marker { return }
        let l = try await ok("GET", "/v1/intel/shops")
        list = l
        let o = try JSONSerialization.jsonObject(with: Data(l.utf8)) as? [String: Any]
        let bits = (o?["pow_bits"] as? NSNumber)?.uint32Value ?? 20
        let reg = try reporterRegistration(reporterSecret: reporterSecret, powBits: bits)
        _ = try await ok("POST", "/v1/intel/register", body: reg)
        defaults.set(marker, forKey: "sentinel.registered")
    }

    /// Report a store: only a keyed fingerprint of its site and a report-only signature.
    public func report(_ url: String) async throws {
        try await ensureRegistered()
        let l: String
        if let cached = list { l = cached } else { l = try await ok("GET", "/v1/intel/shops") }
        let r = try shopReport(url: url, listJson: l, reporterSecret: reporterSecret)
        _ = try await ok("POST", "/v1/intel/report", body: r)
    }

    // MARK: Family Guardian

    public var guardianSide: GuardianSide? {
        get { defaults.string(forKey: "sentinel.guardian.side").flatMap { try? GuardianSide.fromState(stateJson: $0) } }
        set { defaults.set(newValue?.stateJson(), forKey: "sentinel.guardian.side") }
    }
    public var guardianSender: GuardianSender? {
        get { defaults.string(forKey: "sentinel.guardian.sender").flatMap { try? GuardianSender.fromState(stateJson: $0) } }
        set { defaults.set(newValue?.stateJson(), forKey: "sentinel.guardian.sender") }
    }
    public var guardianAlerts: [String] {
        get { defaults.stringArray(forKey: "sentinel.guardian.alerts") ?? [] }
        set { defaults.set(Array(newValue.suffix(50)), forKey: "sentinel.guardian.alerts") }
    }

    /// I look after someone: a new pairing link to show them.
    public func becomeGuardian() -> String {
        let s = GuardianSide.generate()
        guardianSide = s
        guardianAlerts = []
        return s.pairingUri()
    }

    /// Protect me: accept the guardian's link, tell their device. Returns the code to compare.
    public func pairWithGuardian(_ uri: String) async throws -> String {
        let s = try GuardianSender.pair(uri: uri)
        _ = try await ok("POST", "/v1/guardian/\(s.mailbox())", body: s.paired(now: Sentinel.now()))
        guardianSender = s
        return s.pairingCode()
    }

    /// After an engine outcome: post any alert it calls for. `action` for check_action outcomes.
    public func afterOutcome(_ outcomeJson: String, action: String? = nil) async {
        guard let s = guardianSender else { return }
        let envs: [String]
        if let action {
            envs = (try? s.onAction(actionKind: action, outcomeJson: outcomeJson, now: Sentinel.now())) ?? []
        } else {
            envs = (try? s.onItem(outcomeJson: outcomeJson, now: Sentinel.now())) ?? []
        }
        guardianSender = s
        for e in envs { _ = try? await ok("POST", "/v1/guardian/\(s.mailbox())", body: e) }
    }

    public func sendGuardianSummary() async throws {
        guard let s = guardianSender else { return }
        let e = s.summaryNow(now: Sentinel.now())
        guardianSender = s
        _ = try await ok("POST", "/v1/guardian/\(s.mailbox())", body: e)
    }

    /// Collect new alerts; returns their texts (built only from the alerts' fixed fields).
    public func collectGuardianAlerts() async throws -> [String] {
        guard let side = guardianSide else { return [] }
        let b = try await ok("GET", "/v1/guardian", auth: side.readToken())
        let list = (try JSONSerialization.jsonObject(with: Data(b.utf8)) as? [Any]) ?? []
        var texts: [String] = []
        for e in list {
            guard let d = try? JSONSerialization.data(withJSONObject: e) else { continue }
            if let o = try? side.open(envelopeJson: String(decoding: d, as: UTF8.self)),
               let v = try? JSONSerialization.jsonObject(with: Data(o.utf8)) as? [String: Any],
               let t = v["text"] as? String {
                texts.append(t)
            } else {
                texts.append("An alert was refused.")
            }
        }
        guardianSide = side
        guardianAlerts = guardianAlerts + texts
        return texts
    }
}
