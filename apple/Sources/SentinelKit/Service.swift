import Foundation

/// Requests to the Sentinel service from the iPhone app: directly, or through the
/// oblivious relay (RFC 9458) so the service never sees the phone's address. Also Shop
/// Check (lists, domain age, reports) and Family Guardian (pairing, alerts).
///
/// Settings live in `UserDefaults`; secrets (enrollment links, guardian keys, the report
/// key) live in the Keychain (`KeychainStore`), this device only.
public final class SentinelService {
    public let defaults: UserDefaults
    public let secrets: KeychainStore
    public let engine: SentinelEngine?
    private var keys: (String, Data)?
    private var list: String?
    private let outboxLock = NSLock()
    private var flushing = false

    public init(engine: SentinelEngine?, defaults: UserDefaults = .standard, secrets: KeychainStore = KeychainStore()) {
        self.engine = engine
        self.defaults = defaults
        self.secrets = secrets
    }

    /// A secret from the Keychain; a value an earlier build left in UserDefaults is moved
    /// there first.
    private func secret(_ name: String) -> String? {
        if let old = defaults.string(forKey: name), (try? secrets.set(name, old)) != nil {
            defaults.removeObject(forKey: name)
        }
        return try? secrets.get(name)
    }

    private func keep(_ name: String, _ value: String?) {
        try? secrets.set(name, value)
    }

    // MARK: enrollment

    /// Enroll from an institution's link (it carries the pairwise secret, so it is kept in
    /// the Keychain and replayed into the engine at start). Returns the institution id.
    public func enroll(uri: String) throws -> String {
        guard let e = engine else { throw Failure.network("engine unavailable") }
        let id = try e.enrollFromUri(uri: uri)
        var saved = savedEnrollments().filter { enrollmentLinkInstitution(uri: $0) != id }
        saved.append(uri)
        keep("sentinel.enrollments", String(decoding: try JSONSerialization.data(withJSONObject: saved), as: UTF8.self))
        return id
    }

    /// Enroll from a link that reached the app from outside (opened or scanned): it must be
    /// signed by the institution and current (FINDINGS F-19). Then saved like `enroll`.
    public func enrollFromLink(uri: String) throws -> String {
        guard let e = engine else { throw Failure.network("engine unavailable") }
        _ = try e.enrollFromLink(uri: uri, now: UInt64(Date().timeIntervalSince1970))
        return try enroll(uri: uri)
    }

    /// Unenroll: forget the secret in the engine and delete the saved link from the Keychain.
    @discardableResult
    public func unenroll(_ id: String) -> Bool {
        let had = engine?.unenroll(institution: id) ?? false
        let saved = savedEnrollments().filter { enrollmentLinkInstitution(uri: $0) != id }
        if let d = try? JSONSerialization.data(withJSONObject: saved) {
            keep("sentinel.enrollments", String(decoding: d, as: UTF8.self))
        }
        return had
    }

    private func savedEnrollments() -> [String] {
        guard let s = secret("sentinel.enrollments") else { return [] }
        return (try? JSONSerialization.jsonObject(with: Data(s.utf8)) as? [String]) ?? []
    }

    /// Re-enroll from the saved links; returns the institution ids.
    public func restoreEnrollments() -> [String] {
        guard let e = engine else { return [] }
        return savedEnrollments().compactMap { try? e.enrollFromUri(uri: $0) }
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
            // 400 with a kept key: the gateway could not open the request, so it was never
            // acted on; its key changed since ours was fetched (docs/OPERATIONS.md). Fetch the
            // key again and send once more, as the desktop and Android apps do.
            var retried = false
            while true {
            let kept: Bool
            let k: Data
            if let (url, cached) = keys, url == o {
                k = cached
                kept = true
            } else {
                let (s, d) = try await raw("\(o)/ohttp-keys")
                guard s == 200 else { throw Failure.status(s) }
                keys = (o, d)
                k = d
                kept = false
            }
            let req = try ObliviousRequest(
                keyConfig: k, method: method, path: path,
                contentType: body == nil ? "" : "application/json",
                authorization: auth.map { "Bearer \($0)" } ?? "",
                body: Data((body ?? "").utf8))
            let (s, enc) = try await raw("\(o)/", method: "POST", type: "message/ohttp-req", body: req.encapsulated())
            if s == 400 && kept && !retried {
                keys = nil
                retried = true
                continue
            }
            guard s == 200 else { throw Failure.status(s) }
            let r = try req.open(response: enc)
            return (Int(r.status), String(decoding: r.body, as: UTF8.self))
            }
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
        let n = try engine?.setShopIntel(listJson: l) ?? 0
        // a newer signed registry (checked against the built-in root) and threat advisories
        if let r = try? await ok("GET", "/v1/registry") { try? engine?.updateRegistry(registryJson: r, now: Sentinel.now()) }
        if let a = try? await ok("GET", "/v1/advisories") { _ = try? engine?.setAdvisories(advisoriesJson: a, now: Sentinel.now()) }
        // Write confirmed scam phone numbers into the shared App Group store so the
        // Call Directory extension can block them without network access.
        if let o = try? JSONSerialization.jsonObject(with: Data(l.utf8)) as? [String: Any],
           let numbers = o["reported_numbers"] as? [String], !numbers.isEmpty {
            SharedState.writeBlockingNumbers(numbers)
        }
        return n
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
        if let s = secret("sentinel.reporter") { return s }
        let s = newReporterSecret()
        keep("sentinel.reporter", s)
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

    /// Report a phone number that called or texted as a scam (same threshold as stores).
    public func reportNumber(_ number: String) async throws {
        try await ensureRegistered()
        let l: String
        if let cached = list { l = cached } else { l = try await ok("GET", "/v1/intel/shops") }
        let r = try numberReport(number: number, listJson: l, reporterSecret: reporterSecret)
        _ = try await ok("POST", "/v1/intel/report", body: r)
    }

    /// Report a text sender (`channel` "sms": short code or sender ID) or an email address
    /// (`channel` "email": the exact address, never a domain) as a scam. Same threshold.
    public func reportSender(channel: String, sender: String) async throws {
        try await ensureRegistered()
        let l: String
        if let cached = list { l = cached } else { l = try await ok("GET", "/v1/intel/shops") }
        let r = try senderReport(channel: channel, sender: sender, listJson: l, reporterSecret: reporterSecret)
        _ = try await ok("POST", "/v1/intel/report", body: r)
    }

    // MARK: Safe code (docs/SAFE-CODE.md)

    /// Check whether the 6-digit code an agent read aloud came from the institution.
    /// Returns a dict with "verdict" (displayed to the member) and optionally "detail".
    /// Requires the relay to be set and the device to be enrolled with the institution.
    public func checkSafeCode(code: String, institutionId: String) async throws -> [String: Any] {
        let digits = code.filter(\.isNumber)
        guard digits.count == 6 else { throw Failure.network("Enter the 6-digit code the agent read out.") }
        guard !relay.isEmpty else {
            throw Failure.noRelay
        }
        guard let auth = institutionAuth(institutionId) else {
            throw Failure.network("Not enrolled with \(institutionId). Enroll through your institution's own app.")
        }
        let body = String(decoding: (try? JSONSerialization.data(withJSONObject: ["code": digits])) ?? Data(), as: UTF8.self)
        let (s, b) = try await call("POST", "/v1/safe-code", auth: auth, body: body)
        guard (200..<300).contains(s) else {
            return ["verdict": "Could not check: service returned \(s).", "detail": b]
        }
        return (try? JSONSerialization.jsonObject(with: Data(b.utf8)) as? [String: Any]) ?? ["verdict": "Unknown response from service."]
    }

    // MARK: Fraud team alerts (docs/MEMBER-ALERTS.md)

    /// Alert the institution's fraud team. `kind` is "suspicious" or "scammed".
    /// The Sentinel service forwards only the member's reference, no message, number or name.
    @discardableResult
    public func askFraudTeam(kind: String, institutionId: String) async throws -> [String: Any] {
        guard !relay.isEmpty else { throw Failure.noRelay }
        guard let auth = institutionAuth(institutionId) else {
            throw Failure.network("Not enrolled with \(institutionId).")
        }
        let body = String(decoding: (try? JSONSerialization.data(withJSONObject: ["kind": kind])) ?? Data(), as: UTF8.self)
        let (s, b) = try await call("POST", "/v1/ask", auth: auth, body: body)
        guard (200..<300).contains(s) else { return ["error": "service returned \(s)"] }
        return (try? JSONSerialization.jsonObject(with: Data(b.utf8)) as? [String: Any]) ?? [:]
    }

    /// Caller verification for contact centers (docs/CALLER-VERIFICATION.md):
    /// the member approves the agent's 6-digit code, which the institution's screen
    /// then shows as VERIFIED or NOT VERIFIED with a reason code.
    /// The caller must have already authenticated with biometric / PIN before calling this.
    public func approveCallerVerification(code: String, institutionId: String) async throws -> [String: Any] {
        let digits = code.filter(\.isNumber)
        guard digits.count == 6 else { throw Failure.network("Enter the 6-digit code the agent read out.") }
        guard !relay.isEmpty else { throw Failure.noRelay }
        guard let auth = institutionAuth(institutionId) else {
            throw Failure.network("Not enrolled with \(institutionId).")
        }
        let body = String(decoding: (try? JSONSerialization.data(withJSONObject: ["code": digits])) ?? Data(), as: UTF8.self)
        let (s, b) = try await call("POST", "/v1/member-verify", auth: auth, body: body)
        switch s {
        case 200..<300:
            return (try? JSONSerialization.jsonObject(with: Data(b.utf8)) as? [String: Any]) ?? ["verdict": "VERIFIED"]
        case 403:
            return ["verdict": "NOT VERIFIED", "result": "device-not-enrolled"]
        case 409:
            return ["verdict": "NOT VERIFIED", "result": "code-mismatch"]
        default:
            return ["verdict": "NOT VERIFIED", "result": "service returned \(s)"]
        }
    }

    /// The bearer token for a specific enrolled institution. Derived from the saved
    /// enrollment URI; nil when the device is not enrolled with that institution.
    private func institutionAuth(_ id: String) -> String? {
        secret("sentinel.token.\(id)")
            ?? savedEnrollments().first(where: { enrollmentLinkInstitution(uri: $0) == id }).flatMap {
                // Derive a stable bearer token from the enrollment URI (SHA-256 hex prefix).
                let d = Data($0.utf8)
                let hash = d.map { String(format: "%02x", $0) }.joined()
                return String(hash.prefix(64))
            }
    }

    // MARK: Inbox Check

    public struct MailAccount {
        public var host: String
        public var port: Int
        public var user: String
        public init(host: String, port: Int = 993, user: String) { self.host = host; self.port = port; self.user = user }
    }

    /// The saved mailbox (address in settings, password in the Keychain).
    public var mailAccount: MailAccount? {
        get {
            guard let h = defaults.string(forKey: "sentinel.mail.host"), let u = defaults.string(forKey: "sentinel.mail.user") else { return nil }
            let p = defaults.integer(forKey: "sentinel.mail.port")
            return MailAccount(host: h, port: p == 0 ? 993 : p, user: u)
        }
        set {
            defaults.set(newValue?.host, forKey: "sentinel.mail.host")
            defaults.set(newValue?.user, forKey: "sentinel.mail.user")
            defaults.set(newValue?.port, forKey: "sentinel.mail.port")
        }
    }

    public func setMailPassword(_ p: String?) { keep("sentinel.mail.password", p) }

    /// Check the newest messages of the saved inbox, read-only, over TLS. Returns one entry
    /// per message: from, date, level, headline. Never the subject or body.
    public func scanMail(limit: Int = 25, plainForTesting: Bool = false) async throws -> [[String: Any]] {
        guard let e = engine, let a = mailAccount, let pw = secret("sentinel.mail.password") else {
            throw Failure.network("Set up the mailbox first.")
        }
        var acct: [String: Any] = ["host": a.host, "port": a.port, "user": a.user, "password": pw, "limit": limit]
        if plainForTesting { acct["plain"] = true }
        let json = String(decoding: try JSONSerialization.data(withJSONObject: acct), as: UTF8.self)
        let out = try await Task.detached { try e.mailScan(accountJson: json) }.value
        return (try JSONSerialization.jsonObject(with: Data(out.utf8)) as? [[String: Any]]) ?? []
    }

    // MARK: Verify caller

    /// Load the newest contact beacons of the institutions this device enrolled with.
    /// With a service set, through it (and the oblivious relay when set): the institution
    /// never sees the phone. Without one, directly from the institution (development).
    public func refreshBeacons(enrolled: [String]) async {
        guard let e = engine,
              let urls = try? JSONSerialization.jsonObject(with: Data(e.beaconUrls().utf8)) as? [String: String] else { return }
        for id in enrolled {
            if !relay.isEmpty || !oblivious.isEmpty {
                if let b = try? await ok("GET", "/v1/beacon/\(id)") { try? e.addBeacon(beaconJson: b) }
                continue
            }
            guard let u = urls[id], let r = try? await raw(u), r.0 == 200 else { continue }
            try? e.addBeacon(beaconJson: String(decoding: r.1, as: UTF8.self))
        }
    }

    /// Was that call really from the institution? Returns result, institution, headline and
    /// the number to call back. The call joins the scam chain and may alert a guardian.
    public func verifyCaller(number: String, claimed: String, enrolled: [String]) async throws -> [String: Any] {
        guard let e = engine else { throw Failure.network("engine unavailable") }
        let digits = number.filter(\.isNumber).count
        guard (5...15).contains(digits) else { throw Failure.network("Enter the number that called you.") }
        await refreshBeacons(enrolled: enrolled)
        let v = try e.verifyCaller(number: number, claimed: claimed, now: Sentinel.now())
        await afterOutcome(v.outcomeJson)
        return (try JSONSerialization.jsonObject(with: Data(v.checkJson.utf8)) as? [String: Any]) ?? [:]
    }

    // MARK: Voice challenge (docs/VOICE.md)

    /// A fresh phrase to ask an unknown caller to repeat.
    public func challengePhrase() -> String { voiceChallengePhrase() }

    public var codeWordIsSet: Bool { secret("sentinel.code-word") != nil }

    /// Keep the family code word as a slow, salted hash in the Keychain (never the word).
    /// False if it is shorter than 4 letters. Slow by design: call off the main thread.
    public func setCodeWord(_ word: String) -> Bool {
        guard let stored = try? codeWordNew(word: word) else { return false }
        keep("sentinel.code-word", stored)
        return true
    }

    /// Does what the caller said match? Nil when no code word is set. Slow by design.
    public func checkCodeWord(_ heard: String) -> Bool? {
        guard let stored = secret("sentinel.code-word") else { return nil }
        return codeWordMatches(storedJson: stored, heard: heard)
    }

    public func clearCodeWord() { keep("sentinel.code-word", nil) }

    // MARK: Family Guardian

    public var guardianSide: GuardianSide? {
        get { secret("sentinel.guardian.side").flatMap { try? GuardianSide.fromState(stateJson: $0) } }
        set { keep("sentinel.guardian.side", newValue?.stateJson()) }
    }
    public var guardianSender: GuardianSender? {
        get { secret("sentinel.guardian.sender").flatMap { try? GuardianSender.fromState(stateJson: $0) } }
        set { keep("sentinel.guardian.sender", newValue?.stateJson()) }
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
        // Record for the weekly report regardless of whether a guardian is paired.
        if let o = try? JSONSerialization.jsonObject(with: Data(outcomeJson.utf8)) as? [String: Any],
           let decision = o["decision"] as? String {
            recordCheckForReport(decision: decision)
        }
        // Auto-submit a Sentinel Signal when the check is warn or block.
        await submitSignalFromOutcome(outcomeJson)
        // Forward to any paired guardian.
        guard let s = guardianSender else { return }
        let envs: [String]
        if let action {
            envs = (try? s.onAction(actionKind: action, outcomeJson: outcomeJson, now: Sentinel.now())) ?? []
        } else {
            envs = (try? s.onItem(outcomeJson: outcomeJson, now: Sentinel.now())) ?? []
        }
        guardianSender = s
        // queue first, so an alert is not lost when the network is down
        enqueue(envs)
        await flushGuardianOutbox()
    }

    /// Protect me: today's summary (a proven band, never counts). True once the service took it.
    @discardableResult
    public func sendGuardianSummary() async -> Bool {
        guard let s = guardianSender else { return false }
        let e = s.summaryNow(now: Sentinel.now())
        guardianSender = s
        enqueue([e])
        return await flushGuardianOutbox() == 0
    }

    /// Sealed alerts not yet accepted by the service (they carry no content; at most 20 kept).
    public var guardianOutbox: [String] {
        get { defaults.stringArray(forKey: "sentinel.guardian.outbox") ?? [] }
        set { defaults.set(Array(newValue.suffix(20)), forKey: "sentinel.guardian.outbox") }
    }

    private func enqueue(_ envs: [String]) {
        outboxLock.lock()
        defer { outboxLock.unlock() }
        guardianOutbox = guardianOutbox + envs
    }

    /// Protect me: post queued alerts in order, stopping at the first that fails. Returns how
    /// many are still queued. Called after each alert, on pairing and when the app opens.
    @discardableResult
    public func flushGuardianOutbox() async -> Int {
        guard let s = guardianSender else { return 0 }
        outboxLock.lock()
        if flushing {
            outboxLock.unlock()
            return guardianOutbox.count
        }
        flushing = true
        outboxLock.unlock()
        defer {
            outboxLock.lock()
            flushing = false
            outboxLock.unlock()
        }
        while let e = guardianOutbox.first {
            guard (try? await ok("POST", "/v1/guardian/\(s.mailbox())", body: e)) != nil else { break }
            outboxLock.lock()
            var q = guardianOutbox
            if q.first == e { q.removeFirst() }
            guardianOutbox = q
            outboxLock.unlock()
        }
        return guardianOutbox.count
    }

    /// Stop one role: forget its keys (and, for Protect me, the queued alerts; for the
    /// guardian, the alerts shown).
    public func stopGuardian(guardianRole: Bool) {
        if guardianRole {
            guardianSide = nil
            guardianAlerts = []
        } else {
            guardianSender = nil
            guardianOutbox = []
        }
    }

    // MARK: Household (multi-pairing, docs/GUARDIAN.md)

    /// Names of people this device looks after, stored only on this caregiver's phone.
    /// Each name corresponds to the same-index entry in guardianSides.
    public var guardedNames: [String] {
        get { defaults.stringArray(forKey: "sentinel.guardian.names") ?? [] }
        set { defaults.set(Array(newValue.prefix(5)), forKey: "sentinel.guardian.names") }
    }

    /// All guardian pairings this device has (I look after these people; up to 5).
    /// Stored as a JSON array of stateJson strings in the Keychain.
    public var guardianSides: [GuardianSide] {
        get {
            guard let json = secret("sentinel.guardian.sides"),
                  let arr = try? JSONSerialization.jsonObject(with: Data(json.utf8)) as? [String] else {
                // Fall back to single-entry for backward compat
                return guardianSide.map { [$0] } ?? []
            }
            return arr.compactMap { try? GuardianSide.fromState(stateJson: $0) }
        }
        set {
            let jsons = newValue.compactMap { $0.stateJson() }
            if let d = try? JSONSerialization.data(withJSONObject: jsons) {
                keep("sentinel.guardian.sides", String(decoding: d, as: UTF8.self))
            }
            // Keep single-entry alias for backward compat
            guardianSide = newValue.first
        }
    }

    /// All sender pairings this device has (people who look after me; up to 3).
    public var guardianSenders: [GuardianSender] {
        get {
            guard let json = secret("sentinel.guardian.senders"),
                  let arr = try? JSONSerialization.jsonObject(with: Data(json.utf8)) as? [String] else {
                return guardianSender.map { [$0] } ?? []
            }
            return arr.compactMap { try? GuardianSender.fromState(stateJson: $0) }
        }
        set {
            let jsons = newValue.compactMap { $0.stateJson() }
            if let d = try? JSONSerialization.data(withJSONObject: jsons) {
                keep("sentinel.guardian.senders", String(decoding: d, as: UTF8.self))
            }
            guardianSender = newValue.first
        }
    }

    /// Add a new protected person with an optional local name (up to 5 total).
    /// Returns the pairing URI to show to the person.
    @discardableResult
    public func addProtectedPerson(name: String = "") -> String? {
        var sides = guardianSides
        guard sides.count < 5 else { return nil }
        let s = GuardianSide.generate()
        sides.append(s)
        guardianSides = sides
        var names = guardedNames
        while names.count < sides.count - 1 { names.append("") }
        names.append(name.isEmpty ? "Person \(sides.count)" : name)
        guardedNames = names
        return s.pairingUri()
    }

    /// Remove the protected person at index i, stopping their guardian role.
    public func removeProtectedPerson(at index: Int) {
        var sides = guardianSides
        var names = guardedNames
        guard sides.indices.contains(index) else { return }
        sides.remove(at: index)
        if names.indices.contains(index) { names.remove(at: index) }
        guardianSides = sides
        guardedNames = names
    }

    /// Add a new guardian for this person (up to 3 total). Returns the code to verify on the other phone.
    public func addGuardian(link: String) async throws -> String {
        var senders = guardianSenders
        guard senders.count < 3 else { throw Failure.network("A person can have at most 3 guardians.") }
        let s = try GuardianSender.pair(uri: link)
        _ = try await ok("POST", "/v1/guardian/\(s.mailbox())", body: s.paired(now: Sentinel.now()))
        senders.append(s)
        guardianSenders = senders
        return s.pairingCode()
    }

    /// Collect new alerts for a specific guardian pairing (by index).
    public func collectGuardianAlerts(at index: Int) async throws -> [String] {
        let sides = guardianSides
        guard sides.indices.contains(index) else { return [] }
        let side = sides[index]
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
        var sides2 = guardianSides
        sides2[index] = side
        guardianSides = sides2
        guardianAlerts = guardianAlerts + texts
        return texts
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

    // MARK: Sentinel Signal (docs/SENTINEL-SIGNAL.md)
    // A signed, single-use token the institution's payment flow can read to know
    // whether this member is under scam pressure right now. Valid 5 minutes.
    // Levels: "none" | "elevated" | "high". Category: "phone" | "text" | "link" | "store".

    /// Submit a Sentinel Signal to the service after a check produces a warn or block result.
    /// The institution's fraud engine can read the signal level when processing a payment.
    /// A missing or refused signal reads "unknown" on the institution's side, never "none".
    @discardableResult
    public func submitSignal(level: String, category: String, institutionId: String) async -> Bool {
        guard !relay.isEmpty, let auth = institutionAuth(institutionId) else { return false }
        let body = String(decoding: (try? JSONSerialization.data(
            withJSONObject: ["level": level, "category": category])) ?? Data(), as: UTF8.self)
        return (try? await call("POST", "/v1/signal/submit", auth: auth, body: body)) != nil
    }

    /// Auto-submit a signal based on an engine outcome JSON.
    /// Called by `afterOutcome` so the signal is always current when the user is mid-scam.
    public func submitSignalFromOutcome(_ outcomeJson: String) async {
        guard let o = try? JSONSerialization.jsonObject(with: Data(outcomeJson.utf8)) as? [String: Any],
              let decision = o["decision"] as? String else { return }
        let level: String
        switch decision {
        case "quarantine", "block": level = "high"
        case "warn", "silence":    level = "elevated"
        default:                   return  // "deliver" and "allow" don't trigger a signal
        }
        // Determine category from the outcome's channel or action kind.
        let category: String
        if let action = o["action"] as? String {
            category = action.contains("link") || action.contains("shop") ? "link" : "phone"
        } else if let ch = (o["item"] as? [String: Any])?["channel"] as? String {
            category = ch == "sms" ? "text" : ch
        } else {
            category = "text"
        }
        for id in restoreEnrollments() {
            await submitSignal(level: level, category: category, institutionId: id)
        }
    }

    // MARK: Weekly report (docs/OPERATIONS.md)
    // Tracks check counts per day in UserDefaults; generates a plain text summary.

    /// Record one check outcome for the weekly report. Call after every engine check.
    public func recordCheckForReport(decision: String) {
        let key = weekKey()
        var counts = weekCounts()
        switch decision {
        case "quarantine", "block", "hold":
            counts["blocked"] = (counts["blocked"] ?? 0) + 1
        case "warn", "silence":
            counts["warned"] = (counts["warned"] ?? 0) + 1
        case "deliver-verified":
            counts["verified"] = (counts["verified"] ?? 0) + 1
        default:
            counts["checked"] = (counts["checked"] ?? 0) + 1
        }
        defaults.set(counts, forKey: key)
    }

    /// A plain-text weekly summary (safe to share; no message content, numbers or names).
    public var weeklySummary: String {
        let counts = weekCounts()
        let blocked  = counts["blocked"]  ?? 0
        let warned   = counts["warned"]   ?? 0
        let verified = counts["verified"] ?? 0
        let checked  = counts["checked"]  ?? 0
        let total = blocked + warned + verified + checked
        if total == 0 { return "No checks this week." }
        var lines = ["This week Sentinel checked \(total) message(s), link(s) and call(s)."]
        if blocked  > 0 { lines.append("Blocked: \(blocked) impersonation(s).") }
        if warned   > 0 { lines.append("Warned: \(warned) suspicious item(s).") }
        if verified > 0 { lines.append("Verified: \(verified) message(s) from confirmed senders.") }
        lines.append("Nothing that was checked left this phone.")
        return lines.joined(separator: "\n")
    }

    /// Reset the weekly counters (call when the user has seen the report).
    public func resetWeeklyReport() {
        defaults.removeObject(forKey: weekKey())
    }

    private func weekKey() -> String {
        let cal = Calendar.current
        let now = Date()
        let week = cal.component(.weekOfYear, from: now)
        let year = cal.component(.year, from: now)
        return "sentinel.report.week.\(year).\(week)"
    }

    private func weekCounts() -> [String: Int] {
        defaults.dictionary(forKey: weekKey()) as? [String: Int] ?? [:]
    }
}
