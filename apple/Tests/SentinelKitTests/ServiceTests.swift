import XCTest
import Security
@testable import SentinelKit

/// The iPhone app's service code against a real relay, through a real oblivious relay.
/// CI starts both (see .github/workflows/ci.yml) and sets SENTINEL_TEST_RELAY and
/// SENTINEL_TEST_OBLIVIOUS; without them these tests are skipped.
final class ServiceTests: XCTestCase {
    private func services() throws -> (SentinelService, SentinelService) {
        let env = ProcessInfo.processInfo.environment
        guard let relay = env["SENTINEL_TEST_RELAY"], let obl = env["SENTINEL_TEST_OBLIVIOUS"] else {
            throw XCTSkip("no test relay running")
        }
        func make(_ name: String) throws -> SentinelService {
            let d = UserDefaults(suiteName: "sentinel-test-\(name)-\(UUID().uuidString)")!
            let s = SentinelService(engine: try SentinelEngine.sample(modeName: "balanced", now: Sentinel.now()), defaults: d,
                                    secrets: KeychainStore(service: "sentinel-test-\(name)-\(UUID().uuidString)"))
            s.relay = relay
            s.oblivious = obl
            return s
        }
        return (try make("protected"), try make("guardian"))
    }

    func testVerifyCallerWithoutAService() async throws {
        let s = SentinelService(engine: try SentinelEngine.sample(modeName: "balanced", now: Sentinel.now()),
                                defaults: UserDefaults(suiteName: "sentinel-test-vc-\(UUID().uuidString)")!,
                                secrets: KeychainStore(service: "sentinel-test-vc-\(UUID().uuidString)"))
        let unknown = try await s.verifyCaller(number: "+1 555 0178", claimed: "", enrolled: [])
        XCTAssertEqual(unknown["result"] as? String, "unknown")
        let harbor = try await s.verifyCaller(number: "+1 800 555 0142", claimed: "Harbor Financial", enrolled: [])
        XCTAssertEqual(harbor["result"] as? String, "cannot-confirm")
        XCTAssertTrue((harbor["headline"] as? String ?? "").contains("+1 800 555 0142"))
        do { _ = try await s.verifyCaller(number: "abc", claimed: "", enrolled: []); XCTFail("junk accepted") } catch {}
    }

    func testSecretsLiveInTheKeychainNotInSettings() throws {
        let d = UserDefaults(suiteName: "sentinel-test-kc-\(UUID().uuidString)")!
        let k = KeychainStore(service: "sentinel-test-kc-\(UUID().uuidString)")
        do {
            try k.set("probe", "x")
            try k.set("probe", nil)
        } catch let KeychainStore.Failure.status(code) where code == errSecMissingEntitlement {
            // package tests in the iOS Simulator have no app host, so no Keychain access
            // group; the same code is exercised by the macOS run of these tests
            throw XCTSkip("Keychain needs an app host in the iOS Simulator (\(code))")
        }
        let s = SentinelService(engine: try SentinelEngine.sample(modeName: "balanced", now: Sentinel.now()), defaults: d, secrets: k)
        let uri = "sentinel://enroll?v=1&i=harbor-financial&k=" + String(repeating: "ef", count: 32)
        XCTAssertEqual(try s.enroll(uri: uri), "harbor-financial")
        _ = s.becomeGuardian()
        XCTAssertNotNil(s.guardianSide)
        XCTAssertNotNil(try k.get("sentinel.guardian.side"), "the guardian key is in the Keychain")
        let restarted = SentinelService(engine: try SentinelEngine.sample(modeName: "balanced", now: Sentinel.now()), defaults: d, secrets: k)
        XCTAssertEqual(restarted.restoreEnrollments(), ["harbor-financial"])
        XCTAssertEqual(restarted.guardianSide?.pairingUri(), s.guardianSide?.pairingUri())
        // unenroll removes the secret and the saved link
        XCTAssertTrue(restarted.unenroll("harbor-financial"))
        XCTAssertFalse(restarted.engine!.enrolled().contains("harbor-financial"))
        let third = SentinelService(engine: try SentinelEngine.sample(modeName: "balanced", now: Sentinel.now()), defaults: d, secrets: k)
        XCTAssertEqual(third.restoreEnrollments(), [])
        // nothing secret in settings
        let plain = d.dictionaryRepresentation().values.compactMap { $0 as? String }.joined()
        XCTAssertFalse(plain.contains("efef") || plain.contains("sentinel-guardian") || plain.contains("{"), plain)
        try k.set("sentinel.enrollments", nil)
        try k.set("sentinel.guardian.side", nil)
    }

    func testCodeWordIsKeptAsAHashInTheKeychain() throws {
        let d = UserDefaults(suiteName: "sentinel-test-cw-\(UUID().uuidString)")!
        let k = KeychainStore(service: "sentinel-test-cw-\(UUID().uuidString)")
        do {
            try k.set("probe", "x")
            try k.set("probe", nil)
        } catch let KeychainStore.Failure.status(code) where code == errSecMissingEntitlement {
            throw XCTSkip("Keychain needs an app host in the iOS Simulator (\(code))")
        }
        let s = SentinelService(engine: nil, defaults: d, secrets: k)
        XCTAssertNil(s.checkCodeWord("anything"), "no word set yet")
        XCTAssertFalse(s.setCodeWord("ab"), "too short")
        XCTAssertTrue(s.setCodeWord("Blue Heron"))
        XCTAssertTrue(s.codeWordIsSet)
        XCTAssertEqual(s.checkCodeWord("  blue-heron! "), true)
        XCTAssertEqual(s.checkCodeWord("grey heron"), false)
        let kept = try k.get("sentinel.code-word") ?? ""
        XCTAssertFalse(kept.lowercased().contains("heron"), "only the salted hash is kept")
        let plain = d.dictionaryRepresentation().values.compactMap { $0 as? String }.joined().lowercased()
        XCTAssertFalse(plain.contains("heron"))
        s.clearCodeWord()
        XCTAssertFalse(s.codeWordIsSet)
        let a = s.challengePhrase(), b = s.challengePhrase()
        XCTAssertGreaterThanOrEqual(a.split(separator: ",").count, 3, a)
        XCTAssertNotEqual(a, b)
    }

    /// Inbox Check against a real IMAP server seeded by `scripts/test-mail-e2e.py --seed`
    /// (GreenMail in CI); skipped unless SENTINEL_TEST_IMAP=host:port is set.
    func testInboxCheckAgainstARealServer() async throws {
        guard let hp = ProcessInfo.processInfo.environment["SENTINEL_TEST_IMAP"] else { throw XCTSkip("no test IMAP server") }
        let parts = hp.split(separator: ":")
        let s = SentinelService(engine: try SentinelEngine.sample(modeName: "balanced", now: Sentinel.now()),
                                defaults: UserDefaults(suiteName: "sentinel-test-mail-\(UUID().uuidString)")!,
                                secrets: KeychainStore(service: "sentinel-test-mail-\(UUID().uuidString)"))
        s.mailAccount = .init(host: String(parts[0]), port: Int(parts[1])!, user: "alex")
        s.setMailPassword("secret")
        let got = try await s.scanMail(plainForTesting: true)
        let levels = got.sorted { ($0["date"] as? String ?? "") < ($1["date"] as? String ?? "") }.map { $0["level"] as? String ?? "" }
        print("inbox check: \(levels)")
        XCTAssertEqual(levels, ["danger", "danger", "verified", "danger", "ok"])
        let all = "\(got)"
        XCTAssertFalse(all.contains("Verify your account") || all.contains("board games"), "no subject or body")
        s.setMailPassword(nil)
    }

    func testSettingsRefusePlainHttpElsewhere() {
        XCTAssertEqual(SentinelService.clean("https://relay.example/"), "https://relay.example")
        XCTAssertNil(SentinelService.clean("http://relay.example"))
        XCTAssertEqual(SentinelService.clean(""), "")
    }

    func testGuardianThroughTheObliviousRelay() async throws {
        let (me, family) = try services()
        let link = family.becomeGuardian()
        let code = try await me.pairWithGuardian(link)
        // a scam text, then opening its link
        let e = me.engine!
        let out = try e.receive(itemJson: Sentinel.message(channel: "sms", from: "",
            body: "Harbor Financial: unusual activity on your account. Act now: pay the $500 unlock fee at https://harbor-unlock.example/pay today."), now: Sentinel.now())
        await me.afterOutcome(out)
        let act = try e.checkAction(actionJson: Sentinel.action(kind: "open-link", target: "https://harbor-unlock.example/pay"), now: Sentinel.now())
        await me.afterOutcome(act, action: "open-link")
        let texts = try await family.collectGuardianAlerts()
        print("guardian sees: \(texts)")
        XCTAssertEqual(family.guardianSide?.pairingCode(), code, "both screens show the same code")
        XCTAssertTrue(texts.contains { $0.contains("before opening a link") }, "\(texts)")
        XCTAssertFalse(texts.joined().contains("Harbor") || texts.joined().contains("unlock"))
    }

    func testGuardianAlertsWaitOfflineAndStopForgetsTheKeys() async throws {
        let (me, family) = try services()
        let link = family.becomeGuardian()
        _ = try await me.pairWithGuardian(link)
        let (relay, obl) = (me.relay, me.oblivious)
        // the network is down: nothing listens on port 9
        me.relay = "http://127.0.0.1:9"
        me.oblivious = "http://127.0.0.1:9"
        let out = try me.engine!.receive(itemJson: Sentinel.message(channel: "sms", from: "",
            body: "Harbor Financial: unusual activity on your account. Act now: pay the $500 unlock fee at https://harbor-unlock.example/pay today."), now: Sentinel.now())
        await me.afterOutcome(out)
        let queued = me.guardianOutbox.count
        XCTAssertGreaterThan(queued, 0, "the alert waits instead of being lost")
        let sent = await me.sendGuardianSummary()
        XCTAssertFalse(sent)
        XCTAssertEqual(me.guardianOutbox.count, queued + 1)
        // back online: everything goes, in order, and the guardian can open all of it
        me.relay = relay
        me.oblivious = obl
        let left = await me.flushGuardianOutbox()
        XCTAssertEqual(left, 0)
        let texts = try await family.collectGuardianAlerts()
        XCTAssertGreaterThanOrEqual(texts.count, queued + 1, "\(texts)")
        XCTAssertFalse(texts.contains("An alert was refused."), "\(texts)")
        XCTAssertFalse(texts.joined().contains("Harbor") || texts.joined().contains("unlock"))
        // stop both roles: the keys are gone
        me.stopGuardian(guardianRole: false)
        family.stopGuardian(guardianRole: true)
        XCTAssertNil(me.guardianSender)
        XCTAssertNil(family.guardianSide)
        XCTAssertTrue(me.guardianOutbox.isEmpty && family.guardianAlerts.isEmpty)
    }

    func testShopReportAndDomainAgeThroughTheObliviousRelay() async throws {
        let (me, _) = try services()
        let store = "https://www.maplegrove-home-goods.com/item/1"
        let before = await me.checkStoreLink(store)
        XCTAssertNotEqual(before["level"] as? String, "danger")
        try await me.report(store)
        // the test relay publishes after one report from a mature key
        let n = try await me.refreshShopLists()
        XCTAssertGreaterThanOrEqual(n, 1)
        let after = await me.checkStoreLink("https://maplegrove-home-goods.com/other")
        XCTAssertEqual(after["level"] as? String, "danger", "\(after)")
        let age = await me.domainAgeDays("https://www.wikipedia.org/")
        XCTAssertGreaterThan(age ?? 0, 365 * 20)
    }

    func testScamNumberReportThroughTheObliviousRelay() async throws {
        let (me, _) = try services()
        let number = "+1 202 555 0166"
        func item(_ from: String) -> String {
            String(decoding: try! JSONSerialization.data(withJSONObject: ["channel": "sms", "from": from, "body": "Your parcel is waiting. Reply YES to reschedule."]), as: UTF8.self)
        }
        let before = try me.engine!.receive(itemJson: item(number), now: Sentinel.now())
        XCTAssertFalse(before.contains("reported_sender"))
        try await me.reportNumber(number)
        _ = try await me.refreshShopLists()
        let after = try me.engine!.receive(itemJson: item("(202) 555-0166"), now: Sentinel.now())
        XCTAssertTrue(after.contains("\"reported_sender\":true"), after)
    }

    func testScamSenderReportThroughTheObliviousRelay() async throws {
        let (me, _) = try services()
        func flagged(_ channel: String, _ from: String) throws -> Bool {
            let item = String(decoding: try! JSONSerialization.data(withJSONObject: ["channel": channel, "from": from, "body": "Your refund is ready. Reply with your card number to receive it."]), as: UTF8.self)
            return try me.engine!.receive(itemJson: item, now: Sentinel.now()).contains("\"reported_sender\":true")
        }
        XCTAssertFalse(try flagged("sms", "IOS-REFUNDS"))
        try await me.reportSender(channel: "sms", sender: "iOS-Refunds")
        try await me.reportSender(channel: "email", sender: "Refunds <ios.refunds@mailbox.example>")
        _ = try await me.refreshShopLists()
        XCTAssertTrue(try flagged("sms", "IOS REFUNDS"))
        XCTAssertTrue(try flagged("email", "ios.refunds@mailbox.example"))
        XCTAssertFalse(try flagged("email", "someone.else@mailbox.example"), "another address at the same domain")
    }
}
