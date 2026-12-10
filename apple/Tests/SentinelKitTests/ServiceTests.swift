import XCTest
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
        let s = SentinelService(engine: try SentinelEngine.sample(modeName: "balanced", now: Sentinel.now()), defaults: d, secrets: k)
        let uri = "sentinel://enroll?v=1&i=harbor-financial&k=" + String(repeating: "ef", count: 32)
        XCTAssertEqual(try s.enroll(uri: uri), "harbor-financial")
        _ = s.becomeGuardian()
        XCTAssertNotNil(s.guardianSide)
        XCTAssertNotNil(try k.get("sentinel.guardian.side"), "the guardian key is in the Keychain")
        let restarted = SentinelService(engine: try SentinelEngine.sample(modeName: "balanced", now: Sentinel.now()), defaults: d, secrets: k)
        XCTAssertEqual(restarted.restoreEnrollments(), ["harbor-financial"])
        XCTAssertEqual(restarted.guardianSide?.pairingUri(), s.guardianSide?.pairingUri())
        // nothing secret in settings
        let plain = d.dictionaryRepresentation().values.compactMap { $0 as? String }.joined()
        XCTAssertFalse(plain.contains("efef") || plain.contains("sentinel-guardian") || plain.contains("{"), plain)
        try k.set("sentinel.enrollments", nil)
        try k.set("sentinel.guardian.side", nil)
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
}
