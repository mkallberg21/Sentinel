import XCTest
@testable import SentinelKit

/// Runs the Rust engine through the Swift bindings: on macOS with `swift test`, and in the
/// iOS Simulator with `xcodebuild test`.
final class EngineTests: XCTestCase {
    func testWorkedExamplePasses() throws {
        let checks = try JSONSerialization.jsonObject(with: Data(demoChecks().utf8)) as! [[String: Any]]
        let failed = checks.filter { ($0["pass"] as? Bool) != true }
        XCTAssertTrue(failed.isEmpty, "failed: \(failed.map { $0["what"] ?? "" })")
        XCTAssertGreaterThanOrEqual(checks.count, 29)
    }

    /// The sample registry lives 30 days; one issued 60 days ago has expired.
    func testOutOfDateRegistryIsShownAndACurrentOneIsNot() throws {
        let now = Sentinel.now()
        let old = try SentinelEngine.sample(modeName: "balanced", now: now - 60 * 86_400)
        XCTAssertEqual(Sentinel.registryNotice(old, now: now), Sentinel.registryOutOfDate)
        let current = try SentinelEngine.sample(modeName: "balanced", now: now)
        XCTAssertNil(Sentinel.registryNotice(current, now: now))
    }

    /// The sample registry names no minimum app version, so no build is asked to update.
    func testNoUpdatePromptWithoutASignedMinimum() throws {
        let e = try SentinelEngine.sample(modeName: "balanced", now: Sentinel.now())
        XCTAssertNil(Sentinel.updateNotice(e, build: 0))
        XCTAssertFalse(e.updateRequired(platform: "ios", build: 0))
    }

    func testErasureStatus() throws {
        let s = try JSONSerialization.jsonObject(with: Data(erasureStatus().utf8)) as! [String: Any]
        print("SENTINEL erasure status: \(erasureStatus())")
        XCTAssertEqual((s["measurement"] as? String)?.count, 64)
        XCTAssertEqual(s["arch"] as? String, "aarch64")
    }

    /// Screen sharing during a call is the iPhone form of the remote-access scam.
    func testDeviceSafetyScreenSharedDuringACall() throws {
        let r = try DeviceSafety.report(DeviceSafety.snapshot(screenLock: true, jailbroken: false, screenShared: true, callActive: true))
        XCTAssertEqual(r["scam_in_progress"] as? Bool, true)
        XCTAssertEqual(r["level"] as? String, "danger")
        let calm = try DeviceSafety.report(DeviceSafety.snapshot(screenLock: true, jailbroken: false, screenShared: false, callActive: true))
        XCTAssertEqual(calm["level"] as? String, "protected")
        // what iOS cannot tell an app is listed, not judged
        XCTAssertEqual(calm["not_checked"] as? [String], ["security updates"])
        XCTAssertEqual(breachPrefix(password: "password"), "5BAA6")
    }

    func testImpersonatingTextIsQuarantined() throws {
        let e = try SentinelEngine.sample(modeName: "balanced", now: Sentinel.now())
        let out = try e.receive(
            itemJson: Sentinel.message(channel: "sms", from: "+1 555 0199", body: "Harbor Financial: unusual activity, call 555-0100"),
            now: Sentinel.now())
        let v = try Sentinel.Verdict(json: out)
        XCTAssertEqual(v.decision, "quarantine")
        XCTAssertEqual(v.institution, "Harbor Financial")
        XCTAssertTrue(v.erased)
    }

    /// Share sheet text (the iOS share extension): impersonation is flagged with reasons,
    /// an ordinary text is not, a bare link goes to the link check, and nothing returned
    /// quotes the shared text.
    func testSharedTextIsCheckedAsAMessage() throws {
        let e = try SentinelEngine.sample(modeName: "balanced", now: Sentinel.now())
        let scam = "Harbor Financial: unusual activity, call 555-0100"
        let v = Sentinel.sharedTextVerdict(engine: e, text: scam)
        XCTAssertEqual(v["level"] as? String, "danger")
        XCTAssertEqual(v["institution"] as? String, "Harbor Financial")
        XCTAssertFalse((v["why"] as? [String] ?? []).isEmpty)
        XCTAssertEqual(v["erased"] as? Bool, true)
        let shown = ([v["headline"] as? String ?? ""] + (v["why"] as? [String] ?? [])).joined(separator: " ")
        XCTAssertFalse(shown.contains("unusual activity") || shown.contains("555-0100"), shown)
        let friend = Sentinel.sharedTextVerdict(engine: e, text: "Running late, see you at 6")
        XCTAssertEqual(friend["level"] as? String, "ok")
        XCTAssertTrue(Sentinel.isSingleLink(" https://example.com/x "))
        XCTAssertTrue(Sentinel.isSingleLink("www.example.com"))
        XCTAssertFalse(Sentinel.isSingleLink("see https://example.com"))
        XCTAssertEqual(Sentinel.reasonText("carrier-says-spoofed"), "your phone carrier says this caller ID was faked")
    }

    func testMessageFilterCategories() throws {
        let e = try SentinelEngine.sample(modeName: "balanced", now: Sentinel.now())
        XCTAssertEqual(Sentinel.filterCategory(engine: e, sender: "+1 555 0199", body: "Harbor Financial: unusual activity, call 555-0100"), .junk)
        XCTAssertEqual(Sentinel.filterCategory(engine: e, sender: "42742", body: "Harbor Financial: your code is 482913"), .transaction)
        XCTAssertEqual(Sentinel.filterCategory(engine: e, sender: "+1 555 0211", body: "See you at lunch"), .none)
        XCTAssertEqual(Sentinel.filterCategory(engine: nil, sender: "x", body: "y"), .none)
    }

    func testCallDirectoryEntriesAscendAndNeverSayVerified() throws {
        let e = try SentinelEngine.sample(modeName: "balanced", now: Sentinel.now())
        let entries = Sentinel.callDirectoryEntries(engine: e)
        XCTAssertFalse(entries.isEmpty)
        XCTAssertTrue(zip(entries, entries.dropFirst()).allSatisfy { $0.0 < $1.0 })
        XCTAssertTrue(entries.contains { $0.0 == 18005550142 && $0.1.hasPrefix("Harbor Financial") })
        XCTAssertFalse(entries.contains { $0.1.lowercased().contains("verified") })
    }

    func testLinkVerdictForSafari() throws {
        let e = try SentinelEngine.sample(modeName: "balanced", now: Sentinel.now())
        let bad = Sentinel.linkVerdict(engine: e, url: "https://harbor-secure-login.example/verify")
        XCTAssertTrue(["danger", "caution"].contains(bad["level"] as? String ?? ""), "\(bad)")
        XCTAssertEqual(bad["institution"] as? String, "Harbor Financial")
        XCTAssertEqual(bad["erased"] as? Bool, true)
        XCTAssertFalse((bad["headline"] as? String ?? "").contains("harbor-secure-login"))
        let ok = Sentinel.linkVerdict(engine: e, url: "https://www.harborfinancial.example/login")
        XCTAssertNotEqual(ok["level"] as? String, "danger")
        XCTAssertEqual(Sentinel.linkVerdict(engine: e, url: "file:///etc/hosts")["level"] as? String, "ok")
        XCTAssertNotNil(Sentinel.linkVerdict(engine: nil, url: "https://a.example")["error"])
    }

    func testShopCheckForSafariAndTheShareSheet() throws {
        let e = try SentinelEngine.sample(modeName: "balanced", now: Sentinel.now())
        let fake = Sentinel.linkOrShopVerdict(engine: e, url: "https://yeti-clearance.shop/p")
        XCTAssertEqual(fake["kind"] as? String, "shop")
        XCTAssertEqual(fake["level"] as? String, "danger")
        XCTAssertEqual(fake["brand_site"] as? String, "https://www.yeti.com")
        let page: [String: Any] = [
            "url": "https://cozy.example/", "title": "Cozy",
            "text": "After 23 years we are closing our store. Everything 80% off! Add to cart $14.99. Questions: cozy.help@gmail.com",
            "checkout_hosts": [String](),
        ]
        XCTAssertEqual(Sentinel.shopVerdict(engine: e, page: page)["level"] as? String, "danger")
        XCTAssertNotEqual(Sentinel.linkOrShopVerdict(engine: e, url: "https://www.yeti.com/")["level"] as? String, "danger")
        XCTAssertNotNil(Sentinel.shopVerdict(engine: nil, page: ["url": "https://a.example"])["error"])
    }

    func testEnrollmentLinksAreStrict() throws {
        let e = try SentinelEngine.sample(modeName: "balanced", now: Sentinel.now())
        let k = String(repeating: "ab", count: 32)
        XCTAssertEqual(try e.enrollFromUri(uri: "sentinel://enroll?v=1&i=harbor-financial&k=\(k)"), "harbor-financial")
        XCTAssertThrowsError(try e.enrollFromUri(uri: "sentinel://enroll?v=1&i=nobody&k=\(k)"))
    }

    // MARK: - New tests added for milestone 4

    /// SharedState blocking numbers: write three numbers, read back, convert, verify they
    /// are all positive Int64 and in ascending order after sort.
    func testCallDirectoryBlockingNumbersFromSharedState() throws {
        guard SharedState.store != nil else { throw XCTSkip("no App Group in this environment") }
        let numbers = ["+1 800 555 0101", "+1 202 555 0167", "+1 415 555 0144"]
        SharedState.writeBlockingNumbers(numbers)
        let back = SharedState.readBlockingNumbers()
        XCTAssertEqual(back, numbers)
        let converted = back.compactMap { SharedState.blockingNumber(from: $0) }.sorted()
        XCTAssertEqual(converted.count, 3)
        XCTAssertTrue(converted.allSatisfy { $0 > 0 }, "all Int64 phone numbers must be positive")
        XCTAssertTrue(zip(converted, converted.dropFirst()).allSatisfy { $0 < $1 }, "must be ascending after sort")
    }

    /// Link verdict must not leak the URL hostname into the returned headline or institution.
    func testLinkVerdictNeverLeaksTheURL() throws {
        let e = try SentinelEngine.sample(modeName: "balanced", now: Sentinel.now())
        let url = "https://harbor-secure-login.example/verify"
        let v = Sentinel.linkVerdict(engine: e, url: url)
        let headline = v["headline"] as? String ?? ""
        let institution = v["institution"] as? String ?? ""
        XCTAssertFalse(headline.contains("harbor-secure-login"),
            "headline must not contain the URL hostname, got: \(headline)")
        XCTAssertFalse(institution.contains("harbor-secure-login"),
            "institution must not contain the URL hostname, got: \(institution)")
    }

    /// A message claiming to be from a bank's automated agent without proof is flagged.
    /// An agent claim from the institution's known number without a Sender Pass is at minimum
    /// held or warned, it must not be treated as a verified transaction.
    func testAgentContactVerdictOnIphone() throws {
        let e = try SentinelEngine.sample(modeName: "balanced", now: Sentinel.now())
        let body = "This is Harbor Financial's automated assistant. Your account has been flagged. Reply CONFIRM."
        // An unproven agent claim from a non-institution sender should not be verified.
        let cat = Sentinel.filterCategory(engine: e, sender: "+1 555 0199", body: body)
        XCTAssertNotEqual(cat, .transaction,
            "unproven agent claim must never be classified as a proven transaction")
        // Check via the full verdict: an agent claim with no proof should not deliver-verified
        let out = try e.receive(
            itemJson: Sentinel.message(channel: "sms", from: "+1 555 0199", body: body),
            now: Sentinel.now())
        let v = try Sentinel.Verdict(json: out)
        XCTAssertNotEqual(v.decision, "deliver-verified",
            "unproven agent claim from wrong sender must not be deliver-verified; got \(v.decision)")
    }

    /// Shop check on a fake URL returns erased: true (erasure gate closed).
    func testShopCheckReturnsErasedReceipt() throws {
        let e = try SentinelEngine.sample(modeName: "balanced", now: Sentinel.now())
        let v = Sentinel.shopVerdict(engine: e, page: ["url": "https://yeti-clearance.shop/p"])
        XCTAssertEqual(v["erased"] as? Bool, true, "shop check receipt must be erased")
    }

    /// The registry-out-of-date notice text matches the cross-platform wording.
    func testRegistryNoticeWordsMatchAcrossPlatforms() {
        XCTAssertTrue(Sentinel.registryOutOfDate.lowercased().contains("out of date"),
            "notice text must contain 'out of date' to match Android and desktop wording")
    }

    /// All Sentinel.* functions that accept an optional engine must not crash with nil.
    func testNilEngineHandledGracefully() {
        // filterCategory → .none
        XCTAssertEqual(Sentinel.filterCategory(engine: nil, sender: "x", body: "y"), .none)
        // callDirectoryEntries → []
        XCTAssertTrue(Sentinel.callDirectoryEntries(engine: nil).isEmpty)
        // linkVerdict → error dict
        XCTAssertNotNil(Sentinel.linkVerdict(engine: nil, url: "https://a.example")["error"])
        // sharedTextVerdict → caution dict (not a crash)
        let v = Sentinel.sharedTextVerdict(engine: nil, text: "some text")
        XCTAssertNotNil(v["level"])
        // shopVerdict → error dict
        XCTAssertNotNil(Sentinel.shopVerdict(engine: nil, page: ["url": "https://a.example"])["error"])
        // registryNotice → nil (no engine, no notice)
        // (can't call registryNotice without an engine, handled by optional binding in the app)
    }
}
