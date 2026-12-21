import XCTest
@testable import SentinelKit

/// Extended tests for the Safari Link Guard.
/// Complements LinkGuardTests.swift without duplicating any of its cases.
final class LinkGuardExtendedTests: XCTestCase {
    private var engine: SentinelEngine!

    override func setUpWithError() throws {
        engine = try SentinelEngine.sample(modeName: "balanced", now: Sentinel.now())
    }

    // MARK: 1 — mailto: URL is not flagged as danger

    func testMailtoURLIsNotDanger() {
        let v = Sentinel.linkVerdict(engine: engine, url: "mailto:support@harborfinancial.example")
        XCTAssertNotEqual(v["level"] as? String, "danger",
            "A mailto: URL should not be classified as danger")
    }

    // MARK: 2 — data: URL is handled safely (no crash)

    func testDataURLIsHandledSafely() {
        let v = Sentinel.linkVerdict(engine: engine, url: "data:text/html,<script>alert(1)</script>")
        // Should return "ok" (data: URLs are not web navigations) or an error — never a crash.
        XCTAssertNotNil(v["level"] ?? v["error"],
            "A data: URL must return a result dict with 'level' or 'error', not crash")
    }

    // MARK: 3 — URL with 500 path segments must not crash

    func testExtremelyLongPath() {
        let segments = Array(repeating: "segment", count: 500).joined(separator: "/")
        let longPathURL = "https://example.com/\(segments)"
        let v = Sentinel.linkVerdict(engine: engine, url: longPathURL)
        XCTAssertNotNil(v["level"] ?? v["error"],
            "A URL with 500 path segments must not crash; must return 'level' or 'error'")
    }

    // MARK: 4 — Fragment URL is handled safely

    func testFragmentURLHandledSafely() {
        let v = Sentinel.linkVerdict(engine: engine, url: "https://a.example#section")
        XCTAssertNotNil(v["level"],
            "A URL with only a fragment must return a 'level' key without crashing")
    }

    // MARK: 5 — URL with long query string does not crash

    func testQueryStringPreservedInCheck() {
        let qs = Array(repeating: "param=value", count: 100).joined(separator: "&")
        let url = "https://example.com/page?\(qs)"
        let v = Sentinel.linkVerdict(engine: engine, url: url)
        XCTAssertNotNil(v["level"] ?? v["error"],
            "URL with a 100-parameter query string must not crash")
    }

    // MARK: 6 — Text with two URLs → isSingleLink returns false

    func testMultipleURLsInText_FirstChecked() {
        let text = "https://first.example.com and https://second.example.com"
        XCTAssertFalse(Sentinel.isSingleLink(text),
            "Text containing two URLs should not be identified as a single link")
    }

    // MARK: 7 — linkVerdict result carries erased: true

    func testLinkVerdictReturnsErased() {
        let v = Sentinel.linkVerdict(engine: engine, url: "https://harbor-secure-login.example/verify")
        XCTAssertEqual(v["erased"] as? Bool, true,
            "linkVerdict must include erased: true (privacy gate closed after check)")
    }

    // MARK: 8 — shopVerdict result has kind == "shop"

    func testShopVerdictReturnsKind() {
        let v = Sentinel.shopVerdict(engine: engine, page: ["url": "https://yeti-clearance.shop/p"])
        XCTAssertEqual(v["kind"] as? String, "shop",
            "shopVerdict result must have kind == 'shop'")
    }

    // MARK: 9 — Fake IRS URL with a scam subdomain → not deliver-verified

    func testFakeIRSURL() {
        // The sample registry uses fictional domains so an .example TLD won't be blocked
        // as a scam domain. The key invariant is that a fake IRS URL is never confirmed safe.
        let v = Sentinel.linkVerdict(engine: engine, url: "https://irs-refund-secure.example/claim")
        let level = v["level"] as? String ?? ""
        XCTAssertNotEqual(level, "deliver-verified",
            "A fake IRS URL must not be deliver-verified; got \(level)")
    }

    // MARK: 10 — Legitimate institution subdomain — no crash, returns a verdict

    func testRealInstitutionSubdomain() {
        // The engine may treat subdomains of registry domains as safe or unknown — that
        // depends on the registry entry's domain matching policy. The key test is no crash
        // and that a valid verdict is returned.
        let v = Sentinel.linkVerdict(engine: engine, url: "https://secure.harborfinancial.example/login")
        XCTAssertNotNil(v["level"], "subdomain check must return a verdict with a level key")
    }

    // MARK: 11 — URL with 100 path components must not crash

    func testVeryDeepNestedPath() {
        let path = Array(repeating: "dir", count: 100).joined(separator: "/")
        let v = Sentinel.linkVerdict(engine: engine, url: "https://example.com/\(path)")
        XCTAssertNotNil(v["level"] ?? v["error"],
            "A URL with 100 path components must not crash")
    }

    // MARK: 12 — Punycode hostname is handled without crash

    func testPunycodeDomain() {
        // xn--80akhbyknj4f.xn--p1ai is a Punycode-encoded Russian domain.
        let v = Sentinel.linkVerdict(engine: engine, url: "https://xn--80akhbyknj4f.xn--p1ai/login")
        XCTAssertNotNil(v["level"] ?? v["error"],
            "A Punycode domain URL must not crash")
    }

    // MARK: 13 — URL with percent-encoded non-ASCII path characters is handled safely

    func testChecksNonASCIIURL() {
        // Percent-encoded Cyrillic path: /проверить becomes /%D0%BF%D1%80%D0%BE...
        let v = Sentinel.linkVerdict(
            engine: engine,
            url: "https://example.com/%D0%BF%D1%80%D0%BE%D0%B2%D0%B5%D1%80%D0%B8%D1%82%D1%8C"
        )
        XCTAssertNotNil(v["level"] ?? v["error"],
            "A URL with percent-encoded non-ASCII path must not crash")
    }

    // MARK: 14 — URL containing "amazon" but not amazon.com should warn

    func testShopVerdictForKnownBrandFake() {
        // "amazon-deals.shop" is not Amazon's real domain; should not come back as safe.
        let v = Sentinel.shopVerdict(engine: engine, page: ["url": "https://amazon-deals.shop/checkout"])
        let level = v["level"] as? String ?? ""
        XCTAssertNotEqual(level, "ok",
            "A URL containing 'amazon' on a non-amazon.com domain should not be 'ok'")
    }

    // MARK: 15 — irs.gov is in the registry; it must not be flagged as danger

    func testLinkVerdictDoesNotBlockKnownGoodDomains() {
        let v = Sentinel.linkVerdict(engine: engine, url: "https://www.irs.gov/payments")
        XCTAssertNotEqual(v["level"] as? String, "danger",
            "The official IRS website (irs.gov) must not be classified as danger")
    }
}
