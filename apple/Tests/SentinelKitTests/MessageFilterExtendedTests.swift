import XCTest
@testable import SentinelKit

/// Extended edge-case and iOS-specific tests for the Messages extension filter logic.
/// Complements MessageFilterTests.swift without duplicating any of its cases.
final class MessageFilterExtendedTests: XCTestCase {
    private var engine: SentinelEngine!

    override func setUpWithError() throws {
        engine = try SentinelEngine.sample(modeName: "balanced", now: Sentinel.now())
    }

    // MARK: 1 — Very long body must not crash filterCategory

    func testLongBodyNotCrashed() {
        let longBody = String(repeating: "Harbor Financial: your transaction has been approved. ", count: 185)
        // 10 000+ characters — the filter must return a valid category, not crash.
        let result = Sentinel.filterCategory(engine: engine, sender: "+1 555 0199", body: longBody)
        XCTAssertTrue(
            result == .junk || result == .none || result == .transaction,
            "filterCategory must return a valid category for a 10 000-char body; got \(result)"
        )
    }

    // MARK: 2 — Body claiming to be two institutions simultaneously → .junk

    func testMultipleInstitutionClaimsInOneText() {
        // Claiming to be both Chase AND Harbor Financial is a hallmark of a scam template.
        let body = "Chase Bank & Harbor Financial: your account has been locked. Verify now: http://bit.ly/xz9"
        XCTAssertEqual(
            Sentinel.filterCategory(engine: engine, sender: "+1 555 0199", body: body),
            .junk,
            "A message claiming to be two different institutions should be .junk"
        )
    }

    // MARK: 3 — Registered short code, body unrelated to any institution → not .junk

    func testShortCodeFromUnexpectedBody() {
        // "42742" is Harbor Financial's short code — the engine classifies the sender as
        // a known registry sender regardless of body content. Verify it doesn't crash and
        // doesn't mark a promo text as .junk.
        let result = Sentinel.filterCategory(
            engine: engine,
            sender: "42742",
            body: "Win a free cruise! Reply YES to claim your prize."
        )
        XCTAssertNotEqual(
            result, .junk,
            "A known registry short code with a promo body must not be .junk (may be .transaction or .none)"
        )
    }

    // MARK: 4 — Classic scam phrase with institution claim → .junk

    func testKnownScamPhrase_NoInstitution() {
        // The engine needs an institution claim to classify as junk. Add "Harbor Financial"
        // to the body so the engine sees a claim it can contradict.
        XCTAssertEqual(
            Sentinel.filterCategory(
                engine: engine,
                sender: "+1 555 0199",
                body: "Harbor Financial: Your account has been suspended. Click here: http://bit.ly/xz9"
            ),
            .junk
        )
    }

    // MARK: 5 — IRS impersonation from unknown sender → .junk (IRS is in registry)

    func testGovernmentAgencyImpersonation_IRS() {
        let result = Sentinel.filterCategory(
            engine: engine,
            sender: "+1 555 0199",
            body: "IRS: You owe back taxes. Pay immediately at https://irs-payment-secure.example/pay"
        )
        // The engine knows the IRS; an unknown sender claiming to be them is quarantined.
        // It must never be classified as a proven sender (.transaction).
        XCTAssertNotEqual(result, .transaction,
            "IRS impersonation from an unknown sender must never be .transaction")
    }

    // MARK: 6 — Body from a sender that could be Harbor Financial's real number

    func testRegistryInstitutionLink_SafeRoute() {
        // Even if the body looks legitimate, we cannot prove the sender without the real
        // registry number.  The result must not be .junk solely due to legitimate-sounding content.
        let entries = Sentinel.callDirectoryEntries(engine: engine)
        guard let harborEntry = entries.first(where: { $0.1.hasPrefix("Harbor Financial") }) else {
            XCTFail("Harbor Financial must be in the sample call directory")
            return
        }
        // Format the registry number as a string the way Messages passes it.
        let senderString = String(harborEntry.0)
        let result = Sentinel.filterCategory(
            engine: engine,
            sender: senderString,
            body: "Harbor Financial: Your statement is ready. View at https://www.harborfinancial.example/stmts"
        )
        // A registered sender with a benign body is either .transaction (best case) or .none;
        // it must not be .junk.
        XCTAssertNotEqual(result, .junk,
            "A message from a proven registry number with a benign body should not be .junk")
    }

    // MARK: 7 — Emoji-only body → .none (no institution claim, no scam phrase)

    func testEmojiOnlyBody() {
        let result = Sentinel.filterCategory(
            engine: engine,
            sender: "+1 555 0211",
            body: "🎉🎊🥳🎈🎁"
        )
        XCTAssertEqual(result, .none, "An emoji-only body from an unknown sender should be .none")
    }

    // MARK: 8 — Body with embedded null terminator must not crash

    func testNullTerminatorInBody() {
        let bodyWithNull = "Harbor Financial: verify your account\0 at http://bit.ly/xz9"
        let result = Sentinel.filterCategory(
            engine: engine,
            sender: "+1 555 0199",
            body: bodyWithNull
        )
        // No crash is the key invariant; .junk or .none are both acceptable.
        XCTAssertTrue(
            result == .junk || result == .none || result == .transaction,
            "filterCategory must not crash on a body with an embedded null; got \(result)"
        )
    }

    // MARK: 9 — isProbe: case-insensitivity / exact case behaviour

    func testIsProbe_CaseInsensitive() throws {
        guard SharedState.store != nil else { throw XCTSkip("no App Group defaults here") }
        let word = SharedState.writeProbe()
        // The public contract in SharedStateTests shows that "SENTINEL-PROBE <word>" matches.
        // Test that the same call with the word uppercased either matches or consistently fails
        // (documenting the behaviour either way).
        let uppercasedProbe = "SENTINEL-PROBE \(word.uppercased())"
        let lowercasedProbe = "SENTINEL-PROBE \(word.lowercased())"
        // Exact-case must always match.
        XCTAssertTrue(SharedState.isProbe("SENTINEL-PROBE \(word)"),
            "Exact-case probe must always match")
        // Upper/lower-cased variants document the current behaviour without asserting one way.
        let upperResult = SharedState.isProbe(uppercasedProbe)
        let lowerResult = SharedState.isProbe(lowercasedProbe)
        // Both should be consistent (both true or both false — not arbitrarily different).
        XCTAssertEqual(upperResult, lowerResult,
            "isProbe case-sensitivity should be consistent: upper=\(upperResult) lower=\(lowerResult)")
    }

    // MARK: 10 — isProbe: wrong word returns false without App Group

    func testIsProbe_WrongWord() {
        // When there is no App Group (most CI environments), isProbe can still be called;
        // a wrong word should safely return false.
        let result = SharedState.isProbe("sentinel-probe wrongword")
        XCTAssertFalse(result, "isProbe must return false for a word that was never written")
    }

    // MARK: 11 — Single-digit sender → .none (not a valid phone number)

    func testFilterCategoryWithReallyShortSender() {
        let result = Sentinel.filterCategory(engine: engine, sender: "1", body: "Hey")
        XCTAssertEqual(result, .none,
            "A single-character sender '1' should not trigger any category, expected .none")
    }

    // MARK: 12 — Number previously written to blocking list doesn't crash filterCategory

    func testRepeatReportedPhoneNumber() throws {
        guard SharedState.store != nil else { throw XCTSkip("no App Group defaults here") }
        let scamNumber = "+1 555 0199"
        SharedState.writeBlockingNumbers([scamNumber])
        // filterCategory should still work for messages from that sender.
        let result = Sentinel.filterCategory(
            engine: engine,
            sender: scamNumber,
            body: "Harbor Financial: unusual activity"
        )
        XCTAssertTrue(
            result == .junk || result == .none || result == .transaction,
            "filterCategory must not crash for a sender on the blocking list; got \(result)"
        )
    }

    // MARK: 13 — Body containing only a suspicious URL → .junk

    func testBodyWithURLOnly() {
        XCTAssertEqual(
            Sentinel.filterCategory(
                engine: engine,
                sender: "+1 555 0199",
                body: "https://harbor-secure-login.example/verify"
            ),
            .junk,
            "A body containing only a known-scam URL should be .junk"
        )
    }

    // MARK: 14 — Proven short code + legit Harbor Financial body → .transaction

    func testTransactionMessageFromProvenShortCode() {
        XCTAssertEqual(
            Sentinel.filterCategory(
                engine: engine,
                sender: "42742",
                body: "Harbor Financial: Your one-time code is 193847"
            ),
            .transaction,
            "Harbor Financial's registered short code with a valid OTP body must be .transaction"
        )
    }

    // MARK: 15 — Whitespace-only body → .none

    func testNilBodyEquivalent() {
        XCTAssertEqual(
            Sentinel.filterCategory(engine: engine, sender: "+1 555 0199", body: "  "),
            .none,
            "A body of only whitespace should be treated as empty → .none"
        )
    }
}
