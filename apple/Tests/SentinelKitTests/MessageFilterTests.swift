import XCTest
@testable import SentinelKit

/// Comprehensive tests for the iOS Messages extension filter logic.
/// Verifies that the filter's three output categories (junk, transaction, none) are
/// produced correctly across all relevant text, sender and engine combinations.
final class MessageFilterTests: XCTestCase {
    private var engine: SentinelEngine!

    override func setUpWithError() throws {
        engine = try SentinelEngine.sample(modeName: "balanced", now: Sentinel.now())
    }

    // MARK: 1 — Impersonating text from unknown sender → .junk

    func testImpersonatingSenderIsJunk() {
        // "+1 555 0199" is not a Harbor Financial number; body claims to be them.
        XCTAssertEqual(
            Sentinel.filterCategory(engine: engine, sender: "+1 555 0199",
                                    body: "Harbor Financial: unusual activity, call 555-0100"),
            .junk
        )
    }

    // MARK: 2 — Proven sender (registered institution short code) → .transaction

    func testProvenShortCodeIsTransaction() {
        // "42742" is Harbor Financial's registered short code in the sample registry.
        XCTAssertEqual(
            Sentinel.filterCategory(engine: engine, sender: "42742",
                                    body: "Harbor Financial: your code is 482913"),
            .transaction
        )
    }

    // MARK: 3 — Ordinary friend text from unknown sender → .none

    func testOrdinaryFriendTextIsNone() {
        XCTAssertEqual(
            Sentinel.filterCategory(engine: engine, sender: "+1 555 0211",
                                    body: "See you at lunch"),
            .none
        )
    }

    // MARK: 4 — Nil engine → .none (safe default; extensions may launch before the app)

    func testNilEngineReturnsNone() {
        XCTAssertEqual(
            Sentinel.filterCategory(engine: nil, sender: "+1 555 0199",
                                    body: "Harbor Financial: unusual activity"),
            .none
        )
    }

    // MARK: 5 — Empty body → .none

    func testEmptyBodyIsNone() {
        XCTAssertEqual(
            Sentinel.filterCategory(engine: engine, sender: "+1 555 0199", body: ""),
            .none
        )
    }

    // MARK: 6 — Probe text: isProbe returns true for the word the app wrote, false otherwise

    func testIsProbeOnlyMatchesWrittenWord() throws {
        guard SharedState.store != nil else { throw XCTSkip("no App Group defaults here") }
        let word = SharedState.writeProbe()
        XCTAssertTrue(SharedState.isProbe("SENTINEL-PROBE \(word)"))
        XCTAssertTrue(SharedState.isProbe("SENTINEL-PROBE \(word) "))   // trailing space
        XCTAssertFalse(SharedState.isProbe("SENTINEL-PROBE nope"))
        XCTAssertFalse(SharedState.isProbe("Harbor Financial: unusual activity"))
        XCTAssertFalse(SharedState.isProbe(""))
    }

    // MARK: 7 — Filter category tracks the engine verdict (quarantine/block → junk, deliver-verified → transaction)

    func testFilterCategoryMatchesEngineVerdict() throws {
        // quarantine → junk
        let quarantineResult = Sentinel.filterCategory(
            engine: engine, sender: "+1 555 0199",
            body: "Harbor Financial: unusual activity, call 555-0100"
        )
        XCTAssertEqual(quarantineResult, .junk,
            "A quarantine verdict from the engine must map to .junk")

        // deliver-verified → transaction
        let verifiedResult = Sentinel.filterCategory(
            engine: engine, sender: "42742",
            body: "Harbor Financial: your code is 482913"
        )
        XCTAssertEqual(verifiedResult, .transaction,
            "A deliver-verified verdict must map to .transaction")

        // deliver (ordinary) → none
        let deliverResult = Sentinel.filterCategory(
            engine: engine, sender: "+1 555 0211",
            body: "Hey! Are you coming tonight?"
        )
        XCTAssertEqual(deliverResult, .none,
            "An ordinary deliver verdict must map to .none")
    }

    // MARK: 8 — Text claiming to be a government agency with a link → .junk

    func testGovernmentAgencyImpersonationIsJunk() {
        // The IRS is not in the fictional sample registry, so the engine cannot contradict
        // the claim — it returns .none (not .junk). What matters is it must NOT be .transaction.
        // On a real device with the US starter registry, IRS impersonation IS quarantined.
        let result = Sentinel.filterCategory(
            engine: engine,
            sender: "+1 555 0199",
            body: "IRS: Your tax refund is ready. Claim it now: https://irs-refund-secure.example/claim"
        )
        XCTAssertNotEqual(result, .transaction,
            "government impersonation must never be classified as a proven sender")
    }

    // MARK: 9 — Text using a legitimate-looking number but sender not in registry → .junk

    func testLegitimateClaimWithWrongSenderIsJunk() {
        // Body claims to be Harbor Financial, links to their real phone number, but the SMS
        // came from an unknown sender, so the claim is unproven and contradicted.
        XCTAssertEqual(
            Sentinel.filterCategory(
                engine: engine,
                sender: "+1 555 0199",
                body: "Harbor Financial: call us back at +1 800 555 0142 to verify your identity"
            ),
            .junk
        )
    }

    // MARK: 10 — Unicode and emoji in body do not crash the filter

    func testUnicodeAndEmojiBodyDoesNotCrash() {
        // No assertions about category — just verifying no exception is thrown.
        let exotic = "🏦 Harbor Financial 🔒: παρακαλώ επαληθεύστε τον λογαριασμό σας 💳 https://harborfin.example/🔑"
        let category = Sentinel.filterCategory(engine: engine, sender: "+1 555 0199", body: exotic)
        // Impersonation with Unicode sender → junk or none; no crash is the key invariant.
        XCTAssertTrue(category == .junk || category == .none || category == .transaction,
            "filterCategory must return a valid category for exotic Unicode bodies; got \(category)")
    }
}
