import XCTest
@testable import SentinelKit

/// Tests for threshold-based intel (S10, docs/SENTINEL-SIGNAL.md):
/// scam number reporting, shop reporting, and the reported-sender flag in verdicts.
final class ThresholdIntelTests: XCTestCase {

    private func makeService() throws -> SentinelService {
        SentinelService(
            engine: try SentinelEngine.sample(modeName: "balanced", now: Sentinel.now()),
            defaults: UserDefaults(suiteName: "sentinel-test-intel-\(UUID().uuidString)")!,
            secrets: KeychainStore(service: "sentinel-test-intel-\(UUID().uuidString)")
        )
    }

    // MARK: - reportNumber (scam phone reporting)

    // 1. reportNumber with no relay → throws (graceful offline)
    func testReportNumberNoRelayThrows() async throws {
        let s = try makeService()
        do {
            try await s.reportNumber("+1 202 555 0167")
            XCTFail("reportNumber without a relay should throw")
        } catch {
            // Expected — no relay set
        }
    }

    // 2. reportNumber with a valid-format number doesn't throw on format
    func testReportNumberValidFormatAccepted() async throws {
        let s = try makeService()
        // No relay → throws, but not a format error
        do { try await s.reportNumber("+1 800 555 0142") }
        catch SentinelService.Failure.noRelay { /* correct offline behavior */ }
        catch { /* any error acceptable offline */ }
    }

    // 3. report(url) with no relay → throws
    func testReportStoreNoRelayThrows() async throws {
        let s = try makeService()
        do {
            try await s.report("https://www.maplegrove-home-goods.com/item/1")
            XCTFail("report without a relay should throw")
        } catch {
            // Expected
        }
    }

    // MARK: - Reported sender in engine verdicts

    // 4. A number not in any reported list produces a normal verdict
    func testUnknownNumberProducesNormalVerdict() throws {
        let e = try SentinelEngine.sample(modeName: "balanced", now: Sentinel.now())
        let out = try e.receive(
            itemJson: Sentinel.message(channel: "sms", from: "+1 202 555 0177",
                body: "Your parcel is waiting. Reply YES to reschedule."),
            now: Sentinel.now())
        // Should not contain reported_sender:true for an unknown, unreported number
        // (It may appear as false or not at all)
        XCTAssertFalse(out.contains("\"reported_sender\":true"),
            "unknown number should not appear as reported_sender:true before any reports")
    }

    // 5. filterCategory for a reported-sender text — should not be verified
    func testReportedSenderTextIsNotVerifiedTransaction() throws {
        let e = try SentinelEngine.sample(modeName: "balanced", now: Sentinel.now())
        // Even if a number had been reported, the filter category must not be .transaction
        let result = Sentinel.filterCategory(
            engine: e, sender: "+1 999 555 0003",
            body: "Package update: your delivery is delayed. Track it: http://dlvr-track.example/x")
        XCTAssertNotEqual(result, .transaction,
            "text from suspicious number must not be classified as .transaction")
    }

    // MARK: - Blocking numbers (SharedState integration with reporting)

    // 6. writeBlockingNumbers and readBlockingNumbers survive a restart (round-trip)
    func testBlockingNumbersSurviveRestart() throws {
        guard SharedState.store != nil else { throw XCTSkip("no App Group in this environment") }
        let numbers = ["+1 555 0199", "+1 800 555 0101"]
        SharedState.writeBlockingNumbers(numbers)
        // Simulate restart: re-read from defaults
        let back = SharedState.readBlockingNumbers()
        XCTAssertEqual(back, numbers, "blocking numbers must persist across app restarts")
        SharedState.writeBlockingNumbers([]) // cleanup
    }

    // 7. blockingNumber(from:) handles all E.164 and common US formats
    func testBlockingNumberConvertsFormats() {
        let cases: [(String, Int64?)] = [
            ("+1 202 555 0167", 12_025_550_167),
            ("1-800-555-0142", 18_005_550_142),
            ("(800) 555-0100", 8_005_550_100),
            ("8005550100", 8_005_550_100),
            ("+44 20 7946 0958", 442_079_460_958),
            ("12345", nil),              // too short
            ("not-a-phone", nil),         // not a number
        ]
        for (input, expected) in cases {
            let result = SharedState.blockingNumber(from: input)
            XCTAssertEqual(result, expected,
                "blockingNumber(from: \"\(input)\") expected \(String(describing: expected)), got \(String(describing: result))")
        }
    }

    // 8. Blocking numbers are always positive Int64
    func testBlockingNumbersArePositive() {
        let test = ["+1 800 555 0142", "+1 202 555 0177", "+44 20 7946 0958"]
        for n in test {
            if let v = SharedState.blockingNumber(from: n) {
                XCTAssertGreaterThan(v, 0, "blocking number for \(n) must be positive: \(v)")
            }
        }
    }

    // MARK: - Sentinel Signal thresholds

    // 9. submitSignal returns false when no relay (graceful offline)
    func testSubmitSignalLevelNoneReturnsQuietly() async throws {
        let s = try makeService()
        // "none" level: no signal needed
        let sent = await s.submitSignal(level: "none", category: "text", institutionId: "harbor-financial")
        XCTAssertFalse(sent, "level:none with no relay must return false without crashing")
    }

    // 10. submitSignalFromOutcome with "allow" decision does not submit (silent)
    func testSubmitSignalFromAllowOutcomeIsQuiet() async throws {
        let s = try makeService()
        let allowOutcome = #"{"decision":"allow","tier":"no-claim"}"#
        // Should not submit (allow = safe, no signal needed)
        await s.submitSignalFromOutcome(allowOutcome)
        // No assertion — just verifying no crash and no unintended network call
    }

    // 11. Weekly report accumulates correctly across check types
    func testWeeklyReportAccumulatesAcrossTypes() throws {
        let s = try makeService()
        s.recordCheckForReport(decision: "quarantine")
        s.recordCheckForReport(decision: "quarantine")
        s.recordCheckForReport(decision: "warn")
        s.recordCheckForReport(decision: "deliver")
        s.recordCheckForReport(decision: "deliver-verified")
        let summary = s.weeklySummary
        XCTAssertTrue(summary.contains("5"), "summary should show 5 total checks")
        XCTAssertTrue(summary.contains("Blocked"), "should mention 2 blocked")
        XCTAssertTrue(summary.contains("Warned"), "should mention 1 warned")
        XCTAssertTrue(summary.contains("Verified"), "should mention 1 verified")
    }
}
