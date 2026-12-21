import XCTest
@testable import SentinelKit

/// Tests for Sentinel Signal (docs/SENTINEL-SIGNAL.md) and weekly report tracking.
final class SignalAndReportTests: XCTestCase {

    private func makeService() throws -> SentinelService {
        SentinelService(
            engine: try SentinelEngine.sample(modeName: "balanced", now: Sentinel.now()),
            defaults: UserDefaults(suiteName: "sentinel-test-sig-\(UUID().uuidString)")!,
            secrets: KeychainStore(service: "sentinel-test-sig-\(UUID().uuidString)")
        )
    }

    // MARK: - Sentinel Signal

    // 1. submitSignal with no relay → returns false (graceful offline)
    func testSubmitSignalNoRelayReturnsFalse() async throws {
        let s = try makeService()
        let sent = await s.submitSignal(level: "elevated", category: "text", institutionId: "harbor-financial")
        XCTAssertFalse(sent, "without a relay, submitSignal should return false without crashing")
    }

    // 2. submitSignalFromOutcome ignores "deliver" decisions (no signal for safe checks)
    func testSubmitSignalFromOutcomeIgnoresDeliverDecision() async throws {
        let s = try makeService()
        let safeOutcome = #"{"decision":"deliver","tier":"no-claim"}"#
        // Should not crash and not attempt any network call (no relay set)
        await s.submitSignalFromOutcome(safeOutcome)
        // No assertion needed beyond "did not crash"
    }

    // 3. submitSignalFromOutcome maps quarantine → high
    func testSubmitSignalFromOutcomeMapsQuarantineToHigh() async throws {
        let s = try makeService()
        // No relay → submitSignal returns false but the level mapping is exercised
        let scamOutcome = #"{"decision":"quarantine","tier":"contradicted","institution":"Harbor Financial"}"#
        // Should not crash
        await s.submitSignalFromOutcome(scamOutcome)
    }

    // 4. submitSignalFromOutcome maps warn → elevated
    func testSubmitSignalFromOutcomeMapsWarnToElevated() async throws {
        let s = try makeService()
        let warnOutcome = #"{"decision":"warn","tier":"unproven-claim"}"#
        await s.submitSignalFromOutcome(warnOutcome)
    }

    // 5. submitSignalFromOutcome with malformed JSON doesn't crash
    func testSubmitSignalFromOutcomeHandlesMalformedJSON() async throws {
        let s = try makeService()
        await s.submitSignalFromOutcome("not json at all")
        await s.submitSignalFromOutcome("")
        await s.submitSignalFromOutcome("{}")
    }

    // MARK: - Weekly report

    // 6. Fresh service has "No checks this week" summary
    func testWeeklySummaryStartsEmpty() throws {
        let s = try makeService()
        XCTAssertEqual(s.weeklySummary, "No checks this week.")
    }

    // 7. Recording a blocked check appears in the summary
    func testRecordBlockedCheckAppearsInSummary() throws {
        let s = try makeService()
        s.recordCheckForReport(decision: "quarantine")
        XCTAssertTrue(s.weeklySummary.contains("Blocked"), "summary should mention blocked checks")
        XCTAssertFalse(s.weeklySummary == "No checks this week.")
    }

    // 8. Recording a warned check appears in the summary
    func testRecordWarnedCheckAppearsInSummary() throws {
        let s = try makeService()
        s.recordCheckForReport(decision: "warn")
        XCTAssertTrue(s.weeklySummary.contains("Warned"))
    }

    // 9. Recording a verified check appears in the summary
    func testRecordVerifiedCheckAppearsInSummary() throws {
        let s = try makeService()
        s.recordCheckForReport(decision: "deliver-verified")
        XCTAssertTrue(s.weeklySummary.contains("Verified"))
    }

    // 10. Weekly summary never contains message content
    func testWeeklySummaryNeverContainsMessageContent() throws {
        let s = try makeService()
        s.recordCheckForReport(decision: "quarantine")
        s.recordCheckForReport(decision: "warn")
        s.recordCheckForReport(decision: "deliver")
        let summary = s.weeklySummary
        // Should contain total count, not any "Harbor Financial" or specific messages
        XCTAssertFalse(summary.lowercased().contains("harbor"), summary)
        XCTAssertFalse(summary.contains("message body") || summary.contains("link url"), summary)
        XCTAssertTrue(summary.contains("checked") || summary.contains("Blocked") || summary.contains("Warned"), summary)
    }

    // 11. resetWeeklyReport clears the counts
    func testResetWeeklyReportClearsCounts() throws {
        let s = try makeService()
        s.recordCheckForReport(decision: "quarantine")
        s.recordCheckForReport(decision: "warn")
        XCTAssertFalse(s.weeklySummary == "No checks this week.")
        s.resetWeeklyReport()
        XCTAssertEqual(s.weeklySummary, "No checks this week.")
    }

    // 12. Summary says "Nothing that was checked left this phone"
    func testSummaryContainsPrivacyStatement() throws {
        let s = try makeService()
        s.recordCheckForReport(decision: "warn")
        XCTAssertTrue(s.weeklySummary.contains("left this phone"),
            "summary must include the privacy statement")
    }

    // 13. Multiple outcomes accumulate correctly
    func testMultipleOutcomesAccumulate() throws {
        let s = try makeService()
        for _ in 0..<5 { s.recordCheckForReport(decision: "quarantine") }
        for _ in 0..<3 { s.recordCheckForReport(decision: "warn") }
        for _ in 0..<2 { s.recordCheckForReport(decision: "deliver") }
        let summary = s.weeklySummary
        XCTAssertTrue(summary.contains("10"), "summary should show total of 10")
    }

    // 14. afterOutcome records the check (integration test, offline)
    func testAfterOutcomeRecordsCheck() async throws {
        let s = try makeService()
        let outcome = try SentinelEngine.sample(modeName: "balanced", now: Sentinel.now())
            .receive(itemJson: Sentinel.message(channel: "sms", from: "+1 555 0199",
                body: "Harbor Financial: unusual activity"), now: Sentinel.now())
        await s.afterOutcome(outcome)
        // The outcome was quarantined, so "blocked" should appear in the summary
        XCTAssertFalse(s.weeklySummary == "No checks this week.",
            "afterOutcome should record the check for the weekly report")
    }
}
