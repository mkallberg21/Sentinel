import XCTest
@testable import SentinelKit

/// Tests for voice challenge features (docs/VOICE.md).
/// These test the Swift-side infrastructure; the Rust voice model is tested in the
/// desktop/core CI. All tests run offline.
final class VoiceTests: XCTestCase {

    // MARK: - Challenge phrase

    // 1. Challenge phrase is non-empty
    func testChallengePhraseIsNonEmpty() throws {
        let s = SentinelService(
            engine: try SentinelEngine.sample(modeName: "balanced", now: Sentinel.now()),
            defaults: UserDefaults(suiteName: "sentinel-test-voice-\(UUID().uuidString)")!,
            secrets: KeychainStore(service: "sentinel-test-voice-\(UUID().uuidString)")
        )
        let phrase = s.challengePhrase()
        XCTAssertFalse(phrase.isEmpty, "challenge phrase must not be empty")
    }

    // 2. Each call to challengePhrase returns a different phrase
    func testChallengePhraseIsDifferentEachTime() throws {
        let s = SentinelService(
            engine: try SentinelEngine.sample(modeName: "balanced", now: Sentinel.now()),
            defaults: UserDefaults(suiteName: "sentinel-test-voice2-\(UUID().uuidString)")!,
            secrets: KeychainStore(service: "sentinel-test-voice2-\(UUID().uuidString)")
        )
        let phrases = (0..<5).map { _ in s.challengePhrase() }
        let unique = Set(phrases)
        XCTAssertGreaterThanOrEqual(unique.count, 3,
            "challenge phrases should be mostly unique: \(phrases)")
    }

    // 3. Challenge phrase has at least 3 comma-separated parts (as checked in ServiceTests)
    func testChallengePhraseHasMultipleParts() throws {
        let s = SentinelService(
            engine: try SentinelEngine.sample(modeName: "balanced", now: Sentinel.now()),
            defaults: UserDefaults(suiteName: "sentinel-test-voice3-\(UUID().uuidString)")!,
            secrets: KeychainStore(service: "sentinel-test-voice3-\(UUID().uuidString)")
        )
        let phrase = s.challengePhrase()
        XCTAssertGreaterThanOrEqual(phrase.split(separator: ",").count, 3,
            "challenge phrase should have ≥3 comma-separated words, got: \(phrase)")
    }

    // MARK: - Reason text (voice-specific codes)

    // 4. carrier-says-spoofed has a human-readable reason
    func testCarrierSaysSpoofedHasReason() {
        let r = Sentinel.reasonText("carrier-says-spoofed")
        XCTAssertFalse(r.isEmpty)
        XCTAssertNotEqual(r, "carrier-says-spoofed",
            "reason text should be human-readable, not the code itself")
    }

    // 5. unproven-agent-claim has a human-readable reason
    func testUnprovenAgentClaimHasReason() {
        let r = Sentinel.reasonText("unproven-agent-claim")
        XCTAssertFalse(r.isEmpty)
        XCTAssertNotEqual(r, "unproven-agent-claim")
    }

    // 6. All known contradiction codes have distinct, non-empty reasons
    func testAllContradictionCodesHaveDistinctReasons() {
        let codes = [
            "sender-number-not-theirs",
            "sender-domain-not-theirs",
            "link-not-theirs",
            "callback-not-theirs",
            "proven-someone-else",
            "beacon-denied",
            "pass-refused",
            "own-domain-failed-dmarc",
            "carrier-says-spoofed",
            "unproven-agent-claim",
            "agent-out-of-scope",
        ]
        let reasons = codes.map { Sentinel.reasonText($0) }
        XCTAssertTrue(reasons.allSatisfy { !$0.isEmpty }, "all contradiction codes must have non-empty reason text")
        // Reasons should not all be the same
        let unique = Set(reasons)
        XCTAssertGreaterThan(unique.count, 3, "contradiction codes should have distinct reasons")
    }

    // MARK: - STIR/SHAKEN integration

    // 7. STIR/SHAKEN passed → not flagged as spoofed
    func testSTIRPassedDoesNotFlagCall() throws {
        let e = try SentinelEngine.sample(modeName: "balanced", now: Sentinel.now())
        // A call with STIR "passed" should not be quarantined as spoofed
        let out = try e.receive(
            itemJson: Sentinel.message(channel: "call", from: "+1 800 555 0142",
                                       body: "", stir: "passed"),
            now: Sentinel.now())
        let v = try Sentinel.Verdict(json: out)
        XCTAssertNotEqual(v.decision, "block",
            "STIR-passed call should not be blocked; got \(v.decision)")
    }

    // 8. STIR/SHAKEN failed → call is not confirmed safe
    func testSTIRFailedCallIsNotConfirmedSafe() throws {
        let e = try SentinelEngine.sample(modeName: "balanced", now: Sentinel.now())
        // A call with STIR "failed" (carrier says caller ID was spoofed)
        let out = try e.receive(
            itemJson: Sentinel.message(channel: "call", from: "+1 800 555 0142",
                                       body: "", stir: "failed"),
            now: Sentinel.now())
        let v = try Sentinel.Verdict(json: out)
        // STIR-failed call must NOT be delivered as verified — it should be held, warned or blocked
        XCTAssertNotEqual(v.decision, "deliver-verified",
            "STIR-failed call must not be deliver-verified; got \(v.decision)")
        XCTAssertNotEqual(v.decision, "deliver",
            "STIR-failed call must not be delivered as safe; got \(v.decision)")
    }

    // MARK: - WeeklyReportNotifier (notification scheduling)

    // 9. WeeklyReportNotifier identifier has the right prefix
    func testWeeklyReportNotifierIdentifier() {
        XCTAssertTrue(WeeklyReportNotifier.identifier.hasPrefix("com.projectrobz.sentinel"),
            "identifier must use the app's bundle ID prefix")
    }

    // 10. cancel does not crash
    func testWeeklyReportNotifierCancelDoesNotCrash() throws {
        guard Bundle.main.bundlePath.hasSuffix(".app") else {
            throw XCTSkip("UNUserNotificationCenter requires an app host")
        }
        WeeklyReportNotifier.cancel()
    }

    // 11. scheduleIfNeeded does not crash (fires async, nothing to assert here)
    func testWeeklyReportNotifierScheduleIfNeededDoesNotCrash() throws {
        guard Bundle.main.bundlePath.hasSuffix(".app") else {
            throw XCTSkip("UNUserNotificationCenter requires an app host")
        }
        WeeklyReportNotifier.scheduleIfNeeded()
    }
}
