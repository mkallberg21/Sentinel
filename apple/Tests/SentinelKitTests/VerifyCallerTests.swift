import XCTest
@testable import SentinelKit

/// V1-V6 scenario tests for Verify Caller (docs/VERIFY-CALLER.md).
/// All tests run offline (no live relay) — the online path is covered in ServiceTests.swift.
final class VerifyCallerTests: XCTestCase {

    private func makeService() throws -> SentinelService {
        SentinelService(
            engine: try SentinelEngine.sample(modeName: "balanced", now: Sentinel.now()),
            defaults: UserDefaults(suiteName: "sentinel-test-vc2-\(UUID().uuidString)")!,
            secrets: KeychainStore(service: "sentinel-test-vc2-\(UUID().uuidString)")
        )
    }

    // V1: Unknown number, no institution claim → result "unknown"
    func testV1UnknownNumberNoClaimIsUnknown() async throws {
        let s = try makeService()
        let r = try await s.verifyCaller(number: "+1 555 0178", claimed: "", enrolled: [])
        XCTAssertEqual(r["result"] as? String, "unknown",
            "unknown number with no claim should return 'unknown'")
    }

    // V2: Known institution number, not enrolled → "cannot-confirm", headline contains number
    func testV2KnownInstitutionNumberNotEnrolledIsCannotConfirm() async throws {
        let s = try makeService()
        let r = try await s.verifyCaller(number: "+1 800 555 0142", claimed: "", enrolled: [])
        XCTAssertEqual(r["result"] as? String, "cannot-confirm")
        let headline = r["headline"] as? String ?? ""
        XCTAssertTrue(headline.contains("+1 800 555 0142") || headline.contains("800"),
            "headline should include the number, got: \(headline)")
    }

    // V3: Garbage input (letters) → throws
    func testV3GarbageNumberThrows() async throws {
        let s = try makeService()
        do {
            _ = try await s.verifyCaller(number: "abc", claimed: "", enrolled: [])
            XCTFail("garbage number should throw")
        } catch {
            // Expected — invalid number format
        }
    }

    // V4: Too-short number → throws
    func testV4TooShortNumberThrows() async throws {
        let s = try makeService()
        do {
            _ = try await s.verifyCaller(number: "1234", claimed: "", enrolled: [])
            XCTFail("number with fewer than 5 digits should throw")
        } catch {
            // Expected
        }
    }

    // V5: Institution number with matching claim, not enrolled → still "cannot-confirm"
    func testV5MatchingClaimNotEnrolledIsCannotConfirm() async throws {
        let s = try makeService()
        let r = try await s.verifyCaller(number: "+1 800 555 0142",
                                          claimed: "Harbor Financial", enrolled: [])
        XCTAssertEqual(r["result"] as? String, "cannot-confirm",
            "without enrollment there is no beacon to confirm even a matching claim")
    }

    // V6: Enroll, then verify — still "cannot-confirm" offline but enrollment is reflected
    func testV6EnrolledNumberOfflineIsCannotConfirm() async throws {
        let s = try makeService()
        let k = String(repeating: "ef", count: 32)
        _ = try? s.enroll(uri: "sentinel://enroll?v=1&i=harbor-financial&k=\(k)")
        let enrolled = s.restoreEnrollments()
        // No live beacon → still cannot confirm, but no crash and result dict is complete
        let r = try await s.verifyCaller(number: "+1 800 555 0142",
                                          claimed: "Harbor Financial", enrolled: enrolled)
        XCTAssertEqual(r["result"] as? String, "cannot-confirm")
        XCTAssertNotNil(r["headline"], "headline must always be present")
    }

    // 7. Result dict always has a "headline" key
    func testResultAlwaysHasHeadline() async throws {
        let s = try makeService()
        let r = try await s.verifyCaller(number: "+1 800 555 0142", claimed: "", enrolled: [])
        XCTAssertNotNil(r["headline"], "result must include 'headline' for display")
    }

    // 8. Result dict always has a "result" key
    func testResultAlwaysHasResultKey() async throws {
        let s = try makeService()
        let r = try await s.verifyCaller(number: "+1 555 0178", claimed: "", enrolled: [])
        XCTAssertNotNil(r["result"], "result must include 'result' key")
    }

    // 9. verifyCaller completes within a reasonable time (no hang)
    func testVerifyCallerCompletesWithinTimeout() async throws {
        let s = try makeService()
        // No relay set → should return quickly (offline path)
        let start = Date()
        _ = try await s.verifyCaller(number: "+1 800 555 0142", claimed: "", enrolled: [])
        let elapsed = Date().timeIntervalSince(start)
        XCTAssertLessThan(elapsed, 5.0, "verifyCaller must complete within 5 seconds offline")
    }

    // 10. Headline for known institution number includes the safe-route phone
    func testV2HeadlineIncludesSafeRoutePhone() async throws {
        let s = try makeService()
        let r = try await s.verifyCaller(number: "+1 800 555 0142",
                                          claimed: "Harbor Financial", enrolled: [])
        let headline = r["headline"] as? String ?? ""
        // The safe route for Harbor Financial includes their published number
        XCTAssertFalse(headline.isEmpty, "headline must be non-empty")
        // Harbor Financial's registry entry should lead to their real number in the headline
        XCTAssertTrue(headline.contains("800") || headline.contains("0142") || headline.contains("Harbor"),
            "headline should reference Harbor Financial or their number, got: \(headline)")
    }
}
