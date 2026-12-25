import XCTest
@testable import SentinelKit

/// Tests for issue #65: per-member credential for safe code, fraud alerts and caller
/// verification. The credential must come from the enrollment secret inside the FFI
/// (which is unique per member), not from the enrollment link text.
///
/// Two properties must hold:
/// 1. Two members enrolled with the same institution get different credentials.
/// 2. The credential is not derivable from the enrollment link alone.
///
/// Real output: verified in the iOS Simulator on the Mac (see
/// docs/evidence/m4/ios-member-credential-tests.log).
final class MemberCredentialTests: XCTestCase {

    // MARK: - Helpers

    /// Make a sample engine enrolled with harbor-financial using `key` (64 hex chars = 32 bytes).
    private func makeEnrolledEngine(key: String) throws -> SentinelEngine {
        let e = try SentinelEngine.sample(modeName: "balanced", now: Sentinel.now())
        _ = try e.enrollFromUri(uri: "sentinel://enroll?v=1&i=harbor-financial&k=\(key)")
        return e
    }

    private func makeService(tag: String, engine: SentinelEngine) throws -> SentinelService {
        SentinelService(
            engine: engine,
            defaults: UserDefaults(suiteName: "sentinel-test-cred-\(tag)-\(UUID().uuidString)")!,
            secrets: KeychainStore(service: "sentinel-test-cred-\(tag)-\(UUID().uuidString)")
        )
    }

    // MARK: - 1. Two members get different ask_request bodies

    /// Two engines enrolled with harbor-financial using DIFFERENT keys produce ask_request
    /// bodies with different "proof" fields. The proof is a keyed MAC over the enrollment
    /// secret, institution, minute and kind, so it is unique per member.
    func testTwoMembersGetDifferentAskCredentials() throws {
        // Different keys = different enrollment secrets = different per-member credentials.
        let e1 = try makeEnrolledEngine(key: String(repeating: "ab", count: 32))
        let e2 = try makeEnrolledEngine(key: String(repeating: "cd", count: 32))

        let now = Sentinel.now()
        let body1 = try e1.askRequest(institution: "harbor-financial", kind: "is-this-you", now: now)
        let body2 = try e2.askRequest(institution: "harbor-financial", kind: "is-this-you", now: now)

        let j1 = try JSONSerialization.jsonObject(with: Data(body1.utf8)) as? [String: Any]
        let j2 = try JSONSerialization.jsonObject(with: Data(body2.utf8)) as? [String: Any]

        let proof1 = j1?["proof"] as? String ?? ""
        let proof2 = j2?["proof"] as? String ?? ""

        XCTAssertFalse(proof1.isEmpty, "ask_request body must contain a proof field")
        XCTAssertFalse(proof2.isEmpty, "ask_request body must contain a proof field")
        XCTAssertNotEqual(proof1, proof2,
            "Two members of the same institution with different keys must get different proofs")
    }

    // MARK: - 2. Credential is not derivable from the enrollment link text

    /// The old broken code derived a token by hex-encoding the enrollment link bytes.
    /// A token derived that way starts with the hex of "sentinel://enroll?":
    ///   hex("sentinel://enroll?") = "73656e74696e656c3a2f2f656e726f6c6c3f"
    /// The FFI ask_request proof must NOT match that prefix.
    func testAskCredentialIsNotDerivedFromLinkText() throws {
        let e = try makeEnrolledEngine(key: String(repeating: "ab", count: 32))
        let now = Sentinel.now()
        let body = try e.askRequest(institution: "harbor-financial", kind: "is-this-you", now: now)
        let j = try JSONSerialization.jsonObject(with: Data(body.utf8)) as? [String: Any]
        let proof = (j?["proof"] as? String ?? "").lowercased()

        // hex("sentinel://enroll?") = "73656e74696e656c3a2f2f656e726f6c6c3f"
        let linkPrefix = "73656e74696e656c3a2f2f656e726f6c6c3f"
        XCTAssertFalse(proof.hasPrefix(linkPrefix),
            "ask_request proof must not start with hex(enrollment link prefix); " +
            "got proof prefix: \(String(proof.prefix(40)))")
    }

    // MARK: - 3. ask_request body has required fields

    func testAskRequestBodyHasRequiredFields() throws {
        let e = try makeEnrolledEngine(key: String(repeating: "ab", count: 32))
        let now = Sentinel.now()
        let body = try e.askRequest(institution: "harbor-financial", kind: "is-this-you", now: now)
        let j = try JSONSerialization.jsonObject(with: Data(body.utf8)) as? [String: Any]
        XCTAssertNotNil(j?["institution"], "ask_request must include institution")
        XCTAssertNotNil(j?["kind"], "ask_request must include kind")
        XCTAssertNotNil(j?["proof"], "ask_request must include proof")
        XCTAssertNotNil(j?["tag"], "ask_request must include tag")
    }

    // MARK: - 4. checkSafeCode runs locally without a relay

    /// checkSafeCode now goes through the FFI and must work even when no relay is set.
    /// The old code threw Failure.noRelay at this point; the fixed code does not.
    func testCheckSafeCodeRunsLocallyWithoutRelay() async throws {
        let e = try makeEnrolledEngine(key: String(repeating: "ab", count: 32))
        let svc = try makeService(tag: "sc", engine: e)
        XCTAssertTrue(svc.relay.isEmpty, "relay must not be set for this test")
        // Does not throw Failure.noRelay (old broken path would have thrown here).
        let result = try await svc.checkSafeCode(code: "000000", institutionId: "harbor-financial")
        XCTAssertNotNil(result["verdict"], "checkSafeCode must return a verdict key")
    }

    // MARK: - 5. Two members checking the same code get independent results

    func testCheckSafeCodeIsIndependentAcrossMembers() async throws {
        let e1 = try makeEnrolledEngine(key: String(repeating: "ab", count: 32))
        let e2 = try makeEnrolledEngine(key: String(repeating: "cd", count: 32))
        let s1 = try makeService(tag: "cm1", engine: e1)
        let s2 = try makeService(tag: "cm2", engine: e2)
        let r1 = try await s1.checkSafeCode(code: "123456", institutionId: "harbor-financial")
        let r2 = try await s2.checkSafeCode(code: "123456", institutionId: "harbor-financial")
        XCTAssertNotNil(r1["verdict"], "member 1 must get a verdict")
        XCTAssertNotNil(r2["verdict"], "member 2 must get a verdict")
    }
}
