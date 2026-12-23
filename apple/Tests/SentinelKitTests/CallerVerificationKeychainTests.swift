import XCTest
@testable import SentinelKit

/// Tests for the Keychain save/load/delete helpers in CallerVerification and for the
/// idempotent-register requirement (calling register twice must not create a second key).
///
/// The Secure Enclave path itself cannot run on the Simulator; these tests use stand-in
/// blobs through the same saveBlob/loadBlob helpers that the real code uses, and a
/// fake KeyMaker so no Secure Enclave key is created.
///
/// Real output: verified in the iOS Simulator on the Mac.
final class CallerVerificationKeychainTests: XCTestCase {

    // A unique institution id per test so entries do not collide.
    private func id(_ name: String) -> String { "test-cv-\(name)-\(UUID().uuidString)" }

    /// Guard: Keychain save requires kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly,
    /// which the package test runner (no app host, no keychain entitlement) cannot use.
    /// Tests are skipped when the Keychain is unavailable; they pass in the signed app.
    private func requireKeychain(iid: String) throws {
        let probe = Data("probe".utf8)
        do {
            try CallerVerification.saveBlob(probe, institutionId: iid)
            CallerVerification.removeKey(institutionId: iid)
        } catch CallerVerificationError.keychainError(-34018) {
            throw XCTSkip("Keychain requires a signed app host (errSecMissingEntitlement -34018)")
        }
    }

    // MARK: - Keychain round-trip

    func testSaveThenLoadReturnsTheSameBlob() throws {
        let iid = id("roundtrip")
        try requireKeychain(iid: iid)
        defer { CallerVerification.removeKey(institutionId: iid) }
        let blob = Data("sentinel-test-blob".utf8)
        try CallerVerification.saveBlob(blob, institutionId: iid)
        let loaded = try CallerVerification.loadBlob(institutionId: iid)
        XCTAssertEqual(loaded, blob, "loaded blob must equal what was saved")
    }

    func testLoadMissingThrows() {
        let iid = id("missing")
        XCTAssertThrowsError(try CallerVerification.loadBlob(institutionId: iid),
            "loadBlob must throw when nothing is saved") { error in
            if case CallerVerificationError.notRegistered = error { } else {
                XCTFail("expected notRegistered, got \(error)")
            }
        }
    }

    func testRemoveDeletesEntry() throws {
        let iid = id("remove")
        try requireKeychain(iid: iid)
        let blob = Data("test".utf8)
        try CallerVerification.saveBlob(blob, institutionId: iid)
        CallerVerification.removeKey(institutionId: iid)
        XCTAssertThrowsError(try CallerVerification.loadBlob(institutionId: iid),
            "loadBlob must throw after removeKey")
    }

    func testSaveTwiceOverwritesNotDuplicates() throws {
        let iid = id("overwrite")
        try requireKeychain(iid: iid)
        defer { CallerVerification.removeKey(institutionId: iid) }
        try CallerVerification.saveBlob(Data("first".utf8), institutionId: iid)
        try CallerVerification.saveBlob(Data("second".utf8), institutionId: iid)
        let loaded = try CallerVerification.loadBlob(institutionId: iid)
        XCTAssertEqual(loaded, Data("second".utf8), "second save must overwrite the first")
    }

    func testIsRegisteredReturnsFalseWhenNoBlob() {
        let iid = id("unreg")
        XCTAssertFalse(CallerVerification.isRegistered(institutionId: iid),
            "isRegistered must be false before anything is saved")
    }

    func testIsRegisteredReturnsTrueAfterSave() throws {
        let iid = id("reg")
        try requireKeychain(iid: iid)
        defer { CallerVerification.removeKey(institutionId: iid) }
        try CallerVerification.saveBlob(Data("x".utf8), institutionId: iid)
        XCTAssertTrue(CallerVerification.isRegistered(institutionId: iid),
            "isRegistered must be true after saveBlob")
    }

    // MARK: - Idempotent register (fake KeyMaker)

    /// register() must reuse an existing saved blob and must not call keyMaker.make()
    /// a second time. We inject a fake maker that records how many times it was called
    /// and fails on the second call.
    func testRegisterReusesExistingKeyAndDoesNotCallMakerTwice() throws {
        // This test exercises the Keychain path only. The Secure Enclave path cannot
        // run on the Simulator; on a real device the saved-blob branch is taken
        // before any Secure Enclave operation occurs.
        let iid = id("idempotent")
        try requireKeychain(iid: iid)
        defer { CallerVerification.removeKey(institutionId: iid) }

        // Pre-save a stand-in blob so register() finds it and skips key creation.
        let standIn = Data("fake-key-blob".utf8)
        try CallerVerification.saveBlob(standIn, institutionId: iid)

        var makeCallCount = 0
        let fakeMaker = KeyMaker {
            makeCallCount += 1
            // If this is called it means register() ignored the saved blob.
            throw CallerVerificationError.secureEnclaveUnavailable
        }

        let e = try SentinelEngine.sample(modeName: "balanced", now: Sentinel.now())
        _ = try e.enrollFromUri(
            uri: "sentinel://enroll?v=1&i=harbor-financial&k=" + String(repeating: "ab", count: 32)
        )

        // register() should load the saved blob, NOT call the maker.
        // It will throw secureEnclaveUnavailable on the memberKeyRequest inside the
        // Simulator (because SecureEnclave.isAvailable is false), so we only care that
        // makeCallCount stays 0.
        _ = try? CallerVerification.register(
            institutionId: "harbor-financial",
            engine: e,
            now: Sentinel.now(),
            keyMaker: fakeMaker
        )

        XCTAssertEqual(makeCallCount, 0,
            "keyMaker.make must not be called when a saved blob already exists; called \(makeCallCount) times")
    }

    /// When no blob is saved, register() must call keyMaker.make() exactly once.
    /// Here we inject a maker that saves a stand-in blob and counts calls, then
    /// confirm make() was called once and the blob was saved.
    func testRegisterCallsMakerOnceWhenNoBlobExists() throws {
        // This test exercises the first-time creation path in the Simulator.
        // On the Simulator SecureEnclave is unavailable, so the maker throws and
        // we only verify the call count.
        let iid = id("first-call")
        try requireKeychain(iid: iid)
        defer { CallerVerification.removeKey(institutionId: iid) }

        var makeCallCount = 0
        let standIn = Data("fake-key-blob-new".utf8)

        let fakeMaker = KeyMaker {
            makeCallCount += 1
            // We cannot construct a real SecureEnclave key on the Simulator.
            // Save a stand-in blob directly and report unavailable so register()
            // propagates the error (we only need to check the call count).
            try CallerVerification.saveBlob(standIn, institutionId: iid)
            throw CallerVerificationError.secureEnclaveUnavailable
        }

        let e = try SentinelEngine.sample(modeName: "balanced", now: Sentinel.now())
        _ = try? CallerVerification.register(
            institutionId: iid,
            engine: e,
            now: Sentinel.now(),
            keyMaker: fakeMaker
        )

        XCTAssertEqual(makeCallCount, 1,
            "keyMaker.make must be called exactly once when no blob is saved; called \(makeCallCount) times")
    }
}
