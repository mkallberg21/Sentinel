import XCTest
import UserNotifications
@testable import SentinelKit

/// Tests for the MailWatcher notification infrastructure.
/// These tests verify structure and state transitions without needing a live mail server.
final class MailWatchTests: XCTestCase {

    private func makeService() -> SentinelService {
        SentinelService(
            engine: try? SentinelEngine.sample(modeName: "balanced", now: Sentinel.now()),
            defaults: UserDefaults(suiteName: "sentinel-test-mw-\(UUID().uuidString)")!,
            secrets: KeychainStore(service: "sentinel-test-mw-\(UUID().uuidString)")
        )
    }

    // 1. MailWatcher.shared is a singleton
    func testSharedIsSingleton() async {
        let a = await MainActor.run { MailWatcher.shared }
        let b = await MainActor.run { MailWatcher.shared }
        XCTAssertTrue(a === b, "MailWatcher.shared must return the same instance")
    }

    // 2. start(service:) sets isWatching = true (requires app host — Simulator/device only)
    func testStartSetsIsWatching() async throws {
        guard Bundle.main.bundlePath.hasSuffix(".app") else {
            throw XCTSkip("MailWatcher.start requires an app host with a main run loop")
        }
        let svc = makeService()
        await MainActor.run {
            let w = MailWatcher()
            w.start(service: svc, interval: 3600)
            XCTAssertTrue(w.isWatching)
            w.stop()
        }
    }

    // 3. stop() sets isWatching = false
    func testStopClearsIsWatching() async throws {
        guard Bundle.main.bundlePath.hasSuffix(".app") else {
            throw XCTSkip("MailWatcher.start requires an app host with a main run loop")
        }
        let svc = makeService()
        await MainActor.run {
            let w = MailWatcher()
            w.start(service: svc, interval: 3600)
            w.stop()
            XCTAssertFalse(w.isWatching)
        }
    }

    // 4. Calling start(service:) twice doesn't create two timers (idempotent)
    func testStartIsIdempotent() async throws {
        guard Bundle.main.bundlePath.hasSuffix(".app") else {
            throw XCTSkip("MailWatcher.start requires an app host with a main run loop")
        }
        let svc = makeService()
        await MainActor.run {
            let w = MailWatcher()
            w.start(service: svc, interval: 3600)
            let wasWatching = w.isWatching
            w.start(service: svc, interval: 3600)
            XCTAssertTrue(wasWatching)
            XCTAssertTrue(w.isWatching)
            w.stop()
        }
    }

    // 5. notificationAuthorizationStatus() returns a non-empty string
    func testNotificationAuthorizationStatusIsNonEmpty() async throws {
        guard Bundle.main.bundlePath.hasSuffix(".app") else {
            throw XCTSkip("UNUserNotificationCenter requires an app host")
        }
        let status = await notificationAuthorizationStatus()
        XCTAssertFalse(status.isEmpty, "authorization status description must not be empty")
    }

    // 6. categoryIdentifier has the expected prefix
    @MainActor
    func testCategoryIdentifierPrefix() {
        XCTAssertTrue(MailWatcher.categoryIdentifier.hasPrefix("com.projectrobz.sentinel"),
            "category identifier must start with the app's bundle ID prefix")
    }

    // 7. After stop(), isWatching is false
    func testIsWatchingIsFalseAfterStop() async throws {
        guard Bundle.main.bundlePath.hasSuffix(".app") else {
            throw XCTSkip("MailWatcher.start requires an app host with a main run loop")
        }
        let svc = makeService()
        await MainActor.run {
            let w = MailWatcher()
            w.start(service: svc, interval: 3600)
            w.stop()
            XCTAssertFalse(w.isWatching)
        }
    }

    // 8. requestAuthorization can be called without crashing
    func testRequestAuthorizationDoesNotCrash() async throws {
        guard Bundle.main.bundlePath.hasSuffix(".app") else {
            throw XCTSkip("UNUserNotificationCenter requires an app host")
        }
        await withCheckedContinuation { continuation in
            Task { @MainActor in
                MailWatcher.requestAuthorization { _ in
                    continuation.resume()
                }
            }
        }
    }

    // 9. lastCheckResult starts empty
    func testLastCheckResultStartsEmpty() async {
        await MainActor.run {
            let w = MailWatcher()
            XCTAssertEqual(w.lastCheckResult, "")
        }
    }

    // 10. lastCheckDate starts nil
    func testLastCheckDateStartsNil() async {
        await MainActor.run {
            let w = MailWatcher()
            XCTAssertNil(w.lastCheckDate)
        }
    }
}
