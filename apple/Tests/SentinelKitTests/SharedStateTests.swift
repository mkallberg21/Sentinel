import XCTest
@testable import SentinelKit

/// The probe logic the iOS extensions use (the App Group itself needs a signed device build).
final class SharedStateTests: XCTestCase {
    func testProbeMatchesOnlyTheWordTheAppWrote() throws {
        guard SharedState.store != nil else { throw XCTSkip("no App Group defaults here") }
        let w = SharedState.writeProbe()
        XCTAssertEqual(SharedState.readProbe(), w)
        XCTAssertTrue(SharedState.isProbe("SENTINEL-PROBE " + w + " "))
        XCTAssertFalse(SharedState.isProbe("SENTINEL-PROBE nope"))
        XCTAssertFalse(SharedState.isProbe("Harbor Financial: unusual activity"))
    }
}
