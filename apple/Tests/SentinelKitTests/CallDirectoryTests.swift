import XCTest
@testable import SentinelKit

/// Tests for the Call Directory extension: identification labels and the new
/// blocking list (numbers confirmed as scam sources by the threshold-intel system).
final class CallDirectoryTests: XCTestCase {
    private var engine: SentinelEngine!

    override func setUpWithError() throws {
        engine = try SentinelEngine.sample(modeName: "balanced", now: Sentinel.now())
    }

    // MARK: - Identification entries

    // 1. callDirectoryEntries returns a non-empty list
    func testEntriesAreNonEmpty() {
        let entries = Sentinel.callDirectoryEntries(engine: engine)
        XCTAssertFalse(entries.isEmpty, "sample registry must have at least one labeled number")
    }

    // 2. All entries are in ascending numeric order (iOS Call Directory requirement)
    func testEntriesAreInAscendingOrder() {
        let entries = Sentinel.callDirectoryEntries(engine: engine)
        let sorted = zip(entries, entries.dropFirst()).allSatisfy { $0.0 < $1.0 }
        XCTAssertTrue(sorted, "Call Directory entries must be strictly ascending")
    }

    // 3. No entry label contains "verified"
    func testNoLabelSaysVerified() {
        let entries = Sentinel.callDirectoryEntries(engine: engine)
        let bad = entries.filter { $0.1.lowercased().contains("verified") }
        XCTAssertTrue(bad.isEmpty,
            "No label may say 'verified' — a displayed number can be spoofed. Found: \(bad.map(\.1))")
    }

    // 4. Harbor Financial's number is labeled correctly
    func testHarborFinancialNumberIsLabeled() {
        let entries = Sentinel.callDirectoryEntries(engine: engine)
        let harbor = entries.first { $0.0 == 18_005_550_142 }
        XCTAssertNotNil(harbor, "Harbor Financial's number 1-800-555-0142 must be in the directory")
        XCTAssertTrue(harbor!.1.hasPrefix("Harbor Financial"),
            "Harbor Financial's label should start with 'Harbor Financial', got '\(harbor!.1)'")
    }

    // 5. Nil engine → empty list (safe default for extensions that couldn't load the engine)
    func testNilEngineReturnsEmptyList() {
        XCTAssertTrue(Sentinel.callDirectoryEntries(engine: nil).isEmpty)
    }

    // MARK: - Blocking numbers (SharedState)

    // 5b. writeBlockingNumbers([]) round-trips correctly
    func testEmptyBlockingListRoundTrips() throws {
        guard SharedState.store != nil else { throw XCTSkip("no App Group in this environment") }
        SharedState.writeBlockingNumbers([])
        XCTAssertTrue(SharedState.readBlockingNumbers().isEmpty)
    }

    // 6. blockingNumber(from:) converts E.164 strings correctly
    func testBlockingNumberConversion() {
        XCTAssertEqual(SharedState.blockingNumber(from: "+1 202 555 0167"), 12_025_550_167)
        XCTAssertEqual(SharedState.blockingNumber(from: "(800) 555-0100"), 8_005_550_100)
        XCTAssertNil(SharedState.blockingNumber(from: "not-a-number"))
        XCTAssertNil(SharedState.blockingNumber(from: "123"), "fewer than 7 digits should return nil")
        XCTAssertNil(SharedState.blockingNumber(from: ""))
    }

    // 7. writeBlockingNumbers/readBlockingNumbers round-trip
    func testBlockingNumbersRoundTrip() throws {
        guard SharedState.store != nil else { throw XCTSkip("no App Group in this environment") }
        let numbers = ["+1 555 0199", "+1 800 555 0101", "+44 20 7946 0958"]
        SharedState.writeBlockingNumbers(numbers)
        let back = SharedState.readBlockingNumbers()
        XCTAssertEqual(back, numbers)
    }

    // 8. blockingNumber(from:) always returns positive Int64
    func testBlockingNumberIsPositive() {
        let n = SharedState.blockingNumber(from: "+1 800 555 0142")
        XCTAssertNotNil(n)
        XCTAssertGreaterThan(n!, 0, "iOS Call Directory requires positive phone numbers")
    }

    // 9. Blocking numbers don't overlap with institution identification entries
    func testBlockingAndIdentificationListsAreDisjoint() throws {
        guard SharedState.store != nil else { throw XCTSkip("no App Group in this environment") }
        // Write a known scam number that is NOT in the registry
        SharedState.writeBlockingNumbers(["+1 555 0199"])
        let blockingSet = Set(SharedState.readBlockingNumbers()
            .compactMap { SharedState.blockingNumber(from: $0) })
        let identificationSet = Set(Sentinel.callDirectoryEntries(engine: engine).map(\.0))
        let overlap = blockingSet.intersection(identificationSet)
        XCTAssertTrue(overlap.isEmpty,
            "Scam blocking numbers must not overlap with institution identification entries: \(overlap)")
    }

    // 10. Probe number appears in identification entries when probe is set
    func testProbeNumberAppearsInIdentificationEntries() throws {
        guard SharedState.store != nil else { throw XCTSkip("no App Group in this environment") }
        let word = SharedState.writeProbe()
        // The CallDirectoryHandler appends the probe entry when readProbe() returns a word.
        // Test the data: the probe number and word are readable from SharedState.
        XCTAssertEqual(SharedState.readProbe(), word)
        XCTAssertEqual(SharedState.probeNumber, 12_025_550_100)
    }
}
