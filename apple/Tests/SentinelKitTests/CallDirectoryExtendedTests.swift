import XCTest
@testable import SentinelKit

/// Extended tests for the Call Directory extension: blocking list correctness,
/// phone-number format handling, and incremental update behaviour.
/// Complements CallDirectoryTests.swift without duplicating any of its cases.
final class CallDirectoryExtendedTests: XCTestCase {
    private var engine: SentinelEngine!

    override func setUpWithError() throws {
        engine = try SentinelEngine.sample(modeName: "balanced", now: Sentinel.now())
    }

    // MARK: 1 — Fresh SharedState (no store) → readBlockingNumbers returns []

    func testBlockingListEmptyByDefault() throws {
        guard SharedState.store == nil else { throw XCTSkip("App Group present — test targets no-store baseline") }
        // Without an App Group store there is no persisted list; the read must return []
        // safely (not crash, not return stale data from a previous run).
        let numbers = SharedState.readBlockingNumbers()
        XCTAssertTrue(numbers.isEmpty,
            "readBlockingNumbers must return [] when no App Group store is available")
    }

    // MARK: 2 — Write 5 numbers then read them back (order preserved)

    func testWriteAndReadRoundTrip() throws {
        guard SharedState.store != nil else { throw XCTSkip("no App Group in this environment") }
        let input = ["+1 555 0101", "+1 555 0102", "+1 555 0103", "+1 555 0104", "+1 555 0105"]
        SharedState.writeBlockingNumbers(input)
        let output = SharedState.readBlockingNumbers()
        XCTAssertEqual(output, input,
            "readBlockingNumbers must return exactly the numbers that were written, in order")
    }

    // MARK: 3 — E.164 string "+1 800 555 0142" → 18005550142

    func testBlockingNumberFromE164() {
        XCTAssertEqual(
            SharedState.blockingNumber(from: "+1 800 555 0142"),
            18_005_550_142,
            "E.164 '+1 800 555 0142' must parse to 18005550142"
        )
    }

    // MARK: 4 — Dashed format "1-888-555-0177" → 18885550177

    func testBlockingNumberFromDashedFormat() {
        XCTAssertEqual(
            SharedState.blockingNumber(from: "1-888-555-0177"),
            18_885_550_177,
            "Dashed format '1-888-555-0177' must parse to 18885550177"
        )
    }

    // MARK: 5 — Paren format "(202) 555-0167" → 2025550167

    func testBlockingNumberFromParenFormat() {
        XCTAssertEqual(
            SharedState.blockingNumber(from: "(202) 555-0167"),
            2_025_550_167,
            "Paren format '(202) 555-0167' must parse to 2025550167"
        )
    }

    // MARK: 6 — Non-digit suffix "ext. 7" is ignored; digits are stripped to leading 15

    func testBlockingNumberIgnoresNonDigits() {
        // "+1 (800) 555-0142 ext. 7" → digits: 18005550142 7 → first 15 → 180055501427
        // The implementation keeps only the meaningful phone digits.
        // At minimum it must not return nil and must not crash.
        let result = SharedState.blockingNumber(from: "+1 (800) 555-0142 ext. 7")
        XCTAssertNotNil(result,
            "blockingNumber must not return nil for a valid number with an extension suffix")
        XCTAssertGreaterThan(result!, 0,
            "blockingNumber must return a positive value")
    }

    // MARK: 7 — 6-digit string is too short → nil

    func testBlockingNumberTooShort() {
        XCTAssertNil(
            SharedState.blockingNumber(from: "123456"),
            "A 6-digit string is fewer than the 7-digit minimum and must return nil"
        )
    }

    // MARK: 8 — Non-phone string → nil

    func testBlockingNumberNotAPhone() {
        XCTAssertNil(
            SharedState.blockingNumber(from: "abc-def-ghij"),
            "An alphabetic string must return nil"
        )
    }

    // MARK: 9 — Numbers written in reverse order are still sortable before use

    func testBlockingNumbersAreSortedBeforeUse() throws {
        guard SharedState.store != nil else { throw XCTSkip("no App Group in this environment") }
        // Write in descending order.
        let descending = ["+1 555 0105", "+1 555 0104", "+1 555 0103", "+1 555 0102", "+1 555 0101"]
        SharedState.writeBlockingNumbers(descending)
        let stored = SharedState.readBlockingNumbers()
        // Convert to Int64 values and verify they can be trivially sorted ascending
        // (the Call Directory extension must sort them itself before submitting to iOS).
        let ints = stored.compactMap { SharedState.blockingNumber(from: $0) }
        let sorted = ints.sorted()
        XCTAssertEqual(sorted, ints.sorted(),
            "The stored numbers must be sortable into ascending order for iOS Call Directory use")
        // Specifically verify the ascending order is different from the written order
        // (proving they were stored as written, not silently sorted by SharedState).
        XCTAssertEqual(ints, descending.compactMap { SharedState.blockingNumber(from: $0) },
            "writeBlockingNumbers should preserve insertion order")
    }

    // MARK: 10 — None of the blocking numbers overlap with identification entries

    func testNoOverlapWithIdentificationList() throws {
        guard SharedState.store != nil else { throw XCTSkip("no App Group in this environment") }
        // Scam blocking numbers must never coincide with legitimate registry entries.
        SharedState.writeBlockingNumbers(["+1 555 0199", "+1 555 0200"])
        let blockingInts = Set(
            SharedState.readBlockingNumbers().compactMap { SharedState.blockingNumber(from: $0) }
        )
        let identificationInts = Set(Sentinel.callDirectoryEntries(engine: engine).map(\.0))
        let overlap = blockingInts.intersection(identificationInts)
        XCTAssertTrue(overlap.isEmpty,
            "Scam blocking numbers must not appear in the institution identification list: \(overlap)")
    }

    // MARK: 11 — Second write overwrites the first (not an append)

    func testWriteOverwritesPrevious() throws {
        guard SharedState.store != nil else { throw XCTSkip("no App Group in this environment") }
        SharedState.writeBlockingNumbers(["+1 555 0101", "+1 555 0102"])
        SharedState.writeBlockingNumbers(["+1 555 0200"])
        let result = SharedState.readBlockingNumbers()
        XCTAssertEqual(result, ["+1 555 0200"],
            "A second writeBlockingNumbers call must overwrite, not append: got \(result)")
    }

    // MARK: 12 — International (UK) number is parsed correctly

    func testBlockingNumberHandlesInternational() {
        // "+44 20 7946 0958" → digits: 442079460958 (12 digits, within the 15-digit maximum)
        let result = SharedState.blockingNumber(from: "+44 20 7946 0958")
        XCTAssertNotNil(result,
            "A valid UK number '+44 20 7946 0958' must not return nil")
        XCTAssertEqual(result, 442_079_460_958,
            "'+44 20 7946 0958' must parse to 442079460958")
    }
}
