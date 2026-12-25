import XCTest
@testable import SentinelKit

/// Account security check (change order 4): answers in an isolated defaults suite drive the
/// shared report; nothing else is stored.
final class AccountCheckTests: XCTestCase {
    private var suite: UserDefaults!
    private let name = "sentinel-account-check-tests"

    override func setUp() {
        suite = UserDefaults(suiteName: name)
        suite.removePersistentDomain(forName: name)
    }

    override func tearDown() { suite.removePersistentDomain(forName: name) }

    func testNoAnswersListsEveryQuestion() throws {
        let r = try AccountCheck(defaults: suite).report()
        XCTAssertEqual(r["total"] as? Int, r["unanswered"] as? Int)
        XCTAssertTrue((r["summary"] as? String ?? "").contains("Nothing is read from your accounts"))
    }

    func testAnswersPersistAndHighGapsComeFirst() throws {
        let c = AccountCheck(defaults: suite)
        c.answer("bank-alerts", "no")
        c.answer("email-two-step", "not-sure")
        c.answer("bank-two-step", "yes")
        let again = AccountCheck(defaults: suite)
        XCTAssertEqual(again.answers()["bank-two-step"], "yes")
        let r = try again.report()
        let lines = r["lines"] as! [[String: Any]]
        XCTAssertEqual(lines[0]["id"] as? String, "email-two-step")
        XCTAssertEqual(r["urgent"] as? Int, 1)
        XCTAssertEqual(r["done"] as? Int, 1)
    }

    func testUnknownIdIsRefusedAndClearForgets() throws {
        let c = AccountCheck(defaults: suite)
        c.answer("not-a-question", "yes")
        XCTAssertThrowsError(try c.report())
        c.clear()
        XCTAssertTrue(c.answers().isEmpty)
        XCTAssertNoThrow(try c.report())
    }
}
