import XCTest
@testable import SentinelKit

final class PostCallReviewTests: XCTestCase {
    func testAnswersGiveAdviceAndTheRealNumber() throws {
        let e = try SentinelEngine.sample(modeName: "balanced", now: Sentinel.now())
        let r = try PostCallReview.review(engine: e, number: "+1 800 555 0142", money: false, code: true, secret: true)
        XCTAssertEqual(r["concern"] as? Bool, true)
        XCTAssertEqual(r["asked"] as? [String], ["code", "secret"])
        XCTAssertEqual((r["safe_route"] as? [String: Any])?["phone"] as? String, "+1 800 555 0142")
        let calm = try PostCallReview.review(engine: e, number: "+1 202 555 0188", money: false, code: false, secret: false)
        XCTAssertEqual(calm["concern"] as? Bool, false)
    }
}
