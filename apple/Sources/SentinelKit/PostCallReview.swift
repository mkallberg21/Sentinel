import Foundation

/// Change order 9 on iPhone: a review the member taps through after a call has ended. No
/// audio, no transcript, nothing during the call; the three answers join the scam chain.
public enum PostCallReview {
    /// Hidden in the app until legal review (docs/CHANGE-ORDERS.md).
    public static let released = false

    public static func review(engine: SentinelEngine, number: String, money: Bool, code: Bool, secret: Bool) throws -> [String: Any] {
        let answers = "{\"money\":\(money),\"code\":\(code),\"secret\":\(secret)}"
        let r = try engine.postCallReview(number: number, answersJson: answers, now: Sentinel.now())
        return try JSONSerialization.jsonObject(with: Data(r.utf8)) as! [String: Any]
    }
}
