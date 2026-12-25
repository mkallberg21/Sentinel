import XCTest
@testable import SentinelKit

/// Change order 13 on iPhone: the host app learns only a yes or no and fixed signal names.
final class TransferCheckTests: XCTestCase {
    func testPayeeFromAScamTextIsFlaggedAndNothingElseIsReturned() throws {
        let e = try SentinelEngine.sample(modeName: "balanced", now: Sentinel.now())
        var r = try TransferCheck.ask(engine: e, payee: "+1 202 555 0123", deviceSnapshot: "")
        XCTAssertEqual(r["caution"] as? Bool, false)
        let scam = #"{"channel":"sms","from":"+1 555 0199","body":"Harbor Financial: unusual sign-in. To release your account send the fee by Zelle to +1 202 555 0123 now"}"#
        _ = try e.receive(itemJson: scam, now: Sentinel.now())
        r = try TransferCheck.ask(engine: e, payee: "+1 202 555 0123", deviceSnapshot: "")
        XCTAssertEqual(r["caution"] as? Bool, true)
        XCTAssertEqual(r["signals"] as? [String], ["payee-flagged"])
        XCTAssertEqual(Set(r.keys), ["caution", "signals"])
    }

    func testScreenSharedDuringACallIsRemoteControl() throws {
        let e = try SentinelEngine.sample(modeName: "balanced", now: Sentinel.now())
        let snap = DeviceSafety.snapshot(screenLock: nil, jailbroken: nil, screenShared: true, callActive: true)
        let r = try TransferCheck.ask(engine: e, payee: "Alex", deviceSnapshot: snap)
        XCTAssertEqual(r["signals"] as? [String], ["call-in-progress", "remote-control-active"])
    }
}
