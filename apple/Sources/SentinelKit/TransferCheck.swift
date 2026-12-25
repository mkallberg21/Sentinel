import Foundation
#if os(iOS)
import CallKit
import UIKit
#endif

/// Change order 13: the question an institution's own app asks before it sends money.
/// The answer is a yes or no and signal names from a fixed list (`payee-flagged`,
/// `call-in-progress`, `remote-control-active`), and nothing else: no message, number,
/// name or time. On iPhone "remote control" means the screen is being shared or recorded
/// during a call, the iPhone form of the remote-access scam; "call in progress" comes
/// from CallKit as a yes or no.
public enum TransferCheck {
    /// `deviceSnapshot` is a device safety snapshot (see `DeviceSafety.snapshot`); pass ""
    /// to check the payee only.
    public static func ask(engine: SentinelEngine, payee: String, deviceSnapshot: String) throws -> [String: Any] {
        let r = try engine.transferCheck(payee: payee, deviceSnapshotJson: deviceSnapshot, now: Sentinel.now())
        return try JSONSerialization.jsonObject(with: Data(r.utf8)) as! [String: Any]
    }

    #if os(iOS)
    private static let calls = CXCallObserver()

    /// Ask with this iPhone's call and screen-sharing state. Call on the main thread.
    @MainActor
    public static func ask(engine: SentinelEngine, payee: String) throws -> [String: Any] {
        let inCall = calls.calls.contains { !$0.hasEnded }
        let snap = DeviceSafety.snapshot(screenLock: nil, jailbroken: nil, screenShared: UIScreen.main.isCaptured, callActive: inCall)
        return try ask(engine: engine, payee: payee, deviceSnapshot: snap)
    }
    #endif
}
