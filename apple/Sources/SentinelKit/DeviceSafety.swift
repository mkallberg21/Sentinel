import Foundation
import LocalAuthentication
#if os(iOS)
import CallKit
import UIKit
#endif

/// Device safety on iPhone. An iPhone app cannot see other apps or processes, so the scan
/// uses what iOS does expose: whether the screen is being recorded, mirrored or shared,
/// whether a call is in progress, whether a passcode is set, and signs of a jailbreak.
/// Screen sharing during a call is the iPhone form of the remote-access scam.
/// Facts only; nothing leaves the phone. Rules are shared with Android and desktop
/// (`sentinel-shield`).
public enum DeviceSafety {
    /// Snapshot JSON for the shared scanner. `nil` means "could not check" and is reported so.
    public static func snapshot(screenLock: Bool?, jailbroken: Bool?, screenShared: Bool?, callActive: Bool?) -> String {
        var o: [String: Any] = ["platform": "ios"]
        if let screenLock { o["screen_lock"] = screenLock }
        if let jailbroken { o["rooted"] = jailbroken }
        if let screenShared { o["screen_shared"] = screenShared }
        if let callActive { o["call_active"] = callActive }
        let d = try! JSONSerialization.data(withJSONObject: o)
        return String(decoding: d, as: UTF8.self)
    }

    /// The report for a snapshot (level, score, scam_in_progress, findings, not_checked).
    /// With an engine, remote-access tools added by its verified registry release count too.
    public static func report(_ snapshot: String, engine: SentinelEngine? = nil) throws -> [String: Any] {
        let r = try engine.map { try $0.shieldScan(snapshotJson: snapshot) } ?? shieldScan(snapshotJson: snapshot)
        return try JSONSerialization.jsonObject(with: Data(r.utf8)) as! [String: Any]
    }

    /// A passcode, Face ID or Touch ID protects the device.
    public static func passcodeSet() -> Bool {
        LAContext().canEvaluatePolicy(.deviceOwnerAuthentication, error: nil)
    }

    #if os(iOS)
    /// Common jailbreak signs: package managers and shells that a stock iPhone does not have,
    /// and the ability to write outside the app's sandbox.
    public static func jailbroken() -> Bool {
        #if targetEnvironment(simulator)
        return false
        #else
        let paths = ["/Applications/Cydia.app", "/Applications/Sileo.app", "/var/jb", "/bin/bash", "/usr/sbin/sshd", "/etc/apt"]
        if paths.contains(where: { FileManager.default.fileExists(atPath: $0) }) { return true }
        let probe = "/private/sentinel-jb-probe"
        if (try? "x".write(toFile: probe, atomically: true, encoding: .utf8)) != nil {
            try? FileManager.default.removeItem(atPath: probe)
            return true
        }
        return false
        #endif
    }

    private static let calls = CXCallObserver()

    /// Collect this iPhone's facts and scan. Call on the main thread (screen capture state).
    @MainActor
    public static func scan(engine: SentinelEngine? = nil) throws -> [String: Any] {
        let inCall = calls.calls.contains { !$0.hasEnded }
        let s = snapshot(screenLock: passcodeSet(), jailbroken: jailbroken(), screenShared: UIScreen.main.isCaptured, callActive: inCall)
        return try report(s, engine: engine)
    }
    #endif

    /// Change order 3: hidden in the app until a licensed breach data source serves the route.
    public static let exposureCheckReleased = false

    /// Has this email address or phone number been in a data breach? Only 6 of 64 hash
    /// characters go to the Sentinel service; the match is made here.
    public static func emailOrPhoneCheck(_ value: String, service: SentinelService) async throws -> String {
        let kind = value.contains("@") ? "email" : "phone"
        let prefix = try exposurePrefix(kind: kind, value: value)
        let (code, range) = try await service.call("GET", "/v1/exposure/range/\(prefix)")
        guard code == 200 else { return "Could not check: the service answered \(code)." }
        let v = try JSONSerialization.jsonObject(with: Data(exposureCheck(kind: kind, value: value, range: range).utf8)) as! [String: Any]
        return v["verdict"] as? String ?? ""
    }

    /// Has this password been in a data breach? Only five hash characters go to the Sentinel
    /// service (and through the privacy relay when one is set); the match is made here.
    public static func passwordCheck(_ password: String, service: SentinelService) async throws -> String {
        let prefix = breachPrefix(password: password)
        let (code, range) = try await service.call("GET", "/v1/breach/range/\(prefix)")
        guard code == 200 else { return "Could not check: the service answered \(code)." }
        let v = try JSONSerialization.jsonObject(with: Data(breachCheck(password: password, range: range).utf8)) as! [String: Any]
        return v["verdict"] as? String ?? ""
    }
}
