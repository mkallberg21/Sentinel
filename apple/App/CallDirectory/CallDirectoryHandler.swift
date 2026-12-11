import CallKit
import SentinelKit

/// iOS reads caller labels from this extension ahead of time; it gets no information
/// about individual calls. It labels the numbers registry institutions publish, so a
/// call showing one of them reads "Harbor Financial? Check in Sentinel". The label
/// never says "verified", because a displayed number can be spoofed.
final class CallDirectoryHandler: CXCallDirectoryProvider {
    override func beginRequest(with context: CXCallDirectoryExtensionContext) {
        context.delegate = self
        if context.isIncremental { context.removeAllIdentificationEntries() }
        var entries = Sentinel.callDirectoryEntries(engine: Directory.engine)
        // milestone 1 device test: proves this extension can read the App Group container
        if let w = SharedState.readProbe() { entries.append((SharedState.probeNumber, "Sentinel probe \(w)")) }
        entries.sort { $0.0 < $1.0 }
        for (number, label) in entries {
            context.addIdentificationEntry(withNextSequentialPhoneNumber: number, label: label)
        }
        context.completeRequest()
    }
}

extension CallDirectoryHandler: CXCallDirectoryExtensionContextDelegate {
    func requestFailed(for extensionContext: CXCallDirectoryExtensionContext, withError error: Error) {}
}

enum Directory {
    static let engine: SentinelEngine? = try? SentinelEngine.sample(modeName: "balanced", now: Sentinel.now())
}
