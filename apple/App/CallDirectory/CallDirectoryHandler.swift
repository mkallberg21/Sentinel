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
        for (number, label) in Sentinel.callDirectoryEntries(engine: Directory.engine) {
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
