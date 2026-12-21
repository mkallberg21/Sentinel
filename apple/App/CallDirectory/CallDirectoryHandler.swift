import CallKit
import SentinelKit

/// iOS reads caller labels and blocking decisions from this extension ahead of time;
/// it gets no information about individual calls.
///
/// Two lists are maintained:
/// 1. **Blocking**: numbers confirmed as scam sources by the threshold-intel system
///    (`SharedState.readBlockingNumbers()`). These calls are silently blocked.
/// 2. **Identification**: numbers from the signed institution registry, labelled
///    "Name? Check in Sentinel" (never "verified", because a displayed number can
///    be spoofed). Requires the numbers to be in ascending order.
final class CallDirectoryHandler: CXCallDirectoryProvider {
    override func beginRequest(with context: CXCallDirectoryExtensionContext) {
        context.delegate = self

        // Blocking must come before identification (iOS requirement).
        addBlockingEntries(context)
        addIdentificationEntries(context)
        context.completeRequest()
    }

    // MARK: - Blocking

    private func addBlockingEntries(_ context: CXCallDirectoryExtensionContext) {
        guard context.isIncremental == false else {
            // Incremental: remove stale blocking entries before re-adding.
            context.removeAllBlockingEntries()
            context.removeAllIdentificationEntries()
            addBlockingEntriesInternal(context)
            return
        }
        addBlockingEntriesInternal(context)
    }

    private func addBlockingEntriesInternal(_ context: CXCallDirectoryExtensionContext) {
        let numbers = SharedState.readBlockingNumbers()
            .compactMap { SharedState.blockingNumber(from: $0) }
            .sorted()
        for n in numbers {
            context.addBlockingEntry(withNextSequentialPhoneNumber: n)
        }
    }

    // MARK: - Identification

    private func addIdentificationEntries(_ context: CXCallDirectoryExtensionContext) {
        if context.isIncremental { context.removeAllIdentificationEntries() }
        var entries = Sentinel.callDirectoryEntries(engine: Directory.engine)
        // Milestone 1 device test: proves this extension can read the App Group container.
        if let w = SharedState.readProbe() {
            entries.append((SharedState.probeNumber, "Sentinel probe \(w)"))
        }
        entries.sort { $0.0 < $1.0 }
        for (number, label) in entries {
            context.addIdentificationEntry(withNextSequentialPhoneNumber: number, label: label)
        }
    }
}

extension CallDirectoryHandler: CXCallDirectoryExtensionContextDelegate {
    func requestFailed(for extensionContext: CXCallDirectoryExtensionContext, withError error: Error) {}
}

enum Directory {
    static let engine: SentinelEngine? = try? SentinelEngine.sample(modeName: "balanced", now: Sentinel.now())
}
