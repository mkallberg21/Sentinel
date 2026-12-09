import IdentityLookup
import SentinelKit

/// iOS hands texts from unknown senders to this extension before showing them. It runs
/// the engine offline (the extension has no network and no access to the app's data)
/// and files the text: junk for impersonation, transaction for proven senders.
final class MessageFilterExtension: ILMessageFilterExtension {}

extension MessageFilterExtension: ILMessageFilterQueryHandling {
    func handle(
        _ queryRequest: ILMessageFilterQueryRequest,
        context: ILMessageFilterExtensionContext,
        completion: @escaping (ILMessageFilterQueryResponse) -> Void
    ) {
        let response = ILMessageFilterQueryResponse()
        let category = Sentinel.filterCategory(
            engine: Filter.engine, sender: queryRequest.sender ?? "", body: queryRequest.messageBody ?? "")
        switch category {
        case .junk: response.action = .junk
        case .transaction: response.action = .transaction
        case .none: response.action = .none
        }
        completion(response)
    }
}

enum Filter {
    /// One engine per extension process, on the bundled registry.
    static let engine: SentinelEngine? = try? SentinelEngine.sample(modeName: "balanced", now: Sentinel.now())
}
