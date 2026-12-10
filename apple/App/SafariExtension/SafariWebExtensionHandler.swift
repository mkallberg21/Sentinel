import SafariServices
import SentinelKit

/// Answers the Link Guard extension in Safari: each page address the extension sends is
/// checked on the phone with the engine, and only the verdict goes back. Store pages
/// (Shop Check) are scored the same way.
final class SafariWebExtensionHandler: NSObject, NSExtensionRequestHandling {
    static let engine: SentinelEngine? = try? SentinelEngine.sample(modeName: "balanced", now: Sentinel.now())

    func beginRequest(with context: NSExtensionContext) {
        let item = context.inputItems.first as? NSExtensionItem
        let message = item?.userInfo?[SFExtensionMessageKey] as? [String: Any] ?? [:]
        var reply: [String: Any]
        switch message["type"] as? String {
        case "check-link":
            reply = (message["url"] as? String).map { Sentinel.linkOrShopVerdict(engine: Self.engine, url: $0) } ?? ["error": "missing url"]
        case "check-shop":
            // the page facts from the Shop Check content script, checked on the phone
            reply = Sentinel.shopVerdict(engine: Self.engine, page: message)
        case "report-shop":
            reply = ["error": "Open Sentinel and use Share to report this store"]
        default:
            reply = ["error": "unknown request"]
        }
        reply["id"] = message["id"] ?? 0
        let response = NSExtensionItem()
        response.userInfo = [SFExtensionMessageKey: reply]
        context.completeRequest(returningItems: [response], completionHandler: nil)
    }
}
