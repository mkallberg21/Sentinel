import SafariServices
import SentinelKit

/// Answers the Link Guard extension in Safari: each page address the extension sends is
/// checked on the phone with the engine, and only the verdict goes back.
final class SafariWebExtensionHandler: NSObject, NSExtensionRequestHandling {
    static let engine: SentinelEngine? = try? SentinelEngine.sample(modeName: "balanced", now: Sentinel.now())

    func beginRequest(with context: NSExtensionContext) {
        let item = context.inputItems.first as? NSExtensionItem
        let message = item?.userInfo?[SFExtensionMessageKey] as? [String: Any] ?? [:]
        var reply: [String: Any]
        if message["type"] as? String == "check-link", let url = message["url"] as? String {
            reply = Sentinel.linkVerdict(engine: Self.engine, url: url)
        } else {
            reply = ["error": "unknown request"]
        }
        reply["id"] = message["id"] ?? 0
        let response = NSExtensionItem()
        response.userInfo = [SFExtensionMessageKey: reply]
        context.completeRequest(returningItems: [response], completionHandler: nil)
    }
}
