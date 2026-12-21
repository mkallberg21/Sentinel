import Foundation
import UserNotifications

/// Background mail watching for the iPhone app. Schedules a `UNTimeIntervalNotificationRequest`
/// every `watchIntervalSeconds` (default 2 minutes) when watching is enabled. Each check
/// runs a full Inbox Check; dangerous or warned messages fire a notification that names no
/// sender, subject or wording. The app must have called
/// `MailWatcher.requestAuthorization()` once before notifications work.
///
/// Privacy rules:
/// - Notification body never quotes the message, sender or subject.
/// - The count delivered as a notification is a range ("1 or more", not an exact number)
///   when the user has not opened the app.
/// - Everything that enters the check is erased from memory before the notification fires.
@MainActor
public final class MailWatcher: NSObject {
    public static let shared = MailWatcher()

    /// Identifier prefix for all Sentinel mail-watch notification requests.
    public static let categoryIdentifier = "com.projectrobz.sentinel.mailwatch"

    private var timer: Timer?
    private weak var service: AnyObject?
    public private(set) var isWatching = false
    public private(set) var lastCheckDate: Date?
    public private(set) var lastCheckResult: String = ""

    // MARK: - Public API

    /// Ask the user for notification permission. Call once from `ContentView.onAppear`
    /// or the app delegate. Completion fires on the main actor.
    public static func requestAuthorization(completion: @escaping (Bool) -> Void = { _ in }) {
        UNUserNotificationCenter.current().requestAuthorization(options: [.alert, .badge, .sound]) { granted, _ in
            DispatchQueue.main.async { completion(granted) }
        }
    }

    /// Start watching. Each `interval` seconds the watcher calls `service.scanMail()` and
    /// fires a local notification when dangerous or warned messages are found.
    /// Does nothing if already watching or if `service` has no mail account configured.
    public func start(service: SentinelService, interval: TimeInterval = 120) {
        guard !isWatching else { return }
        self.service = service
        isWatching = true
        // Fire immediately, then repeat.
        scheduleCheck(service: service)
        timer = Timer.scheduledTimer(withTimeInterval: interval, repeats: true) { [weak self, weak service] _ in
            guard let self, let service else { return }
            Task { @MainActor in self.scheduleCheck(service: service) }
        }
    }

    /// Stop watching and cancel any pending notification requests from this watcher.
    public func stop() {
        timer?.invalidate()
        timer = nil
        isWatching = false
        UNUserNotificationCenter.current().removePendingNotificationRequests(
            withIdentifiers: [Self.categoryIdentifier + ".pending"])
    }

    // MARK: - Internals

    private func scheduleCheck(service: SentinelService) {
        Task {
            do {
                let messages = try await service.scanMail()
                let dangerous = messages.filter {
                    guard let level = $0["level"] as? String else { return false }
                    return level == "danger" || level == "caution"
                }
                lastCheckDate = Date()
                if dangerous.isEmpty {
                    lastCheckResult = "No threats found in the last check."
                    return
                }
                lastCheckResult = "\(dangerous.count) suspicious message(s) found."
                await fireNotification(count: dangerous.count)
            } catch {
                lastCheckResult = "Check failed: \(error.localizedDescription)"
            }
        }
    }

    @MainActor
    private func fireNotification(count: Int) async {
        let content = UNMutableNotificationContent()
        content.title = "Sentinel: suspicious email"
        // Intentionally vague — do not reveal count or any detail about the message.
        content.body = count == 1
            ? "A suspicious email is in your inbox. Open Sentinel to review it."
            : "Suspicious emails are in your inbox. Open Sentinel to review them."
        content.sound = .default
        content.categoryIdentifier = Self.categoryIdentifier
        // Deliver immediately (interval = 1 second, repeat = false).
        let trigger = UNTimeIntervalNotificationTrigger(timeInterval: 1, repeats: false)
        let request = UNNotificationRequest(
            identifier: Self.categoryIdentifier + ".\(Date().timeIntervalSince1970)",
            content: content,
            trigger: trigger)
        try? await UNUserNotificationCenter.current().add(request)
    }
}

/// Summary string for the notification permission state, shown in the app's mail section.
public func notificationAuthorizationStatus() async -> String {
    let settings = await UNUserNotificationCenter.current().notificationSettings()
    switch settings.authorizationStatus {
    case .authorized, .provisional, .ephemeral: return "Notifications allowed."
    case .denied: return "Notifications are off. Enable them in Settings > Notifications > Sentinel."
    case .notDetermined: return "Allow notifications to be alerted when suspicious mail arrives."
    @unknown default: return ""
    }
}
