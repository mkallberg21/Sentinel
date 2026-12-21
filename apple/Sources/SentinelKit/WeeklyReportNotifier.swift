import Foundation
import UserNotifications

/// Schedules a weekly local notification to remind the user to check their weekly report.
/// The notification fires on Sunday evenings; the user can dismiss or disable it.
/// No check counts or content is in the notification — it is purely a prompt to open the app.
public enum WeeklyReportNotifier {

    static let identifier = "com.projectrobz.sentinel.weekly-report"

    /// Schedule the weekly reminder. Safe to call multiple times — only one pending
    /// notification with this identifier exists at a time.
    public static func scheduleIfNeeded() {
        UNUserNotificationCenter.current().getPendingNotificationRequests { requests in
            if requests.contains(where: { $0.identifier == identifier }) { return }
            schedule()
        }
    }

    /// Schedule the notification for the next Sunday at 19:00 local time.
    public static func schedule() {
        let content = UNMutableNotificationContent()
        content.title = "Your Sentinel weekly report is ready"
        content.body = "See what Sentinel caught this week. Everything is counted on your phone — nothing was sent."
        content.sound = .default
        content.categoryIdentifier = MailWatcher.categoryIdentifier

        var components = DateComponents()
        components.weekday = 1 // Sunday
        components.hour = 19
        components.minute = 0

        let trigger = UNCalendarNotificationTrigger(dateMatching: components, repeats: true)
        let request = UNNotificationRequest(identifier: identifier, content: content, trigger: trigger)
        UNUserNotificationCenter.current().add(request) { _ in }
    }

    /// Cancel the weekly reminder.
    public static func cancel() {
        UNUserNotificationCenter.current().removePendingNotificationRequests(withIdentifiers: [identifier])
    }
}
