import BaoBuddyCore
import SwiftUI
import UserNotifications

@main
struct BaoBuddyApp: App {
    @State private var model: AppModel
    private let notifications: TaskNotifications

    init() {
        let model = AppModel()
        _model = State(initialValue: model)
        notifications = TaskNotifications { [weak model] in model?.selectedTab = 2 }
        UNUserNotificationCenter.current().delegate = notifications
    }

    var body: some Scene {
        WindowGroup {
            ContentView(model: model)
                .onOpenURL { url in
                    model.handleIncomingURL(url)
                }
        }
    }
}

/// Notification taps navigate only. A decision always requires a fresh review inside the app.
private final class TaskNotifications: NSObject, UNUserNotificationCenterDelegate {
    private let showRequests: @MainActor @Sendable () -> Void

    init(showRequests: @escaping @MainActor @Sendable () -> Void) {
        self.showRequests = showRequests
    }

    nonisolated func userNotificationCenter(_ center: UNUserNotificationCenter,
                                            willPresent notification: UNNotification) async -> UNNotificationPresentationOptions {
        notification.request.identifier.hasPrefix("task.") ? [.banner, .sound] : []
    }

    nonisolated func userNotificationCenter(_ center: UNUserNotificationCenter, didReceive response: UNNotificationResponse) async {
        if response.notification.request.identifier.hasPrefix("task.") && response.actionIdentifier == UNNotificationDefaultActionIdentifier {
            await showRequests()
        }
    }
}
