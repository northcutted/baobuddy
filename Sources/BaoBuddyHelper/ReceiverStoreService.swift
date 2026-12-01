#if os(macOS)
import BaoBuddyCore
import Foundation
import OSLog

private let receiverStoreLogger = Logger(subsystem: "com.northcutt.BaoBuddy.Helper", category: "receiver-store")

/// Runs the receiver store socket for the menu bar app. Requests arrive on background threads;
/// only the refresh of the menu bar state runs on the main actor.
@MainActor
final class ReceiverStoreService {
    private let server: ReceiverStoreServer

    init(state: MenuBarState, base: URL = ReceiverPaths.defaultBase) {
        let handler = ReceiverStoreHandler(
            profile: { id in
                BaoBuddyHelperCLI.effectiveProfiles().profiles.first { $0.id == id }
            },
            store: { MacKeychainGrantStore(profile: $0) },
            didChange: { event in
                Task { @MainActor in
                    await state.refreshAll(force: true)
                }
                if case let .stored(profile, token) = event {
                    Task.detached { await Self.recordArrival(profile: profile, token: token) }
                }
            }
        )
        server = ReceiverStoreServer(
            socketPath: ReceiverPaths.socketPath(base: base),
            handler: handler,
            log: { receiverStoreLogger.notice("\($0, privacy: .public)") }
        )
    }

    /// Starts listening. A failure is logged and leaves the rest of the app running.
    func start() {
        do {
            switch try server.start() {
            case .listening:
                receiverStoreLogger.notice("Receiver store is listening.")
            case .alreadyRunning:
                break
            }
        } catch {
            receiverStoreLogger.error("Receiver store didn't start: \(error.localizedDescription, privacy: .public)")
        }
    }

    func stop() {
        server.stop()
    }

    /// Adds the activity entry for a grant another device delivered, and tells the user.
    nonisolated private static func recordArrival(profile: BaoProfile, token: String) async {
        let info = try? await OpenBaoClient(profile: profile).lookupSavedGrant(token: token)
        let policies = info?.policies.filter { $0 != "default" } ?? []
        let hours = info.map { max(1, ($0.ttlSeconds + 3599) / 3600) } ?? 0
        GrantActivityStore().record(GrantActivityEntry(
            action: .granted,
            serverName: profile.displayName,
            namespace: profile.openbao.namespace,
            targetName: "This Mac",
            policies: policies,
            hours: hours,
            why: info?.why ?? "",
            via: "another-device"
        ))
        GrantArrivalNotifier.post(serverName: profile.displayName)
    }
}
#endif
