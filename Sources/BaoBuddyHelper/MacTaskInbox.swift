#if os(macOS)
import BaoBuddyCore
import Foundation
import Observation
import UserNotifications

/// The menu process serializes all decisions. The journal contains no token, signing material or CA.
@MainActor @Observable
final class MacTaskInbox {
    private struct Entry: Codable {
        var task: AgentTask
        let owner: UUID
        var touched: Date
    }
    private var entries: [Entry] = []
    private(set) var problem: String?
    private var writable = true
    private let base: URL
    private var journal: URL { base.appendingPathComponent("agent-tasks.json") }
    private let resolve: (String) throws -> BaoProfile
    private let signer: @Sendable (BaoProfile) -> any BiometricSigner
    private let makeSlot: @Sendable (UUID, BaoProfile) -> any AgentGrantStore
    private let endStored: (UUID, BaoProfile) async -> AgentAccessEnd
    private let notify: Bool
    @ObservationIgnored private var service: ReceiverStoreServer?
    @ObservationIgnored private var monitor: Task<Void, Never>?
    @ObservationIgnored var changed: ((Bool) -> Void)?

    var open: [AgentTask] { entries.map(\.task).filter(\.state.isOpen) }
    var history: [AgentTask] { entries.map(\.task) }
    var pending: [AgentTask] { open.filter { $0.state == .waiting }.reversed() }
    var outstanding: [AgentTask] { open.filter { $0.state != .waiting } }
    var hasIssue: Bool { problem != nil || open.contains { $0.state.needsAttention } }

    init(base: URL = ReceiverPaths.defaultBase, notify: Bool = true,
         resolve: @escaping (String) throws -> BaoProfile = { try BaoBuddyHelperCLI.loadActiveProfile(exactID: $0) },
         signer: @escaping @Sendable (BaoProfile) -> any BiometricSigner = { BaoBuddyHelperCLI.keyStore(for: $0) },
         makeSlot: @escaping @Sendable (UUID, BaoProfile) -> any AgentGrantStore = { AgentGrantSlot.store($0, profile: $1) },
         endStored: @escaping (UUID, BaoProfile) async -> AgentAccessEnd = { id, profile in
             await OpenBaoAgentAccess.endStored(profile: profile, slot: AgentGrantSlot.store(id, profile: profile))
         }) {
        self.base = base
        self.resolve = resolve
        self.notify = notify
        self.endStored = endStored
        self.signer = signer
        self.makeSlot = makeSlot
    }

    func start() {
        guard service == nil else { return }
        let server = ReceiverStoreServer(socketPath: MacTaskMessage.path(base: base), respond: { [weak self] data in
            guard let message = try? JSONDecoder().decode(MacTaskMessage.self, from: data) else { return Data() }
            return DispatchQueue.main.sync {
                guard let task = self?.receive(message) else { return Data() }
                return (try? JSONEncoder().encode(task)) ?? Data()
            }
        }, maxMessageBytes: 32 * 1024)
        do {
            try ReceiverFiles.ensurePrivateDirectory(base)
            guard case .listening = try server.start() else {
                problem = "Another BaoBuddy process is handling requests."
                return
            }
            service = server
            if FileManager.default.fileExists(atPath: journal.path) {
                let saved = try JSONDecoder().decode([Entry].self, from: Data(contentsOf: journal))
                guard Set(saved.map(\.task.id)).count == saved.count else { throw AgentTaskError.mismatch }
                entries = saved
            }
        } catch {
            writable = false
            problem = "Cannot read the task journal or start the local request service. Existing records have been preserved."
            changed?(false)
            return
        }
        // No decision or interrupted issuance is resumed silently after a restart.
        for task in open {
            switch task.state {
            case .waiting: transition(task.id, .cancelled)
            case .issuing, .ending, .active:
                transition(task.id, .unconfirmed)
                end(task.id)
            default: break
            }
        }
        changed?(false)
        monitor = Task { [weak self] in
            while !Task.isCancelled {
                do { try await Task.sleep(for: .seconds(1)) } catch { return }
                self?.sweep()
            }
        }
    }

    func stop() {
        monitor?.cancel()
        service?.stop()
        service = nil
    }

    func profile(_ task: AgentTask) throws -> BaoProfile {
        let profile = try resolve(task.profileID)
        guard profile.id == task.profileID, profile.openbao.issuerBindingKey == task.issuer else { throw AgentTaskError.mismatch }
        return profile
    }

    func task(_ id: UUID) -> AgentTask? { entries.first { $0.task.id == id }?.task }

    private func persist() throws {
        guard writable else { throw AgentTaskError.unavailable }
        try ReceiverFiles.ensurePrivateDirectory(base)
        try AtomicFile.write(JSONEncoder().encode(entries), to: journal, mode: 0o600)
    }

    func receive(_ message: MacTaskMessage, now: Date = Date()) -> AgentTask? {
        let id = message.id
        if message.operation == .submit {
            guard writable, let incoming = message.task, id == incoming.id, task(id) == nil,
                  incoming.state == .waiting, incoming.expires == nil,
                  abs(incoming.created.timeIntervalSince(now)) < 15, open.count < 24,
                  let profile = try? profile(incoming),
                  let validated = try? incoming.validated(profile: profile) else { return nil }
            let task = AgentTask(request: validated, now: now, reportedClient: incoming.reportedClient)
            entries.insert(Entry(task: task, owner: message.owner, touched: now), at: 0)
            entries = entries.enumerated().filter { $0.offset < 120 || $0.element.task.state.isOpen }.map(\.element)
            do { try persist() } catch {
                entries.removeFirst()
                problem = "Could not save this request. Approval is unavailable."
                changed?(false)
                return nil
            }
            changed?(true)
            if notify { Self.notice(task.elevated ? "Elevated access requested" : "Access requested", id: id) }
            return task
        }
        guard let index = entries.firstIndex(where: { $0.task.id == id && $0.owner == message.owner }) else { return nil }
        entries[index].touched = now
        if message.operation == .end { end(id) }
        return task(id)
    }

    func sweep(now: Date = Date()) {
        for item in entries where item.task.state.isOpen {
            let task = item.task
            if task.state == .waiting && task.reviewDeadline <= now {
                transition(task.id, .timedOut)
            } else if [.waiting, .issuing, .active].contains(task.state) &&
                        (now.timeIntervalSince(item.touched) > 35 || (task.expires ?? .distantFuture) <= now ||
                         (task.state == .issuing && task.reviewDeadline <= now)) {
                end(task.id)
            }
        }
    }

    @discardableResult
    private func transition(_ id: UUID, _ state: AgentTask.State, expiry: Date? = nil) -> Bool {
        guard let index = entries.firstIndex(where: { $0.task.id == id }) else { return false }
        entries[index].task.state = state
        if let expiry { entries[index].task.expires = expiry }
        var saved = true
        do { try persist() } catch {
            problem = "Could not update task history. Verify access with the server."
            saved = false
        }
        if notify {
            if state == .active, let expiry {
                GrantExpiryNotifier.scheduleWarning(identifier: id.uuidString, serverName: "BaoBuddy",
                                                    targetName: "this Mac", ttlSeconds: Int(expiry.timeIntervalSinceNow))
            } else if !state.isOpen {
                GrantExpiryNotifier.cancel(identifier: id.uuidString)
            }
            if state.needsAttention { Self.notice("Check task revocation", id: id) }
            if state == .revoked || state == .inactive { Self.notice("Task access ended", id: id) }
        }
        changed?(false)
        return saved
    }

    private static func notice(_ title: String, id: UUID) {
        guard Bundle.main.bundlePath.hasSuffix(".app"), !UserDefaults.standard.bool(forKey: "muteTaskNotices") else { return }
        let center = UNUserNotificationCenter.current()
        center.requestAuthorization(options: [.alert, .sound]) { allowed, _ in
            guard allowed else { return }
            let content = UNMutableNotificationContent()
            content.title = title
            content.body = "Open BaoBuddy in the menu bar to review this task."
            content.sound = .default
            UNUserNotificationCenter.current().add(UNNotificationRequest(identifier: "task.\(id)", content: content, trigger: nil))
        }
    }

    func clearHistory() {
        let old = entries
        entries.removeAll { !$0.task.state.isOpen }
        do { try persist() } catch {
            entries = old
            problem = "Could not clear task history."
        }
    }

    func deny(_ id: UUID) {
        guard task(id)?.state == .waiting else { return }
        transition(id, .denied)
    }

    func approve(_ id: UUID) async {
        guard let task = task(id), task.state == .waiting, task.reviewDeadline > Date(),
              !open.contains(where: { $0.state == .issuing }) else { return }
        guard let profile = try? profile(task), let request = try? task.validated(profile: profile),
              transition(id, .issuing) else { transition(id, .failed); return }
        let access = OpenBaoAgentAccess(review: { _ in .proceed },
                                        signer: signer,
                                        makeStore: makeSlot,
                                        record: { [notify] in if notify { GrantActivityStore().record($0) } })
        let result = await access.requestAccess(request)
        switch result {
        case .ready(let expiry):
            await access.finishReview(delivered: true)
            finish(id, expiry: expiry)
        case .denied: transition(id, .denied)
        case .timedOut: transition(id, .timedOut)
        case .cleanupPending: transition(id, .unconfirmed)
        case .failed: transition(id, .failed)
        }
    }

    private func finish(_ id: UUID, expiry: Date) {
        guard let task = task(id) else { return }
        if task.state == .issuing, task.reviewDeadline > Date(), expiry > Date(),
           let profile = try? profile(task), (try? task.validated(profile: profile)) != nil,
           transition(id, .active, expiry: expiry) { return }
        // Cancellation, edited profile, failed journal commit or a late biometric reply.
        transition(id, .unconfirmed)
        end(id)
    }

    func end(_ id: UUID) {
        guard let task = task(id), task.state.isOpen, task.state != .ending else { return }
        if task.state == .waiting { transition(id, .cancelled); return }
        transition(id, .ending)
        if task.state == .issuing { return } // finish() will discard and revoke the late result.
        Task { [weak self] in await self?.completeEnd(task) }
    }

    private func completeEnd(_ task: AgentTask) async {
        guard let profile = try? profile(task) else { transition(task.id, .unconfirmed); return }
        if task.state == .cleanupPending {
            // The issuer already confirmed revocation. A successful read also runs the
            // Keychain transaction recovery, which can finish an interrupted deletion.
            do {
                if try makeSlot(task.id, profile).readGrant() == nil {
                    transition(task.id, .revoked)
                    return
                }
            } catch {
                transition(task.id, .cleanupPending)
                return
            }
        }
        let result = await endStored(task.id, profile)
        switch result {
        case .inactive: transition(task.id, .inactive)
        case .revoked:
            transition(task.id, .revoked)
            if notify {
                GrantActivityStore().record(.init(action: .revoked, serverName: profile.displayName,
                    namespace: profile.openbao.namespace, targetName: "Mac agent \(task.id)", via: "mcp"))
            }
        case .cleanupPending: transition(task.id, .cleanupPending)
        default: transition(task.id, task.state == .cleanupPending ? .cleanupPending : .unconfirmed)
        }
    }

    /// Only reached after pinned SSH client authentication and explicit pairing for this issuer.
    func phone(_ command: AgentPhoneCommand, pairing: AgentPairing,
               stillAuthorized: @Sendable () -> Bool) async throws -> AgentPhoneReply {
        guard command.pairing == pairing.id, stillAuthorized() else { throw AgentTaskError.invalidPairing }
        let matching = open.filter { $0.profileID == pairing.profileID && $0.issuer == pairing.issuer }
        if command.operation == .list { return AgentPhoneReply(tasks: matching) }
        guard let task = matching.first(where: { $0.id == command.id }) else { throw AgentTaskError.tooLate }
        let profile = try profile(task)
        switch command.operation {
        case .list: throw AgentTaskError.mismatch
        case .deny:
            guard task.state == .waiting else { throw AgentTaskError.tooLate }
            deny(task.id)
        case .end:
            guard [.active, .cleanupPending, .unconfirmed].contains(task.state) else { throw AgentTaskError.tooLate }
            transition(task.id, .ending)
            await completeEnd(task)
        case .install:
            guard task.state == .waiting, task.reviewDeadline > Date(), let token = command.token,
                  token.utf8.count <= 4096, OpenBaoClient.isValidToken(token) else { throw AgentTaskError.tooLate }
            let lookup = try await OpenBaoClient(profile: profile).lookupSelf(token: token)
            try task.verify(lookup, profile: profile, destination: "remote")
            guard self.task(task.id)?.state == .waiting, task.reviewDeadline > Date(), stillAuthorized(),
                  try self.profile(task) == profile else { throw AgentTaskError.tooLate }
            let slot = makeSlot(task.id, profile)
            guard try slot.readGrant() == nil, transition(task.id, .issuing) else { throw AgentTaskError.mismatch }
            do {
                _ = try slot.replaceGrant(token, artifacts: [])
            } catch {
                transition(task.id, .failed)
                throw AgentTaskError.unavailable
            }
            finish(task.id, expiry: Date().addingTimeInterval(TimeInterval(lookup.ttlSeconds)))
            guard self.task(task.id)?.state == .active else { throw AgentTaskError.tooLate }
            guard notify else { return AgentPhoneReply(updated: self.task(task.id)) }
            GrantActivityStore().record(.init(action: .granted, serverName: profile.displayName,
                namespace: profile.openbao.namespace, targetName: "Mac agent \(task.id)", policies: task.policies,
                minutes: task.minutes, why: task.reason, elevated: task.elevated, via: "iphone"))
        }
        return AgentPhoneReply(updated: self.task(task.id))
    }
}
#endif
