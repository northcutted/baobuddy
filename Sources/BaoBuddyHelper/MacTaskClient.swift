#if os(macOS)
import BaoBuddyCore
import Foundation

/// This socket carries task metadata only. The menu process owns the private approval UI.
struct MacTaskMessage: Codable, Sendable {
    enum Operation: String, Codable { case submit, status, end }
    let operation: Operation
    let owner: UUID
    let id: UUID
    var task: AgentTask?

    static func path(base: URL) -> String { base.appendingPathComponent("tasks.sock").path }
}

actor MacTaskClient: AgentAccessProvider {
    private let client: ReceiverStoreClient
    private let owner = UUID()
    private var reportedClient: String?
    private var issued: Set<UUID> = []
    private var finished: [UUID: AgentAccessEnd] = [:]
    private var unreported: UUID?
    private var heartbeat: Task<Void, Never>?

    init(base: URL = ReceiverPaths.defaultBase) {
        client = ReceiverStoreClient(socketPath: MacTaskMessage.path(base: base),
                                     launchApp: ReceiverStoreCommand.appLauncher(executable: RunningExecutable.realURL()))
    }

    private func send(_ op: MacTaskMessage.Operation, id: UUID, task: AgentTask? = nil) async throws -> AgentTask {
        let body = try JSONEncoder().encode(MacTaskMessage(operation: op, owner: owner, id: id, task: task))
        let client = client
        return try await withCheckedThrowingContinuation { continuation in
            DispatchQueue.global(qos: .userInitiated).async {
                do {
                    let response = try JSONDecoder().decode(AgentTask.self, from: client.roundTrip(body))
                    guard response.id == id else { throw AgentTaskError.mismatch }
                    continuation.resume(returning: response)
                } catch {
                    continuation.resume(throwing: AgentTaskError.unavailable)
                }
            }
        }
    }

    func rememberClient(_ name: String) {
        let value = name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard reportedClient == nil, !value.isEmpty, value.utf8.count <= 80, ProfileText.isPlain(value) else { return }
        reportedClient = value
    }

    func requestAccess(_ request: AgentAccessRequest) async -> AgentAccessDecision {
        let task = AgentTask(request: request, reportedClient: reportedClient)
        do {
            var response = try await send(.submit, id: task.id, task: task)
            while !Task.isCancelled && Date() < task.reviewDeadline {
                switch response.state {
                case .waiting, .issuing:
                    try await Task.sleep(for: .milliseconds(450))
                    response = try await send(.status, id: task.id)
                case .active:
                    guard let expiry = response.expires, expiry > Date(), response.canonical == task.canonical,
                          response.minutes == task.minutes, response.issuer == task.issuer,
                          response.policies == task.policies, response.profileID == task.profileID else {
                        throw AgentTaskError.mismatch
                    }
                    issued.insert(task.id)
                    unreported = task.id
                    startHeartbeat()
                    return .ready(expiresAt: expiry)
                case .timedOut: return .timedOut
                case .denied: return .denied
                case .unconfirmed, .cleanupPending:
                    issued.insert(task.id)
                    return .cleanupPending
                default: return .failed
                }
            }
        } catch {
            // The request may have reached the menu process even if its reply was dropped.
        }
        issued.insert(task.id)
        let end = await Task.detached { await self.endAccess(id: task.id) }.value
        if end == .unconfirmed || end == .cleanupPending { return .cleanupPending }
        return Date() >= task.reviewDeadline ? .timedOut : .failed
    }

    private func startHeartbeat() {
        guard heartbeat == nil else { return }
        heartbeat = Task { [weak self] in
            while !Task.isCancelled {
                do { try await Task.sleep(for: .seconds(10)) } catch { return }
                guard let self else { return }
                await self.refresh()
            }
        }
    }

    private func refresh() async {
        for id in Array(issued) {
            if let task = try? await send(.status, id: id), !task.state.isOpen {
                issued.remove(id)
                finished[id] = task.state == .revoked ? .revoked : .inactive
            }
        }
    }

    func finishReview(delivered: Bool) async {
        guard let id = unreported else { return }
        unreported = nil
        if !delivered { _ = await endAccess(id: id) }
    }

    func endAccess(id: UUID) async -> AgentAccessEnd {
        if let result = finished.removeValue(forKey: id) { return result }
        guard issued.contains(id) else { return .unknown }
        do {
            var response = try await send(.end, id: id)
            let deadline = Date().addingTimeInterval(18)
            while response.state == .ending && Date() < deadline {
                try await Task.sleep(for: .milliseconds(250))
                response = try await send(.status, id: id)
            }
            switch response.state {
            case .revoked: issued.remove(id); return .revoked
            case .inactive, .cancelled, .denied, .timedOut: issued.remove(id); return .inactive
            case .cleanupPending: return .cleanupPending
            default: return .unconfirmed
            }
        } catch {
            return .unconfirmed
        }
    }

    func close() async -> [UUID] {
        heartbeat?.cancel()
        for id in Array(issued) { _ = await endAccess(id: id) }
        return Array(issued)
    }
}
#endif
