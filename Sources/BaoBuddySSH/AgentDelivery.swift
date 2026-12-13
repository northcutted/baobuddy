import BaoBuddyCore
import Foundation

/// The remote orchestrator retains its normal verification, accessor persistence and rollback.
/// There is no fallback to the shared receiver's install or revoke command.
public struct AgentDelivery: T3GranterTransport, Sendable {
    private let client: NIOSSHGranterClient
    private let pairing: UUID
    private let task: AgentTask

    public init(client: NIOSSHGranterClient, pairing: UUID, task: AgentTask) {
        self.client = client
        self.pairing = pairing
        self.task = task
    }

    public func install(_ payload: GrantInstallPayload) async throws -> String {
        guard task.reviewDeadline > Date(), payload.sshCert.isEmpty, payload.pushToken.isEmpty,
              payload.artifacts.isEmpty else { throw AgentTaskError.tooLate }
        let reply = try await client.agent(.init(.install, pairing: pairing, id: task.id, token: payload.token))
        guard let result = reply.updated, result.id == task.id, result.state == .active,
              result.issuer == task.issuer, result.canonical == task.canonical,
              result.minutes == task.minutes, result.policies == task.policies,
              let expiry = result.expires, expiry > Date() else { throw AgentTaskError.mismatch }
        return "Approved on iPhone"
    }

    public func runningTasks() async -> RunningTasksResult { .init(tasks: [], brokerUnavailable: true) }
    public func fetchPublicKey() async throws -> String { throw AgentTaskError.mismatch }
    public func status() async throws -> String { throw AgentTaskError.mismatch }
    public func revoke() async throws -> String { throw AgentTaskError.mismatch }
}
