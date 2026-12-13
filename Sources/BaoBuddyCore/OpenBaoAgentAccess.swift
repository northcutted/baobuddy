import Foundation

public enum AgentReviewDecision: Sendable {
    case proceed
    case denied
    case timedOut
}

/// A private slot for one task. A storage provider must never return the shared Mac grant.
public protocol AgentGrantStore: MacGrantStore {
    func readGrant() throws -> String?
    func deleteRevokedGrant(matching token: String) throws
}

#if os(macOS)
extension MacKeychainGrantStore: AgentGrantStore {}
#endif

/// One instance per MCP connection. A grant is ready only after THIS call's orchestrator
/// has completed its biometric, issuance, verification and storage steps.
public actor OpenBaoAgentAccess: AgentAccessProvider {
    private let review: @Sendable (AgentAccessRequest) async -> AgentReviewDecision
    private let signer: @Sendable (BaoProfile) -> any BiometricSigner
    private let makeStore: @Sendable (UUID, BaoProfile) -> any AgentGrantStore
    private let record: @Sendable (GrantActivityEntry) -> Void
    private var grants: [UUID: (profile: BaoProfile, store: any AgentGrantStore)] = [:]
    private var reviewing = false
    private var unreported: UUID?

    public init(
        review: @escaping @Sendable (AgentAccessRequest) async -> AgentReviewDecision,
        signer: @escaping @Sendable (BaoProfile) -> any BiometricSigner,
        makeStore: @escaping @Sendable (UUID, BaoProfile) -> any AgentGrantStore,
        record: @escaping @Sendable (GrantActivityEntry) -> Void = { GrantActivityStore().record($0) }
    ) {
        self.review = review
        self.signer = signer
        self.makeStore = makeStore
        self.record = record
    }

    public func finishReview(delivered: Bool) async {
        guard let id = unreported else { return }
        unreported = nil
        if !delivered { _ = await endAccess(id: id) }
    }

    public func requestAccess(_ request: AgentAccessRequest) async -> AgentAccessDecision {
        guard !reviewing, unreported == nil, grants[request.id] == nil, !Task.isCancelled else { return .failed }
        reviewing = true
        defer { reviewing = false }
        switch await review(request) {
        case .denied: return .denied
        case .timedOut: return .timedOut
        case .proceed: break
        }
        let profile = request.profile
        let slot = makeStore(request.id, profile)
        do {
            guard !Task.isCancelled, try slot.readGrant() == nil else { return .failed }
            let client = try OpenBaoClient(profile: profile)
            let orchestrator = GrantOrchestrator(
                profile: profile, signer: signer(profile),
                openbao: client, macStore: slot, via: "mcp"
            )
            let outcome = try await orchestrator.execute(request.grant)
            grants[request.id] = (profile, slot)
            guard !Task.isCancelled, let expiry = outcome.expiresAt, expiry > Date() else {
                let ended = await Task.detached { await self.endAccess(id: request.id) }.value
                return ended == .revoked || ended == .inactive ? .failed : .cleanupPending
            }
            record(GrantActivityEntry(
                action: .granted, serverName: profile.displayName, namespace: profile.openbao.namespace,
                targetName: "Mac agent \(request.id.uuidString)", policies: request.grant.openBaoPolicies(profile: profile),
                minutes: request.grant.ttlSeconds / 60, why: request.grant.why,
                elevated: request.grant.isElevated(profile: profile), via: "mcp"
            ))
            unreported = request.id
            return .ready(expiresAt: expiry)
        } catch SecureEnclaveError.biometricCancelled {
            return .denied
        } catch {
            // Issuer errors may contain sensitive data. Never send them to a model.
            return .failed
        }
    }

    public func endAccess(id: UUID) async -> AgentAccessEnd {
        guard let (profile, slot) = grants[id] else { return .unknown }
        let result = await Self.endStored(profile: profile, slot: slot)
        if result == .revoked || result == .inactive {
            grants[id] = nil
            if unreported == id { unreported = nil }
            if result == .revoked {
                record(GrantActivityEntry(
                    action: .revoked, serverName: profile.displayName, namespace: profile.openbao.namespace,
                    targetName: "Mac agent \(id.uuidString)", via: "mcp"
                ))
            }
        }
        return result
    }

    public static func endStored(profile: BaoProfile, slot: any AgentGrantStore) async -> AgentAccessEnd {
        do {
            guard let token = try slot.readGrant() else { return .unconfirmed }
            let client = try OpenBaoClient(profile: profile)
            let result: AgentAccessEnd
            do {
                try await client.revokeSelf(token: token)
                result = .revoked
            } catch {
                guard try await client.lookupSavedGrant(token: token) == nil else { return .unconfirmed }
                result = .inactive
            }
            do {
                try slot.deleteRevokedGrant(matching: token)
            } catch {
                return result == .revoked ? .cleanupPending : .unconfirmed
            }
            return result
        } catch {
            return .unconfirmed
        }
    }

    public func close() async -> [UUID] {
        var unresolved: [UUID] = []
        for key in Array(grants.keys) {
            let result = await endAccess(id: key)
            if result != .revoked && result != .inactive {
                unresolved.append(key)
            }
        }
        return unresolved
    }
}
