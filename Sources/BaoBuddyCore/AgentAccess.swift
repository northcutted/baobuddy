import Foundation

/// An immutable snapshot for one request. Only the local helper chooses the identifier.
/// BaoBuddy checks the requested scope against the profile. The issuer enforces its token role.
public struct AgentAccessRequest: Sendable {
    public let id: UUID
    public let profile: BaoProfile
    public let grant: GrantRequest

    public init(profile: BaoProfile, grant: GrantRequest, minutes: Int? = nil) throws {
        try self.init(id: UUID(), profile: profile, grant: grant, minutes: minutes)
    }

    init(id: UUID, profile: BaoProfile, grant supplied: GrantRequest, minutes: Int?) throws {
        var grant = supplied
        grant.agentID = id
        grant.agentMinutes = minutes
        guard grant.target == .mac, grant.extensions.isEmpty, !profile.id.isEmpty,
              !profile.isDemoProfile else {
            throw BaoMCPArgumentError("Agent access requires a saved, non-demo local profile and no credential extensions.")
        }
        guard !grant.why.isEmpty else { throw BaoMCPArgumentError("Give a reason for this request.") }
        try grant.validate(against: profile)
        self.id = id
        self.profile = profile
        self.grant = grant
    }
}

/// Implementations own approval, issuance, storage and revocation. No credential crosses this interface.
public protocol AgentAccessProvider: Sendable {
    func requestAccess(_ request: AgentAccessRequest) async -> AgentAccessDecision
    func endAccess(id: UUID) async -> AgentAccessEnd
}

public enum AgentAccessDecision: Sendable {
    case ready(expiresAt: Date)
    case denied
    case timedOut
    case failed
    case cleanupPending
}

public enum AgentAccessEnd: String, Sendable {
    case revoked
    case inactive
    case unknown
    case unconfirmed
    case cleanupPending = "cleanup_pending"
}
