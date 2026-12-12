import CryptoKit
import Foundation

/// Public request metadata. The local profile and its signing key always come from the reviewing device.
public struct AgentTask: Codable, Identifiable, Equatable, Sendable {
    public enum State: String, Codable, Sendable {
        case waiting, issuing, active, ending, denied, timedOut, cancelled, failed, revoked, inactive, unconfirmed, cleanupPending
        public var needsAttention: Bool { self == .unconfirmed || self == .cleanupPending }
        public var isOpen: Bool {
            [.waiting, .issuing, .active, .ending, .unconfirmed, .cleanupPending].contains(self)
        }
    }

    public let id: UUID
    public let reportedClient: String?
    public let profileID: String
    public let issuer: String
    public let canonical: String
    public let policies: [String]
    public let reason: String
    public let minutes: Int
    public let elevated: Bool
    public let created: Date
    public var state: State
    public var expires: Date?
    public var reviewDeadline: Date { created.addingTimeInterval(90) }

    public init(request: AgentAccessRequest, now: Date = Date(), reportedClient: String? = nil) {
        self.reportedClient = reportedClient
        id = request.id
        profileID = request.profile.id
        issuer = request.profile.openbao.issuerBindingKey
        canonical = request.grant.canonicalText
        policies = request.grant.openBaoPolicies(profile: request.profile)
        reason = request.grant.why
        minutes = request.grant.ttlSeconds / 60
        elevated = request.grant.isElevated(profile: request.profile)
        created = now
        state = .waiting
    }

    public static func sample(now: Date = Date()) -> Self {
        Self(sampleDate: now)
    }

    private init(sampleDate: Date) {
        id = UUID()
        reportedClient = "Sample agent"
        profileID = "offline-sample"
        issuer = "offline"
        reason = "Investigate a failed staging deployment"
        canonical = ""
        policies = ["staging-read"]
        minutes = 15
        elevated = false
        created = sampleDate
        state = .waiting
    }

    public func validated(profile: BaoProfile, pairedProfileID: String? = nil) throws -> AgentAccessRequest {
        if let reportedClient {
            guard !reportedClient.isEmpty, reportedClient.utf8.count <= 80,
                  ProfileText.isPlain(reportedClient) else { throw AgentTaskError.mismatch }
        }
        guard profileID == (pairedProfileID ?? profile.id), issuer == profile.openbao.issuerBindingKey,
              !profile.isDemoProfile, canonical.utf8.count <= 4096, policies.count <= 128, minutes > 0 else {
            throw AgentTaskError.mismatch
        }
        let grant = try GrantRequest.parse(requestString: canonical, target: .mac, profile: profile, allowUncataloguedPolicies: false)
        guard grant.canonicalText == canonical, grant.why == reason,
              grant.openBaoPolicies(profile: profile) == policies,
              grant.isElevated(profile: profile) == elevated,
              minutes < 60 || minutes == grant.hours * 60 else { throw AgentTaskError.mismatch }
        return try AgentAccessRequest(id: id, profile: profile, grant: grant, minutes: minutes < 60 ? minutes : nil)
    }

    /// Validate both issuer metadata and the actual effective policy set before accepting a phone delivery.
    public func verify(_ info: TokenLookupInfo, profile: BaoProfile, destination: String) throws {
        let grant = try validated(profile: profile).grant
        guard info.destination == destination, info.why == reason,
              info.scope == grant.auditScope(profile: profile), info.isNonrenewableOrphan,
              Set(info.policies).subtracting(["default"]) == Set(policies),
              info.ttlSeconds > 0, info.ttlSeconds <= grant.ttlSeconds else { throw AgentTaskError.mismatch }
    }
}

public enum AgentTaskError: LocalizedError {
    case mismatch, unavailable, invalidPairing, tooLate
    public var errorDescription: String? {
        switch self {
        case .mismatch: "The request no longer matches the server, scope or duration. Check the profiles on both devices."
        case .unavailable: "Could not reach the paired Mac. Check that BaoBuddy is running and both devices are on the same network or VPN."
        case .invalidPairing: "Scan a fresh pairing code from the Mac for this server and this phone’s SSH key."
        case .tooLate: "This request has already been answered, cancelled or expired."
        }
    }
}

/// A public QR invitation. Possession of the QR alone gives no access. The listener requires the registered phone key.
public struct AgentPairing: Codable, Equatable, Identifiable, Sendable {
    public let id: UUID
    public let profileID: String
    public let issuer: String
    public let target: BaoT3GranterConfig
    public let phoneKey: String
    public let created: Date
    public init(profile: BaoProfile, target: BaoT3GranterConfig, phonePublicKey: String, now: Date = Date()) {
        id = UUID()
        profileID = profile.id
        issuer = profile.openbao.issuerBindingKey
        self.target = target
        phoneKey = Self.fingerprint(phonePublicKey)
        created = now
    }

    public static func fingerprint(_ key: String) -> String {
        let parts = key.split(whereSeparator: \.isWhitespace)
        guard parts.count >= 2, let data = Data(base64Encoded: String(parts[1])), !data.isEmpty else { return "" }
        return SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
    }

    public func code() throws -> String {
        "baobuddy-pair-v1." + (try JSONEncoder().encode(self)).base64EncodedString()
    }

    public static func decode(_ text: String, profile: BaoProfile, phonePublicKey: String, now: Date = Date()) throws -> Self {
        let prefix = "baobuddy-pair-v1."
        guard text.hasPrefix(prefix), text.utf8.count <= 4096,
              let data = Data(base64Encoded: String(text.dropFirst(prefix.count))),
              let item = try? JSONDecoder().decode(Self.self, from: data),
              item.created <= now.addingTimeInterval(30), now.timeIntervalSince(item.created) < 600,
              !profile.isDemoProfile, item.issuer == profile.openbao.issuerBindingKey,
              !item.phoneKey.isEmpty, item.phoneKey == fingerprint(phonePublicKey),
              !item.profileID.isEmpty, ProfileText.isPlain(item.target.name),
              !fingerprint(item.target.hostKey).isEmpty else { throw AgentTaskError.invalidPairing }
        try item.target.validateForSSH()
        return item
    }
}

/// This protocol is accepted only on the built-in listener for explicitly paired keys.
public struct AgentPhoneCommand: Codable, Sendable {
    public enum Operation: String, Codable, Sendable { case list, deny, install, end }
    public let operation: Operation
    public let pairing: UUID
    public let id: UUID?
    public let token: String?
    public init(_ operation: Operation, pairing: UUID, id: UUID? = nil, token: String? = nil) {
        self.operation = operation
        self.pairing = pairing
        self.id = id
        self.token = token
    }
}

public struct AgentPhoneReply: Codable, Sendable {
    public let tasks: [AgentTask]
    public let updated: AgentTask?
    public init(tasks: [AgentTask] = [], updated: AgentTask? = nil) {
        self.tasks = tasks
        self.updated = updated
    }
}
