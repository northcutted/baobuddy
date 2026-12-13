import Foundation

/// Presentation-only data for an offline walkthrough. This value never contains
/// a grant, a saved profile, a credential, a deep link, or an authorization hook.
public struct AgencyPractice: Equatable, Identifiable, Sendable {
    public enum Stage: Equatable, Sendable {
        case waiting, active, denied, ended
    }

    public let id = UUID()
    public let write: Bool
    public private(set) var stage = Stage.waiting
    public let workspace = "demo-staging"
    public let receiver = "granter@runner.example.invalid"
    public let issuer = "https://bao.example.invalid"

    public init(write: Bool = false) {
        self.write = write
    }

    public var requestID: String {
        write ? "gr-123456789abcdef012345678" : "gr-0123456789abcdef01234567"
    }

    public var reason: String {
        write
            ? String(localized: "Update a staging backup schedule", table: "BaoBuddyCore", comment: "Reason for a simulated workspace write request.")
            : String(localized: "Check staging backup health", table: "BaoBuddyCore", comment: "Reason for a simulated workspace read request.")
    }

    public var policies: [String] { write ? ["lab-read", "lab-write"] : ["lab-read"] }

    /// A stale sheet cannot act on a newer sample.
    public mutating func decide(review: UUID, approve: Bool) {
        guard review == id, stage == .waiting else { return }
        stage = approve ? .active : .denied
    }

    public mutating func end() {
        guard stage == .active else { return }
        stage = .ended
    }
}

/// A local configuration check only. It makes no claims about network
/// reachability, device registration, or the contents of server-side policies.
public enum AgencyProfileReadiness: Equatable, Sendable {
    case missing, selectProfile, ambiguous, invalidReceiver, invalidPolicies, invalidProfile
    case configured(BaoProfile, write: Bool)

    public static func inspect(_ profiles: [BaoProfile], active: BaoProfile?) -> Self {
        let candidates = profiles.filter { !$0.isDemoProfile && AgencyGrant.isProfileName($0.name) }
        guard !candidates.isEmpty else { return .missing }
        let selected = candidates.first { $0.id == active?.id } ?? (candidates.count == 1 ? candidates.first : nil)
        guard let selected else { return .selectProfile }
        let name = selected.name.lowercased()
        let matches = profiles.filter {
            $0.id == selected.id || $0.id.lowercased() == name
                || $0.displayName.lowercased() == name || $0.name.lowercased() == name
        }
        guard matches == [selected] else { return .ambiguous }
        guard selected.configuredRemoteTargets.count == 1,
              !selected.t3Granter.hostKeyFingerprint.isEmpty else { return .invalidReceiver }
        guard AgencyGrant.acceptsPolicies(selected, write: false) else { return .invalidPolicies }
        guard !selected.id.isEmpty, (try? selected.validate(requireHostKey: true)) != nil else { return .invalidProfile }
        return .configured(selected, write: AgencyGrant.acceptsPolicies(selected, write: true))
    }

    public var guidance: String {
        switch self {
        case .missing:
            return String(localized: "Import the Agency profile supplied by your administrator in Servers.", table: "BaoBuddyCore", comment: "How to configure Agency.")
        case .selectProfile:
            return String(localized: "Select the Agency server you want to check.", table: "BaoBuddyCore", comment: "Multiple Agency profiles.")
        case .ambiguous:
            return String(localized: "Several saved profiles match this name or ID. Give each server a unique name and ID.", table: "BaoBuddyCore", comment: "Ambiguous Agency profile.")
        case .invalidReceiver:
            return String(localized: "Use one SSH receiver and verify its host key with your administrator before saving it.", table: "BaoBuddyCore", comment: "Missing receiver or pinned host key.")
        case .invalidPolicies:
            return String(localized: "Import the policy mapping generated for this Agency site. Custom policy catalogs are unsupported.", table: "BaoBuddyCore", comment: "Incompatible policy configuration.")
        case .invalidProfile:
            return String(localized: "Check the issuer and profile settings, or import a new profile from your administrator.", table: "BaoBuddyCore", comment: "Invalid Agency profile.")
        case .configured:
            return String(localized: "Register your approval and SSH keys. Then open a request from Grants in Agency Ops and verify the request ID.", table: "BaoBuddyCore", comment: "Steps following local validation of an Agency profile.")
        }
    }
}
