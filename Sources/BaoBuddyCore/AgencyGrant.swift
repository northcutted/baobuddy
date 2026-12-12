import Foundation

/// A workspace request is an untrusted prompt. Only Agency can match the minted
/// token to an outstanding request and authorize its use by a workspace.
public struct AgencyGrant: Equatable, Sendable {
    public let workspace: String
    public let requestID: String
    public let reason: String
    public let hours: Int
    public let write: Bool
    private let reviewedProfile: BaoProfile

    private static let profileName = "Agency"

    /// Site-specific profiles require an explicit policy match on both sides.
    /// The link may describe access but it cannot select an unsaved destination.
    public static func isProfileName(_ name: String) -> Bool {
        name == profileName || name.wholeMatch(of: #/Agency-[a-z0-9](?:[a-z0-9-]{0,30}[a-z0-9])?/#) != nil
    }

    public static func acceptsPolicies(_ profile: BaoProfile, write: Bool) -> Bool {
        let policies = profile.openbao.policies
        guard isProfileName(profile.name), !profile.openbao.usesCustomPolicies else { return false }
        if profile.name == profileName {
            return policies.read == "lab-read" && (!write || policies.write == "lab-write")
        }
        func valid(_ name: String) -> Bool {
            name != "root" && name != "default" && name.wholeMatch(of: #/[a-z][a-z0-9_-]{0,62}/#) != nil
        }
        return valid(policies.read) && (!write || (valid(policies.write) && policies.read != policies.write))
    }

    private static func matchesLink(_ items: [URLQueryItem], profile: BaoProfile, write: Bool) -> Bool {
        if profile.name == profileName { return items.count == 3 }
        let policies = profile.openbao.policies
        return items.count == (write ? 6 : 5)
            && items.contains(URLQueryItem(name: "v", value: "2"))
            && items.contains(URLQueryItem(name: "read", value: policies.read))
            && (!write || items.contains(URLQueryItem(name: "write", value: policies.write)))
    }

    private var request: GrantRequest {
        let why = "\(workspace): agency \(requestID): \(reason)"
        var grant = GrantRequest(target: .t3, hours: hours, write: write, why: why)
        grant.agency = self
        return grant
    }

    /// Check the decoded fields before the general parser can trim, sanitize,
    /// accept synonyms, or use defaults for missing parameters.
    static func parseLink(_ url: URL, profile: BaoProfile) throws -> GrantRequest? {
        let parts = URLComponents(url: url, resolvingAgainstBaseURL: false)
        let items = parts?.queryItems ?? []
        let isAgency = isProfileName(profile.name) || items.contains { item in
            guard let value = item.value else { return false }
            if item.name == "profile" {
                return value.lowercased() == profileName.lowercased() || value.lowercased().hasPrefix("agency-")
            }
            return item.name == "r" && containsMarker(value)
        }
        guard isAgency else { return nil }

        guard let parts, parts.scheme == "baobuddy", parts.host == "grant",
              parts.user == nil, parts.password == nil, parts.port == nil,
              parts.path.isEmpty, parts.fragment == nil, isProfileName(profile.name),
              items.contains(URLQueryItem(name: "profile", value: profile.name)),
              items.contains(URLQueryItem(name: "target", value: "remote")),
              let raw = items.first(where: { $0.name == "r" })?.value, raw.utf8.count <= "HOURS=12 WRITE=1 WHY=".utf8.count + 120,
              let match = raw.wholeMatch(of: #/HOURS=([1-9]|1[0-2])( WRITE=1)? WHY=([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?): agency (gr-[0-9a-f]{24}): (.+)/#),
              let hours = Int(match.1), !match.5.hasPrefix(" "), !match.5.contains("  ") else {
            throw AgencyGrantError.invalidLink
        }
        guard matchesLink(items, profile: profile, write: match.2 != nil) else { throw AgencyGrantError.invalidLink }
        guard !profile.id.isEmpty, !profile.isDemoProfile,
              profile.configuredRemoteTargets.count == 1, !profile.t3Granter.hostKeyFingerprint.isEmpty,
              acceptsPolicies(profile, write: match.2 != nil) else {
            throw AgencyGrantError.invalidProfile
        }
        try profile.validate(requireHostKey: true)
        let grant = Self(workspace: String(match.3), requestID: String(match.4), reason: String(match.5),
                         hours: hours, write: match.2 != nil, reviewedProfile: profile).request
        // The issuer receives exactly what Ops supplied, including punctuation
        // and the entire human reason. Never approve a sanitized prefix.
        guard grant.canonicalText.utf8.elementsEqual(raw.utf8) else { throw AgencyGrantError.invalidLink }
        try grant.validate(against: profile)
        return grant
    }

    static func containsMarker(_ text: String) -> Bool {
        text.range(of: #":\s*agency\s+gr-"#, options: [.regularExpression, .caseInsensitive]) != nil
    }

    func validate(_ grant: GrantRequest, profile: BaoProfile) throws {
        guard grant == request, profile == reviewedProfile else { throw AgencyGrantError.changed }
    }

    /// The child token can be bound to the gateway's IP. Check the issuer's
    /// create response here and leave lookup-self to Agency after delivery.
    func verifyMint(_ minted: MintedToken) throws {
        let approved = request
        guard Set(minted.effectivePolicies).subtracting(["default"]) == Set(approved.openBaoPolicies(profile: reviewedProfile)) else {
            throw OpenBaoError.grantMismatch("The issued policies differ from the Agency request.")
        }
        // Some issuers omit the echo. The gateway must always check the stored
        // metadata against its pending request, even when this echo is present.
        if let metadata = minted.metadata {
            guard metadata["on"] == "remote",
                  let scope = metadata["scope"], scope.utf8.elementsEqual(approved.canonicalText.utf8),
                  let why = metadata["why"], why.utf8.elementsEqual(approved.why.utf8) else {
                throw OpenBaoError.grantMismatch("The issuer returned different Agency request metadata.")
            }
        }
    }

    /// Recheck the saved profile at confirmation, even if a different server
    /// is currently selected. A matching ID alone doesn't bind a host key.
    public func checkSavedProfile(in profiles: [BaoProfile]) throws {
        let name = reviewedProfile.name.lowercased()
        let matches = profiles.filter {
            $0.id == reviewedProfile.id || $0.id.lowercased() == name
                || $0.displayName.lowercased() == name || $0.name.lowercased() == name
        }
        guard matches == [reviewedProfile] else { throw AgencyGrantError.changed }
    }
}

enum AgencyGrantError: LocalizedError {
    case invalidLink, invalidProfile, changed

    var errorDescription: String? {
        switch self {
        case .invalidLink:
            return String(localized: "This Agency request is incomplete or has changed. Open a fresh request from Agency Ops.", table: "BaoBuddyCore", comment: "Agency review validation error")
        case .invalidProfile:
            return String(localized: "Use a saved Agency profile with one pinned SSH receiver and matching read and write policies. Policy catalogs are unsupported.", table: "BaoBuddyCore", comment: "Agency review validation error")
        case .changed:
            return String(localized: "The Agency request or its saved profile changed. Review a fresh link from Agency Ops.", table: "BaoBuddyCore", comment: "Agency review validation error")
        }
    }
}

extension GrantRequest {
    /// Both native apps must resolve the same profile, target and scope before showing a review.
    public static func reviewLink(_ url: URL, profiles: [BaoProfile], active: BaoProfile?) throws -> (BaoProfile, GrantRequest) {
        let base = try resolveProfile(from: url, in: profiles, active: active)
        let profile = try linkProfile(url: url, base: base)
        let request = try parse(url: url, profile: profile)
        try request.agency?.checkSavedProfile(in: profiles)
        return (profile, request)
    }
}
