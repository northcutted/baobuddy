import Foundation

/// What an approval screen must show about a request before the biometric prompt. A grant link
/// is untrusted input, so the iPhone sheet and the Mac card both draw from these values rather
/// than each working out what a request grants.

/// One policy that will go on the token.
public struct GrantPolicyDetail: Equatable, Identifiable, Sendable {
    public enum Access: Equatable, Sendable {
        /// The catalog entry's own policy (its read level).
        case read
        /// The entry's `write` variant, which always makes the request elevated.
        case write
        /// The no-secrets policy: it grants nothing.
        case noSecrets
        /// A policy the profile doesn't list, or one a credential extension adds.
        case unknown
    }

    /// The raw OpenBao policy name, always shown so a label can't hide what is requested.
    public let name: String
    /// The catalog entry's display label, or the extension's label; empty when there is none.
    public let label: String
    public let group: String
    /// What the policy covers (display only), when the catalog says.
    public let path: String
    public let access: Access
    /// True for a policy accepted only because it matches a `grant_policy_patterns` entry.
    public let isUncatalogued: Bool
    public let isElevated: Bool

    public var id: String { name }
    public var isNoSecrets: Bool { access == .noSecrets }
}

/// One SSH login in a request.
public struct GrantSSHDetail: Equatable, Identifiable, Sendable {
    public let host: String
    public let user: String
    public let principal: String
    public var id: String { host }
}

/// What the SSH certificate allows.
public enum GrantSSHAccess: Equatable, Sendable {
    /// A normal login shell.
    case shell
    /// Exactly this command, run through the account's login shell whatever the client asks for.
    case command(String)
}

extension GrantRequest {
    /// Every policy that will go on the token, in the order they are sent.
    public func policyDetails(profile: BaoProfile) -> [GrantPolicyDetail] {
        let config = profile.openbao
        let uncatalogued = Set(uncataloguedPolicies(profile: profile))
        return openBaoPolicies(profile: profile).map { name in
            if config.isNoSecretsPolicy(name), noSecretsPolicy(profile: profile) != nil {
                return GrantPolicyDetail(
                    name: name, label: "", group: "", path: "",
                    access: .noSecrets, isUncatalogued: false, isElevated: false
                )
            }
            if let entry = config.catalogEntry(writing: name), config.catalogEntry(named: name) == nil {
                return GrantPolicyDetail(
                    name: name, label: entry.displayLabel, group: entry.group, path: entry.path,
                    access: .write, isUncatalogued: false, isElevated: true
                )
            }
            if let entry = config.catalogEntry(named: name) {
                return GrantPolicyDetail(
                    name: name,
                    label: entry.label.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ? "" : entry.displayLabel,
                    group: entry.group, path: entry.path,
                    access: .read, isUncatalogued: false, isElevated: entry.elevated
                )
            }
            let extLabel = config.enabledExtensions.first(where: { $0.policy == name })?.displayLabel ?? ""
            return GrantPolicyDetail(
                name: name, label: extLabel, group: "", path: "",
                access: .unknown, isUncatalogued: uncatalogued.contains(name), isElevated: uncatalogued.contains(name)
            )
        }
    }

    /// The SSH logins in the request, with each host's login name and certificate principal.
    public func sshDetails(profile: BaoProfile) -> [GrantSSHDetail] {
        let selected = Set(sshHosts)
        return profile.openbao.ssh.hosts
            .filter { selected.contains($0.name) }
            .map { GrantSSHDetail(host: $0.name, user: $0.user, principal: $0.principal) }
    }

    /// Shell or the exact command, or nil when the request has no SSH access.
    public var sshAccess: GrantSSHAccess? {
        guard !sshHosts.isEmpty else { return nil }
        return command.isEmpty ? .shell : .command(command)
    }

    /// The display label of the bundle this request expanded from, when it came from `BUNDLE=`.
    public func bundleLabel(profile: BaoProfile) -> String? {
        guard !bundle.isEmpty else { return nil }
        return profile.openbao.bundle(withID: bundle)?.displayLabel ?? bundle
    }
}
