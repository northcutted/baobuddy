import Foundation

// Scoped grants: per-secret policies, patterns, bundles, and fixed SSH commands.
// The contract these types implement is documented in docs/SCOPES.md.

/// Whether a request may carry a fixed SSH command (`CMD=`), set by `openbao.ssh.commands`.
public enum BaoSSHCommandMode: String, Codable, CaseIterable, Sendable {
    /// A request may carry `CMD=`. This is the default.
    case allowed
    /// `CMD=` is rejected.
    case off
    /// Every SSH request must carry `CMD=`: this profile never grants shells.
    case required
}

/// A named, pre-written scope (`openbao.bundles`). It is not a policy: its `request` is an
/// ordinary request string that expands in place when a request says `BUNDLE=<id>`.
public struct BaoBundle: Codable, Equatable, Identifiable, Sendable {
    public var id: String
    public var label: String
    public var description: String
    /// A request string without `WHY=` and without `BUNDLE=`.
    public var request: String

    public var displayLabel: String {
        let trimmed = label.trimmingCharacters(in: .whitespacesAndNewlines)
        return trimmed.isEmpty ? id : trimmed
    }

    enum CodingKeys: String, CodingKey {
        case id
        case label
        case description
        case request
    }

    public init(id: String, label: String = "", description: String = "", request: String) {
        self.id = id
        self.label = label
        self.description = description
        self.request = request
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        self.id = try container.decode(String.self, forKey: .id)
        self.label = try container.decodeIfPresent(String.self, forKey: .label) ?? ""
        self.description = try container.decodeIfPresent(String.self, forKey: .description) ?? ""
        self.request = try container.decode(String.self, forKey: .request)
    }

    public func encode(to encoder: Encoder) throws {
        var container = encoder.container(keyedBy: CodingKeys.self)
        try container.encode(id, forKey: .id)
        if !label.isEmpty { try container.encode(label, forKey: .label) }
        if !description.isEmpty { try container.encode(description, forKey: .description) }
        try container.encode(request, forKey: .request)
    }
}

/// Limits and names shared by profile validation, request parsing, and the generator.
public enum ScopedGrantRules {
    public static let maxGroupLength = 64
    public static let maxPathLength = 256
    public static let maxPatterns = 16
    public static let maxBundles = 32
    public static let maxBundleLabelLength = 64
    public static let maxBundleDescriptionLength = 256
    public static let maxPersonalTokenPolicies = 64
    public static let minLiteralPrefix = 3
    public static let maxCommandBytes = 256
    /// Policy names no catalog, pattern, or request may carry.
    public static let reservedPolicyNames: Set<String> = ["root", "default"]

    public static func isReservedPolicyName(_ name: String) -> Bool {
        reservedPolicyNames.contains(name.lowercased())
    }

    /// A grant policy pattern: identifier characters plus `*`, at most one kind of wildcard,
    /// and at least three literal characters before the first `*` (so `*` and `ab*` are refused).
    public static func isValidPolicyPattern(_ pattern: String) -> Bool {
        guard !pattern.isEmpty else { return false }
        let allowed = Set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-@:*")
        guard pattern.allSatisfy({ allowed.contains($0) }) else { return false }
        let literalPrefix = pattern.prefix(while: { $0 != "*" })
        return literalPrefix.count >= minLiteralPrefix
    }

    /// Glob match with `*` as the only wildcard (any run of characters, including none).
    /// Matching is case-sensitive, like the server's `allowed_policies_glob`.
    public static func policyPattern(_ pattern: String, matches name: String) -> Bool {
        let p = Array(pattern)
        let s = Array(name)
        var pi = 0
        var si = 0
        var starIndex = -1
        var matchIndex = 0
        while si < s.count {
            if pi < p.count, p[pi] == "*" {
                starIndex = pi
                matchIndex = si
                pi += 1
            } else if pi < p.count, p[pi] == s[si] {
                pi += 1
                si += 1
            } else if starIndex >= 0 {
                pi = starIndex + 1
                matchIndex += 1
                si = matchIndex
            } else {
                return false
            }
        }
        while pi < p.count, p[pi] == "*" { pi += 1 }
        return pi == p.count
    }

    /// Why `command` can't be a fixed SSH command, or nil when it can. A command is trimmed,
    /// 1 to 256 bytes of printable ASCII (0x20 to 0x7E), and never contains `WHY=` in any case
    /// (the request parser would cut it there).
    public static func commandProblem(_ command: String) -> CommandProblem? {
        guard !command.isEmpty else { return .empty }
        guard command == command.trimmingCharacters(in: .whitespacesAndNewlines) else { return .notTrimmed }
        guard command.utf8.count <= maxCommandBytes else { return .tooLong }
        guard command.utf8.allSatisfy({ $0 >= 0x20 && $0 <= 0x7E }) else { return .notPrintableASCII }
        guard command.range(of: "why=", options: .caseInsensitive) == nil else { return .containsWhy }
        return nil
    }

    public enum CommandProblem: Equatable, Sendable {
        case empty
        case notTrimmed
        case tooLong
        case notPrintableASCII
        case containsWhy

        public var message: String {
            switch self {
            case .empty:
                return String(localized: "is empty", table: "BaoBuddyCore", comment: "Reason a fixed SSH command is refused, after the word 'Command'.")
            case .notTrimmed:
                return String(localized: "starts or ends with a space", table: "BaoBuddyCore", comment: "Reason a fixed SSH command is refused, after the word 'Command'.")
            case .tooLong:
                return String(localized: "is longer than 256 bytes", table: "BaoBuddyCore", comment: "Reason a fixed SSH command is refused, after the word 'Command'.")
            case .notPrintableASCII:
                return String(localized: "may only use printable ASCII characters", table: "BaoBuddyCore", comment: "Reason a fixed SSH command is refused, after the word 'Command'.")
            case .containsWhy:
                return String(localized: "can't contain WHY=", table: "BaoBuddyCore", comment: "Reason a fixed SSH command is refused. Do not translate WHY= (a link parameter).")
            }
        }
    }
}

extension BaoOpenBaoConfig {
    /// The catalog entry whose `name` is `name`, ignoring case.
    public func catalogEntry(named name: String) -> BaoBuddyPolicy? {
        let lower = name.lowercased()
        return grantPolicies.first { $0.name.lowercased() == lower }
    }

    /// The catalog entry whose `write` policy is `name`, ignoring case.
    public func catalogEntry(writing name: String) -> BaoBuddyPolicy? {
        let lower = name.lowercased()
        return grantPolicies.first { !$0.write.isEmpty && $0.write.lowercased() == lower }
    }

    /// True when `name` is a catalog `name` or `write`.
    public func isCataloguedPolicy(_ name: String) -> Bool {
        catalogEntry(named: name) != nil || catalogEntry(writing: name) != nil
    }

    /// True when `name` is the catalog's write variant of some entry.
    public func isWritePolicy(_ name: String) -> Bool {
        catalogEntry(writing: name) != nil
    }

    /// True when `name` is the profile's no-secrets policy.
    public func isNoSecretsPolicy(_ name: String) -> Bool {
        !noSecretsPolicy.isEmpty && noSecretsPolicy.lowercased() == name.lowercased()
    }

    /// True when `name` matches one of `grant_policy_patterns`.
    public func matchesPolicyPattern(_ name: String) -> Bool {
        grantPolicyPatterns.contains { ScopedGrantRules.policyPattern($0, matches: name) }
    }

    public func bundle(withID id: String) -> BaoBundle? {
        let lower = id.lowercased()
        return bundles.first { $0.id.lowercased() == lower }
    }

    /// Carries the scoped-grant settings of `existing` into an edited copy, for editors that
    /// rebuild the config from form fields. Settings that need a catalog are dropped when the
    /// edited profile has none.
    public mutating func carryScopedGrantSettings(from existing: BaoOpenBaoConfig) {
        ssh.commands = existing.ssh.commands
        guard !grantPolicies.isEmpty else { return }
        grantPolicyPatterns = existing.grantPolicyPatterns
        noSecretsPolicy = existing.noSecretsPolicy
        personalTokenPolicies = existing.personalTokenPolicies
        bundles = existing.bundles
    }

    /// A catalog entry that an editor rebuilt from form fields, with the scoped-grant fields of
    /// the entry it replaces kept.
    public static func mergingScopedFields(of old: BaoBuddyPolicy?, into new: BaoBuddyPolicy) -> BaoBuddyPolicy {
        guard let old else { return new }
        var merged = new
        merged.group = old.group
        merged.write = old.write
        merged.path = old.path
        return merged
    }
}
