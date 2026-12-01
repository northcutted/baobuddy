import Foundation

// `bao-buddy scopes`: one policy per stored item, so a grant can be as narrow as one secret.
// Naming (docs/SCOPES.md): for a KV v2 mount `M` and an item at path `P`, the read policy is
// `<prefix><slug>` with `path "M/data/P"`, the write policy is `<prefix><slug>-write`, and
// `<prefix>none-granted` grants nothing. The generator reads item NAMES (metadata LIST) and never
// a secret's value.

public enum ScopesError: Error, LocalizedError, Equatable {
    case invalidOption(String, String)
    case slugCollision(String, [String])
    case reservedSlug(String)
    case tokenRoleMissing(String)
    case tooManyItems(Int)
    case noCatalog

    public var errorDescription: String? {
        switch self {
        case let .invalidOption(name, reason):
            return "Invalid \(name): \(reason)"
        case let .slugCollision(slug, paths):
            return "These items would share the policy name '\(slug)': \(paths.joined(separator: ", ")). Rename one of them, or list a narrower --path."
        case let .reservedSlug(path):
            return "The item '\(path)' would get the name 'none-granted', which belongs to the no-secrets policy. Rename the item."
        case let .tokenRoleMissing(role):
            return "Token role '\(role)' doesn't exist. Run `bao-buddy server-setup` first, or pass --token-role."
        case let .tooManyItems(limit):
            return "More than \(limit) items under that path. List a narrower --path."
        case .noCatalog:
            return "This profile has no policy catalog yet. Add --init-catalog to start one from the items found, which makes the profile choose policies by name instead of Read / Write."
        }
    }
}

/// What the generator will manage under one KV v2 mount.
public struct ScopesOptions: Equatable, Sendable {
    /// The KV v2 mount, such as `kv` or `secret`.
    public var kvMount: String
    /// Only items under this path are listed (empty lists the whole mount).
    public var startPath: String
    /// Policy name prefix. The token role gets `<prefix>*` in `allowed_policies_glob`.
    public var policyPrefix: String
    /// The token roles BaoBuddy mints grants through. Each gets the glob.
    public var tokenRoles: [String]
    /// Also delete generated policies whose item no longer exists.
    public var prune: Bool

    public static let defaultPrefix = "item-"

    public init(kvMount: String, startPath: String = "", policyPrefix: String = ScopesOptions.defaultPrefix, tokenRoles: [String], prune: Bool = false) {
        self.kvMount = kvMount.trimmingCharacters(in: CharacterSet(charactersIn: "/ \n"))
        self.startPath = startPath.trimmingCharacters(in: CharacterSet(charactersIn: "/ \n"))
        self.policyPrefix = policyPrefix
        self.tokenRoles = tokenRoles
        self.prune = prune
    }
}

/// One stored item and the policy names generated for it.
public struct ScopedItem: Equatable, Sendable {
    public let path: String
    public let slug: String
    public let readPolicy: String
    public let writePolicy: String
}

public struct PlannedPolicy: Equatable, Sendable {
    public enum Action: String, Equatable, Sendable {
        case create
        case update
        case unchanged
        /// A policy with this name exists without the managed marker. It is never touched.
        case skipUnmanaged
        /// A generated policy whose item no longer exists. Deleted only with `prune`.
        case orphan
        case delete
    }

    public let name: String
    public let hcl: String
    public let action: Action
}

public struct PlannedRole: Equatable, Sendable {
    public let role: String
    public let existingGlobs: [String]
    public let newGlobs: [String]
    public var changes: Bool { existingGlobs != newGlobs }
}

public struct ScopesPlan: Equatable, Sendable {
    public let options: ScopesOptions
    public let items: [ScopedItem]
    /// Items that can't get a policy, with the reason (for example a name with a space).
    public let skippedItems: [(path: String, reason: String)]
    public let policies: [PlannedPolicy]
    public let roles: [PlannedRole]

    public static func == (lhs: ScopesPlan, rhs: ScopesPlan) -> Bool {
        lhs.options == rhs.options && lhs.items == rhs.items && lhs.policies == rhs.policies && lhs.roles == rhs.roles
            && lhs.skippedItems.map(\.path) == rhs.skippedItems.map(\.path)
    }

    public var noSecretsPolicy: String { options.policyPrefix + "none-granted" }

    public var hasChanges: Bool {
        policies.contains { [.create, .update, .delete].contains($0.action) } || roles.contains { $0.changes }
    }

    /// Human-readable lines for `plan` and `apply`.
    public func render() -> [String] {
        var lines: [String] = []
        lines.append("\(items.count) item(s) under \(options.kvMount)/\(options.startPath.isEmpty ? "" : options.startPath + "/")")
        for (path, reason) in skippedItems {
            lines.append("  skip item \(path): \(reason)")
        }
        for policy in policies {
            switch policy.action {
            case .create: lines.append("  create policy \(policy.name)")
            case .update: lines.append("  update policy \(policy.name)")
            case .delete: lines.append("  delete policy \(policy.name)")
            case .unchanged: break
            case .skipUnmanaged: lines.append("  leave policy \(policy.name) alone: it has no BaoBuddy marker, so BaoBuddy didn't write it")
            case .orphan: lines.append("  keep policy \(policy.name): its item is gone (add --prune to delete it)")
            }
        }
        let unchanged = policies.filter { $0.action == .unchanged }.count
        if unchanged > 0 { lines.append("  \(unchanged) policy(ies) already up to date") }
        for role in roles {
            if role.changes {
                lines.append("  token role \(role.role): allowed_policies_glob \(role.existingGlobs) -> \(role.newGlobs)")
            } else {
                lines.append("  token role \(role.role): already allows \(options.policyPrefix)*")
            }
        }
        if !hasChanges { lines.append("Nothing to change.") }
        return lines
    }
}

public enum ScopesNaming {
    /// Written as the first line of every generated policy. The generator never overwrites or
    /// deletes a policy that lacks it.
    public static let marker = "# Managed by BaoBuddy scopes. Do not edit."
    public static let noSecretsSuffix = "none-granted"
    public static let writeSuffix = "-write"
    public static let maxItems = 2000
    public static let maxDepth = 8

    /// The item path lower-cased, `/` as `.`, and any character outside `[a-z0-9._-]` as `_`.
    public static func slug(for path: String) -> String {
        let allowed = Set("abcdefghijklmnopqrstuvwxyz0123456789._-")
        var out = ""
        for character in path.lowercased() {
            if character == "/" {
                out.append(".")
            } else if allowed.contains(character) {
                out.append(character)
            } else {
                out.append("_")
            }
        }
        return out
    }

    public static func readPolicyHCL(mount: String, path: String) -> String {
        "\(marker)\npath \"\(mount)/data/\(path)\" {\n  capabilities = [\"read\"]\n}\n"
    }

    public static func writePolicyHCL(mount: String, path: String) -> String {
        "\(marker)\npath \"\(mount)/data/\(path)\" {\n  capabilities = [\"create\", \"update\", \"patch\", \"read\"]\n}\n"
    }

    /// A policy that grants nothing: only the marker and a comment.
    public static func noSecretsHCL() -> String {
        "\(marker)\n# Grants nothing. Used for SSH-only grants.\n"
    }

    public static func isManaged(_ hcl: String) -> Bool {
        hcl.trimmingCharacters(in: .whitespacesAndNewlines).hasPrefix(marker)
    }

    static func sameText(_ a: String, _ b: String) -> Bool {
        a.trimmingCharacters(in: .whitespacesAndNewlines) == b.trimmingCharacters(in: .whitespacesAndNewlines)
    }
}

extension BaoServerAdmin {
    /// Lists KV v2 item names (metadata `LIST` only) and compares what the generator would write with
    /// what the server has. Changes nothing. Never reads a secret value.
    public func planScopes(_ options: ScopesOptions) async throws -> ScopesPlan {
        try Self.validate(options)
        let paths = try await listKVItems(mount: options.kvMount, startPath: options.startPath)

        var items: [ScopedItem] = []
        var skipped: [(path: String, reason: String)] = []
        var bySlug: [String: [String]] = [:]
        for path in paths {
            guard ProfileText.isAPIPath(path) else {
                skipped.append((path, "the name has characters a policy path can't carry safely (use letters, digits and . _ - @ : /)"))
                continue
            }
            let slug = ScopesNaming.slug(for: path)
            if slug == ScopesNaming.noSecretsSuffix { throw ScopesError.reservedSlug(path) }
            bySlug[slug, default: []].append(path)
            items.append(ScopedItem(
                path: path,
                slug: slug,
                readPolicy: options.policyPrefix + slug,
                writePolicy: options.policyPrefix + slug + ScopesNaming.writeSuffix
            ))
        }
        for (slug, sharing) in bySlug where sharing.count > 1 {
            throw ScopesError.slugCollision(slug, sharing.sorted())
        }
        // A write policy name (`foo-write`) can equal another item's read policy name.
        var names: [String: String] = [:]
        for item in items {
            for name in [item.readPolicy, item.writePolicy] {
                if let other = names[name], other != item.path {
                    throw ScopesError.slugCollision(name, [other, item.path].sorted())
                }
                names[name] = item.path
            }
        }

        var planned: [PlannedPolicy] = []
        func plan(name: String, hcl: String) async throws {
            let existing = try await readACLPolicyText(name: name)
            switch existing {
            case nil:
                planned.append(PlannedPolicy(name: name, hcl: hcl, action: .create))
            case let text? where !ScopesNaming.isManaged(text):
                planned.append(PlannedPolicy(name: name, hcl: hcl, action: .skipUnmanaged))
            case let text? where ScopesNaming.sameText(text, hcl):
                planned.append(PlannedPolicy(name: name, hcl: hcl, action: .unchanged))
            default:
                planned.append(PlannedPolicy(name: name, hcl: hcl, action: .update))
            }
        }
        for item in items {
            try await plan(name: item.readPolicy, hcl: ScopesNaming.readPolicyHCL(mount: options.kvMount, path: item.path))
            try await plan(name: item.writePolicy, hcl: ScopesNaming.writePolicyHCL(mount: options.kvMount, path: item.path))
        }
        try await plan(name: options.policyPrefix + ScopesNaming.noSecretsSuffix, hcl: ScopesNaming.noSecretsHCL())

        // Generated policies whose item is gone. Only ones that carry the marker count.
        let wanted = Set(planned.map(\.name))
        for name in try await client.list(path: "v1/sys/policies/acl", token: adminToken)
        where name.hasPrefix(options.policyPrefix) && !wanted.contains(name) {
            guard let text = try await readACLPolicyText(name: name), ScopesNaming.isManaged(text) else { continue }
            planned.append(PlannedPolicy(name: name, hcl: text, action: options.prune ? .delete : .orphan))
        }

        var roles: [PlannedRole] = []
        for role in options.tokenRoles {
            let existing = try await readTokenRoleGlobs(role: role)
            let glob = options.policyPrefix + "*"
            roles.append(PlannedRole(role: role, existingGlobs: existing, newGlobs: existing.contains(glob) ? existing : existing + [glob]))
        }
        return ScopesPlan(options: options, items: items, skippedItems: skipped, policies: planned, roles: roles)
    }

    /// Writes what `planScopes` found: new and changed policies (never one without the marker),
    /// and the glob on each token role. Running it again changes nothing.
    @discardableResult
    public func applyScopes(_ plan: ScopesPlan) async throws -> [String] {
        var steps: [String] = []
        for policy in plan.policies {
            switch policy.action {
            case .create, .update:
                _ = try await client.putJSONObject(path: "v1/sys/policies/acl/\(policy.name)", token: adminToken, body: ["policy": policy.hcl])
                steps.append("\(policy.action == .create ? "Created" : "Updated") policy '\(policy.name)'.")
            case .delete:
                try await client.delete(path: "v1/sys/policies/acl/\(policy.name)", token: adminToken)
                steps.append("Deleted policy '\(policy.name)'.")
            case .unchanged, .skipUnmanaged, .orphan:
                break
            }
        }
        for role in plan.roles where role.changes {
            // Only the glob is sent: a token role update keeps every field it isn't given.
            _ = try await client.postJSONObject(
                path: "v1/auth/token/roles/\(role.role)",
                token: adminToken,
                body: ["allowed_policies_glob": role.newGlobs]
            )
            steps.append("Token role '\(role.role)' now allows \(plan.options.policyPrefix)*.")
        }
        return steps
    }

    static func validate(_ options: ScopesOptions) throws {
        guard !options.kvMount.isEmpty, ProfileText.isAPIPath(options.kvMount) else {
            throw ScopesError.invalidOption("--kv-mount", "use the KV v2 mount's name, for example kv or secret")
        }
        if !options.startPath.isEmpty, !ProfileText.isAPIPath(options.startPath) {
            throw ScopesError.invalidOption("--path", "use letters, digits and . _ - @ : /")
        }
        guard ProfileText.isIdentifier(options.policyPrefix),
              options.policyPrefix.count >= ScopedGrantRules.minLiteralPrefix else {
            throw ScopesError.invalidOption("--prefix", "at least \(ScopedGrantRules.minLiteralPrefix) letters, digits or . _ - @ : (no *)")
        }
        guard !options.tokenRoles.isEmpty else {
            throw ScopesError.invalidOption("--token-role", "name at least one token role")
        }
        for role in options.tokenRoles where !ProfileText.isIdentifier(role) {
            throw ScopesError.invalidOption("--token-role", "'\(role)' must be letters, digits or . _ - @ :")
        }
    }

    /// Item paths under `startPath`, found with metadata `LIST` requests. Directories end in `/`.
    func listKVItems(mount: String, startPath: String) async throws -> [String] {
        var items: [String] = []
        var pending: [(dir: String, depth: Int)] = [(startPath, 0)]
        while let (dir, depth) = pending.popLast() {
            let suffix = dir.isEmpty ? "" : "/\(dir)"
            let keys = try await client.list(path: "v1/\(mount)/metadata\(suffix)", token: adminToken)
            for key in keys {
                if key.hasSuffix("/") {
                    guard depth < ScopesNaming.maxDepth else { continue }
                    pending.append(((dir.isEmpty ? "" : dir + "/") + key.dropLast(), depth + 1))
                } else {
                    items.append((dir.isEmpty ? "" : dir + "/") + key)
                }
                if items.count > ScopesNaming.maxItems { throw ScopesError.tooManyItems(ScopesNaming.maxItems) }
            }
        }
        return items.sorted()
    }

    private func readACLPolicyText(name: String) async throws -> String? {
        do {
            let json = try await client.get(path: "v1/sys/policies/acl/\(name)", token: adminToken)
            let data = json["data"] as? [String: Any] ?? json
            return (data["policy"] as? String) ?? (data["rules"] as? String) ?? ""
        } catch OpenBaoError.httpError(404, _) {
            return nil
        }
    }

    private func readTokenRoleGlobs(role: String) async throws -> [String] {
        do {
            let json = try await client.get(path: "v1/auth/token/roles/\(role)", token: adminToken)
            let data = json["data"] as? [String: Any] ?? [:]
            return data["allowed_policies_glob"] as? [String] ?? []
        } catch OpenBaoError.httpError(404, _) {
            throw ScopesError.tokenRoleMissing(role)
        }
    }
}

extension BaoProfile {
    /// What `scopes apply` changes in a saved profile for the items it found, as a new profile.
    /// An entry already in the catalog (matched by policy name) keeps its label, group, description,
    /// `elevated` and default-selected settings; only an empty `write` or `path` is filled in.
    /// Entries for items that no longer exist are left alone. Returns the notes to show.
    public func mergingScopes(_ plan: ScopesPlan, initCatalog: Bool) throws -> (profile: BaoProfile, notes: [String]) {
        var merged = self
        var notes: [String] = []
        let mount = plan.options.kvMount
        guard merged.openbao.usesCustomPolicies || initCatalog else {
            throw ScopesError.noCatalog
        }
        for item in plan.items {
            let displayPath = "\(mount)/\(item.path)"
            if let index = merged.openbao.grantPolicies.firstIndex(where: { $0.name == item.readPolicy }) {
                var entry = merged.openbao.grantPolicies[index]
                if entry.write.isEmpty { entry.write = item.writePolicy }
                if entry.path.isEmpty { entry.path = displayPath }
                merged.openbao.grantPolicies[index] = entry
            } else {
                let parent = item.path.contains("/") ? String(item.path[..<item.path.lastIndex(of: "/")!]) : mount
                merged.openbao.grantPolicies.append(BaoBuddyPolicy(
                    name: item.readPolicy,
                    label: item.path.split(separator: "/").last.map(String.init) ?? item.path,
                    description: "",
                    elevated: false,
                    defaultSelected: false,
                    group: parent.count <= ScopedGrantRules.maxGroupLength ? parent : mount,
                    write: item.writePolicy,
                    path: displayPath
                ))
            }
        }
        let glob = plan.options.policyPrefix + "*"
        if !merged.openbao.grantPolicyPatterns.contains(glob) {
            merged.openbao.grantPolicyPatterns.append(glob)
        }
        let none = plan.noSecretsPolicy
        if merged.openbao.noSecretsPolicy.isEmpty {
            merged.openbao.noSecretsPolicy = none
        } else if merged.openbao.noSecretsPolicy != none {
            notes.append("Kept no_secrets_policy '\(merged.openbao.noSecretsPolicy)'; the generated '\(none)' is on the server too.")
        }
        let known = Set(plan.items.map(\.readPolicy))
        let gone = merged.openbao.grantPolicies.map(\.name).filter { $0.hasPrefix(plan.options.policyPrefix) && !known.contains($0) }
        if !gone.isEmpty {
            notes.append("Catalog entries without a stored item (left alone): \(gone.joined(separator: ", ")).")
        }
        return (merged, notes)
    }
}
