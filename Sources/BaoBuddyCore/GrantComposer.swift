import Foundation

// What a person picks in the iPhone and Mac composers, and how it becomes a `GrantRequest`.
// Both apps draw their controls from this one type, so the request they build is the same one a
// deep link or the CLI would build, and it is checked by the same rules. The contract is in
// docs/SCOPES.md.

/// How much of one catalog entry a grant carries.
public enum GrantAccessLevel: String, CaseIterable, Equatable, Sendable {
    case off
    /// The entry's own policy (`name`).
    case read
    /// Both the entry's `name` and its `write` policy.
    case readWrite
    /// Only the entry's `write` policy. A person can't pick this in a composer; a bundle can ask for
    /// it, and the composer shows it as it is so nothing is widened silently.
    case writeOnly

    /// True when the level puts the entry's write policy on the token.
    public var includesWrite: Bool { self == .readWrite || self == .writeOnly }
}

/// One group of catalog entries in a composer. `group` is empty for entries that have none.
public struct GrantCatalogSection: Equatable, Identifiable, Sendable {
    public let group: String
    public let entries: [BaoBuddyPolicy]
    public var id: String { group.lowercased() }
    public var isUngrouped: Bool { group.isEmpty }
}

/// How a long catalog is laid out: grouped, filtered, and collapsible past a size.
public enum GrantCatalogLayout {
    /// A catalog with more entries than this gets a filter field and collapsible groups.
    public static let largeCatalogThreshold = 8

    public static func isLarge(_ catalog: [BaoBuddyPolicy]) -> Bool {
        catalog.count > largeCatalogThreshold
    }

    /// Ungrouped entries first, then each group in the order its first entry appears in the
    /// catalog. `filter` keeps the entries whose label, name, description, path or group contain
    /// every word of it, ignoring case and accents.
    public static func sections(of catalog: [BaoBuddyPolicy], filter: String = "") -> [GrantCatalogSection] {
        let words = filter.split(whereSeparator: \.isWhitespace).map(String.init)
        var ungrouped: [BaoBuddyPolicy] = []
        var order: [String] = []
        var spelling: [String: String] = [:]
        var grouped: [String: [BaoBuddyPolicy]] = [:]
        for entry in catalog where words.allSatisfy({ matches(entry, $0) }) {
            let group = entry.group.trimmingCharacters(in: .whitespacesAndNewlines)
            if group.isEmpty {
                ungrouped.append(entry)
                continue
            }
            let key = group.lowercased()
            if spelling[key] == nil {
                spelling[key] = group
                order.append(key)
            }
            grouped[key, default: []].append(entry)
        }
        var result: [GrantCatalogSection] = []
        if !ungrouped.isEmpty {
            result.append(GrantCatalogSection(group: "", entries: ungrouped))
        }
        for key in order {
            result.append(GrantCatalogSection(group: spelling[key] ?? key, entries: grouped[key] ?? []))
        }
        return result
    }

    private static func matches(_ entry: BaoBuddyPolicy, _ word: String) -> Bool {
        [entry.displayLabel, entry.name, entry.description, entry.path, entry.group].contains {
            $0.range(of: word, options: [.caseInsensitive, .diacriticInsensitive]) != nil
        }
    }
}

/// The reason a composer can't be reviewed yet.
public enum GrantComposerProblem: Equatable, Sendable {
    /// Nothing is chosen yet. Not an error: the person just hasn't picked anything.
    case nothingSelected
    /// What is chosen breaks a rule of the profile.
    case invalid(GrantRequestError)

    public var message: String? {
        switch self {
        case .nothingSelected: return nil
        case let .invalid(error): return error.errorDescription
        }
    }
}

/// What the "Run only this command" field should do right now.
public enum GrantCommandField: Equatable, Sendable {
    /// No SSH host is selected, the target is local, or the profile turns commands off.
    case hidden
    /// An empty field means a shell.
    case optional
    /// The profile never grants a shell, so the field is mandatory.
    case required
}

public struct GrantComposerState: Equatable, Sendable {
    /// Where the grant goes. A target without a remote host behaves as `.mac`.
    public var target: GrantTarget {
        didSet { if target == .mac, oldValue != .mac { dropRemoteOnlyChoices() } }
    }
    public var hours: Int
    public var why: String

    // Profiles without a policy catalog.
    public var write = false
    public var push = false
    public var keys: Set<String> = []

    // Profiles with a policy catalog.
    public private(set) var levels: [String: GrantAccessLevel] = [:]
    /// Policies a bundle named that the catalog rows can't show: names the catalog doesn't list
    /// (accepted by a pattern). A person can remove them.
    public private(set) var extraPolicies: [String] = []

    public var sshHosts: Set<String> = []
    /// A fixed SSH command. Kept to one line of ASCII punctuation: smart quotes and dashes that a
    /// keyboard substitutes are turned back, so what is typed is what the certificate runs.
    public var command: String = "" {
        didSet {
            let cleaned = Self.cleanedCommandInput(command)
            if cleaned != command { command = cleaned }
        }
    }
    public var extensions: Set<String> = []
    /// The bundle the composer was last filled from. See `activeBundleID(profile:)`.
    public private(set) var bundleID: String?

    public init(target: GrantTarget = .t3, hours: Int = 2, why: String = "") {
        self.target = target
        self.hours = hours
        self.why = why
    }

    // MARK: Reset

    /// Puts every choice back to the profile's defaults, as switching server or profile does. The
    /// reason is kept, and the hours stay inside the profile's limit. `default_selected` entries
    /// start as Read.
    public mutating func reset(for profile: BaoProfile?) {
        write = false
        push = false
        keys = []
        sshHosts = []
        command = ""
        extensions = []
        levels = [:]
        extraPolicies = []
        bundleID = nil
        guard let profile else { return }
        hours = min(max(hours, 1), profile.openbao.maxHours)
        for entry in profile.openbao.grantPolicies where entry.defaultSelected {
            levels[entry.name] = .read
        }
    }

    /// SSH, the fixed command and the push token only exist for a remote target.
    private mutating func dropRemoteOnlyChoices() {
        sshHosts = []
        command = ""
        push = false
        // A bundle that needs a remote target no longer describes what is left.
        bundleID = nil
    }

    // MARK: Catalog levels

    public func level(of entry: BaoBuddyPolicy) -> GrantAccessLevel {
        levels[entry.name] ?? .off
    }

    /// The levels a person can pick for `entry`: Off and Read, plus Read & write when it has a
    /// write policy, plus Write only when a bundle already put the composer there.
    public func availableLevels(for entry: BaoBuddyPolicy) -> [GrantAccessLevel] {
        guard !entry.write.isEmpty else { return [.off, .read] }
        var options: [GrantAccessLevel] = [.off, .read, .readWrite]
        if level(of: entry) == .writeOnly { options.append(.writeOnly) }
        return options
    }

    public mutating func setLevel(_ level: GrantAccessLevel, for entry: BaoBuddyPolicy) {
        var chosen = level
        if entry.write.isEmpty, chosen.includesWrite { chosen = .read }
        levels[entry.name] = chosen == .off ? nil : chosen
    }

    public mutating func removeExtraPolicy(_ name: String) {
        extraPolicies.removeAll { $0 == name }
    }

    /// The number of chosen entries among `entries`.
    public func selectedCount(in entries: [BaoBuddyPolicy]) -> Int {
        entries.filter { level(of: $0) != .off }.count
    }

    // MARK: Bundles

    /// The bundles a person can pick for `target`. A bundle that uses SSH, a command or a push token
    /// needs a remote target, so a local grant doesn't offer it.
    public func availableBundles(profile: BaoProfile, target: GrantTarget? = nil) -> [BaoBundle] {
        guard profile.openbao.usesCustomPolicies else { return [] }
        let effective = target ?? effectiveTarget(profile: profile)
        return profile.openbao.bundles.filter { bundle in
            guard let scope = try? GrantRequest.bundleScope(bundle, profile: profile) else { return false }
            return effective == .t3 || !Self.needsRemoteTarget(scope)
        }
    }

    private static func needsRemoteTarget(_ request: GrantRequest) -> Bool {
        !request.sshHosts.isEmpty || request.push || !request.command.isEmpty
    }

    /// Fills the composer with the bundle's scope: policies, hosts, command, extensions and hours.
    /// The scope comes from the core parser, so it obeys every rule a `BUNDLE=` link does. The
    /// reason is kept. A bundle that needs a remote target is refused for a local one.
    public mutating func apply(_ bundle: BaoBundle, profile: BaoProfile) throws {
        let scope = try GrantRequest.bundleScope(bundle, profile: profile)
        if effectiveTarget(profile: profile) == .mac, Self.needsRemoteTarget(scope) {
            throw GrantRequestError.sshOnlyForT3
        }
        let config = profile.openbao
        write = scope.write
        push = scope.push
        keys = Set(scope.keys)
        sshHosts = Set(scope.sshHosts)
        command = scope.command
        extensions = Set(scope.extensions)
        hours = scope.hours
        levels = [:]
        extraPolicies = []
        let named = Set(scope.customPolicies)
        for name in scope.customPolicies where !config.isNoSecretsPolicy(name) {
            if let entry = config.catalogEntry(named: name) {
                levels[entry.name] = (!entry.write.isEmpty && named.contains(entry.write)) ? .readWrite : .read
            } else if let entry = config.catalogEntry(writing: name) {
                if !named.contains(entry.name) { levels[entry.name] = .writeOnly }
            } else {
                extraPolicies.append(name)
            }
        }
        bundleID = bundle.id
    }

    /// The bundle the composer still matches exactly. It is nil as soon as a choice changes (the
    /// hours may differ, as a link's `HOURS=` may), so a screen never says "Staging check" over a
    /// scope that is no longer that bundle's.
    public func activeBundleID(profile: BaoProfile) -> String? {
        let id = assembled(profile: profile).bundle
        return id.isEmpty ? nil : id
    }

    // MARK: Request

    public func effectiveTarget(profile: BaoProfile) -> GrantTarget {
        target == .t3 && profile.hasRemoteTarget ? .t3 : .mac
    }

    /// The policies the catalog choices put on the request, in catalog order: each entry's `name`,
    /// then its `write`. Choices for entries the profile no longer lists are ignored.
    public func chosenPolicyNames(profile: BaoProfile) -> [String] {
        let config = profile.openbao
        var names: [String] = []
        for entry in config.grantPolicies {
            switch level(of: entry) {
            case .off: break
            case .read: names.append(entry.name)
            case .readWrite: names.append(entry.name); names.append(entry.write)
            case .writeOnly: names.append(entry.write)
            }
        }
        for name in extraPolicies where !names.contains(name) { names.append(name) }
        return names
    }

    /// What goes on the request: the chosen policies, or with none chosen the profile's no-secrets
    /// policy when it has one.
    public func policyNames(profile: BaoProfile) -> [String] {
        let names = chosenPolicyNames(profile: profile)
        if names.isEmpty, !profile.openbao.noSecretsPolicy.isEmpty {
            return [profile.openbao.noSecretsPolicy]
        }
        return names
    }

    /// True when the request will carry the no-secrets policy and nothing else.
    public func carriesNoSecrets(profile: BaoProfile) -> Bool {
        let config = profile.openbao
        return config.usesCustomPolicies && !config.noSecretsPolicy.isEmpty
            && chosenPolicyNames(profile: profile).isEmpty
    }

    /// The chosen SSH hosts that the profile lists, in the profile's order. Empty for a local grant.
    public func selectedHosts(profile: BaoProfile) -> [String] {
        guard effectiveTarget(profile: profile) == .t3 else { return [] }
        return profile.openbao.ssh.hosts.map(\.name).filter { sshHosts.contains($0) }
    }

    /// The chosen credential extensions that the profile enables, in the profile's order.
    public func selectedExtensionIDs(profile: BaoProfile) -> [String] {
        profile.openbao.enabledExtensions.map(\.id).filter { extensions.contains($0) }
    }

    /// True when the person chose something besides secrets: an SSH host (remote only) or an
    /// extension. A grant with no secrets needs one of these. (The push token is a feature of
    /// profiles without a catalog, which have no no-secrets policy.)
    public func hasAccessBesidesSecrets(profile: BaoProfile) -> Bool {
        !selectedHosts(profile: profile).isEmpty || !selectedExtensionIDs(profile: profile).isEmpty
    }

    /// The request the composer stands for, built with the same type a deep link produces, not yet
    /// validated. Lists follow the profile's order.
    public func assembled(profile: BaoProfile) -> GrantRequest {
        let config = profile.openbao
        let remote = effectiveTarget(profile: profile) == .t3
        let catalog = config.usesCustomPolicies
        var request = GrantRequest(
            target: remote ? .t3 : .mac,
            hours: min(max(hours, 1), config.maxHours),
            write: catalog ? false : write,
            keys: catalog ? [] : config.keys.map(\.name).filter { keys.contains($0) },
            sshHosts: selectedHosts(profile: profile),
            push: remote && !catalog ? push : false,
            customPolicies: catalog ? policyNames(profile: profile) : [],
            why: why,
            extensions: selectedExtensionIDs(profile: profile),
            command: selectedHosts(profile: profile).isEmpty ? "" : command.trimmingCharacters(in: .whitespaces)
        )
        if let bundleID, bundleScopeMatches(request, bundleID: bundleID, profile: profile) {
            request.bundle = bundleID
        }
        return request
    }

    private func bundleScopeMatches(_ request: GrantRequest, bundleID: String, profile: BaoProfile) -> Bool {
        guard let bundle = profile.openbao.bundle(withID: bundleID),
              let scope = try? GrantRequest.bundleScope(bundle, profile: profile) else { return false }
        // Compared as sets: the composer lists policies in catalog order, a bundle in its own.
        return Set(request.customPolicies) == Set(scope.customPolicies)
            && Set(request.sshHosts) == Set(scope.sshHosts)
            && request.command == scope.command
            && request.push == scope.push
            && Set(request.extensions) == Set(scope.extensions)
    }

    /// Why the composer can't be reviewed yet, or nil when it can. The audit reason is not part of
    /// this: `review` checks it.
    public func problem(profile: BaoProfile) -> GrantComposerProblem? {
        let config = profile.openbao
        if config.usesCustomPolicies {
            if chosenPolicyNames(profile: profile).isEmpty {
                // Without a no-secrets policy, today's rule holds: at least one policy.
                guard !config.noSecretsPolicy.isEmpty else { return .nothingSelected }
                guard hasAccessBesidesSecrets(profile: profile) else {
                    return .nothingSelected
                }
            }
        }
        do {
            try assembled(profile: profile).validateScope(against: profile)
            return nil
        } catch let error as GrantRequestError {
            return .invalid(error)
        } catch {
            return .invalid(.invalidCommand(error.localizedDescription))
        }
    }

    public func canReview(profile: BaoProfile) -> Bool {
        problem(profile: profile) == nil
    }

    /// Builds the request and validates it with every rule of the profile, the audit reason
    /// included. It throws instead of returning a request that wouldn't be accepted.
    public func review(profile: BaoProfile) throws -> GrantRequest {
        if let problem = problem(profile: profile) {
            switch problem {
            case .nothingSelected: throw GrantRequestError.emptyPolicies
            case let .invalid(error): throw error
            }
        }
        let request = assembled(profile: profile)
        try request.validate(against: profile)
        return request
    }

    public func isElevated(profile: BaoProfile) -> Bool {
        guard problem(profile: profile) != .nothingSelected else {
            return !selectedHosts(profile: profile).isEmpty
        }
        return assembled(profile: profile).isElevated(profile: profile)
    }

    // MARK: Command field

    public func commandField(profile: BaoProfile) -> GrantCommandField {
        guard !selectedHosts(profile: profile).isEmpty else { return .hidden }
        switch profile.openbao.ssh.commands {
        case .off: return .hidden
        case .allowed: return .optional
        case .required: return .required
        }
    }

    /// The core's reason the typed command can't be used, or nil. Empty is only a problem when the
    /// profile requires a command; that case is explained by the field itself.
    public func commandMessage(profile: BaoProfile) -> String? {
        guard commandField(profile: profile) != .hidden else { return nil }
        let trimmed = command.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }
        guard let problem = ScopedGrantRules.commandProblem(trimmed) else { return nil }
        return GrantRequestError.invalidCommand(problem.message).errorDescription
    }

    /// Turns what a keyboard may have substituted back into the characters a command is made of,
    /// drops a trailing line break, and joins pasted lines with a space so a command stays one line.
    public static func cleanedCommandInput(_ raw: String) -> String {
        var text = raw
        for (smart, plain) in [
            ("\u{201C}", "\""), ("\u{201D}", "\""), ("\u{201E}", "\""),
            ("\u{2018}", "'"), ("\u{2019}", "'"), ("\u{201A}", "'"),
            ("\u{2014}", "--"), ("\u{2013}", "-"), ("\u{2212}", "-"),
            ("\u{2026}", "..."), ("\u{00A0}", " ")
        ] {
            text = text.replacingOccurrences(of: smart, with: plain)
        }
        // A trailing line break is Return (or a copied line's end), not part of the command.
        while let last = text.last, last.isNewline { text.removeLast() }
        for newline in ["\r\n", "\n", "\r"] {
            text = text.replacingOccurrences(of: newline, with: " ")
        }
        return text
    }
}
