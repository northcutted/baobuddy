import Foundation

/// Rules for text that comes from an imported, MDM-pushed, or hand-edited profile.
/// Profile strings reach the approval sheet, the biometric prompt, and OpenBao request paths,
/// so they must not carry control or invisible formatting characters (including bidirectional
/// overrides such as U+202E) that could make one value look like another.
public enum ProfileText {
    /// True when `value` has no control (Cc) or format (Cf) scalars, which covers bidi overrides,
    /// zero-width characters, and line breaks.
    public static func isPlain(_ value: String) -> Bool {
        value.unicodeScalars.allSatisfy { scalar in
            switch scalar.properties.generalCategory {
            case .control, .format, .lineSeparator, .paragraphSeparator:
                return false
            default:
                return true
            }
        }
    }

    /// Identifiers (policy, mount, role, key, and host names) are ASCII without spaces.
    public static func isIdentifier(_ value: String, allowSlash: Bool = false) -> Bool {
        let extra = allowSlash ? "._-@:/" : "._-@:"
        let allowed = CharacterSet(charactersIn: "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789" + extra)
        return !value.isEmpty && value.unicodeScalars.allSatisfy { allowed.contains($0) }
    }

    /// OpenBao API paths (mounts, `github_token_path`, SSH sign paths): identifier characters and
    /// '/', with no empty, '.', or '..' segments. No quotes, braces, '*', or '+', so a path can be
    /// written into generated policy HCL without changing its meaning.
    public static func isAPIPath(_ value: String) -> Bool {
        guard isIdentifier(value, allowSlash: true) else { return false }
        return !value.split(separator: "/", omittingEmptySubsequences: false)
            .contains(where: { $0.isEmpty || $0 == "." || $0 == ".." })
    }

    /// Hosts that may use plain `http://` because traffic never leaves the machine.
    public static func isLoopback(_ host: String) -> Bool {
        let lower = host.lowercased()
        return lower == "localhost" || lower == "127.0.0.1" || lower == "::1" || lower == "[::1]"
    }
}

extension BaoProfile {
    /// Validates a profile before it's imported, pushed by MDM, or saved from the editor.
    /// - `https://` only (plain `http://` is allowed for loopback addresses only, because the JWT
    ///   and grant tokens would otherwise cross the network in clear text).
    /// - Identifiers are plain ASCII; display strings have no control or invisible formatting characters.
    /// - Policy, key, and SSH host names are unique.
    /// - A configured remote target has a safe user/host/port and (with `requireHostKey`) a pinned
    ///   host key. Profiles already saved on disk are loaded with `requireHostKey: false` so local
    ///   grants keep working; the SSH clients still refuse to connect without a pin.
    public func validate(
        requireHostKey: Bool = true,
        requireTLSPinning: Bool = false,
        allowDemo: Bool = false
    ) throws {
        guard version == 1 else {
            throw ProfileError.unsupportedVersion(version)
        }
        guard let url = URL(string: openbao.address),
              let scheme = url.scheme?.lowercased(),
              let host = url.host, !host.isEmpty else {
            throw ProfileError.invalidAddress(openbao.address)
        }
        if !allowDemo {
            if id == BaoDemo.profileID {
                throw ProfileError.invalidField("id", "reserved for built-in demo mode")
            }
            if host.lowercased() == BaoDemo.serverHost {
                throw ProfileError.invalidField("openbao.address", "'\(BaoDemo.serverHost)' is reserved for built-in demo mode")
            }
        }
        if scheme == "http" {
            guard ProfileText.isLoopback(host) else {
                throw ProfileError.invalidField(
                    "openbao.address",
                    "use https:// (plain http:// would send sign-in JWTs and tokens in clear text)"
                )
            }
        } else if scheme != "https" {
            throw ProfileError.invalidAddress(openbao.address)
        }
        do {
            try OpenBaoClient.validateEndpointURL(url, allowDemo: allowDemo)
        } catch {
            throw ProfileError.invalidAddress(error.localizedDescription)
        }
        if requireTLSPinning && !openbao.isTLSPinned {
            throw ProfileError.invalidField(
                "openbao.ca_pem",
                "TLS certificate pinning is required by organization policy"
            )
        }

        func identifier(_ value: String, _ field: String, allowSlash: Bool = false, allowEmpty: Bool = false) throws {
            if allowEmpty && value.isEmpty { return }
            guard ProfileText.isIdentifier(value, allowSlash: allowSlash) else {
                throw ProfileError.invalidField(field, "'\(value)' must be ASCII letters, digits, or . _ - @ :\(allowSlash ? " /" : "")")
            }
        }
        // OpenBao API paths: identifier characters plus '/', no empty, '.', or '..' segments, and
        // no '*' or '+' (they would become globs in generated policies).
        func apiPath(_ value: String, _ field: String, allowEmpty: Bool = false) throws {
            if allowEmpty && value.isEmpty { return }
            try identifier(value, field, allowSlash: true)
            let segments = value.split(separator: "/", omittingEmptySubsequences: false)
            if segments.contains(where: { $0.isEmpty || $0 == "." || $0 == ".." }) {
                throw ProfileError.invalidField(field, "'\(value)' must be a clean relative path without empty or '..' segments")
            }
        }
        func plain(_ value: String, _ field: String) throws {
            guard ProfileText.isPlain(value) else {
                throw ProfileError.invalidField(field, "contains control or invisible formatting characters")
            }
        }

        try plain(name, "name")
        let trimmedNS = openbao.namespace.trimmingCharacters(in: .whitespacesAndNewlines)
        if !trimmedNS.isEmpty {
            try identifier(trimmedNS, "openbao.namespace", allowSlash: true)
            let segments = trimmedNS.split(separator: "/", omittingEmptySubsequences: false)
            if segments.contains(where: { $0.isEmpty || $0 == "." || $0 == ".." }) {
                throw ProfileError.invalidField(
                    "openbao.namespace",
                    "'\(trimmedNS)' must not start or end with '/' or contain '..' segments"
                )
            }
        }
        try plain(openbao.mtlsClientIdentity, "openbao.mtls_client_identity")
        try plain(openbao.auditPolicy.reasonPlaceholder, "openbao.audit_policy.reason_placeholder")
        let trimmedPattern = openbao.auditPolicy.reasonPattern.trimmingCharacters(in: .whitespacesAndNewlines)
        if !trimmedPattern.isEmpty {
            guard trimmedPattern.count <= 200 else {
                throw ProfileError.invalidField("openbao.audit_policy.reason_pattern", "pattern must be 200 characters or fewer")
            }
            try plain(trimmedPattern, "openbao.audit_policy.reason_pattern")
            do {
                _ = try NSRegularExpression(pattern: trimmedPattern)
            } catch {
                throw ProfileError.invalidField("openbao.audit_policy.reason_pattern", "invalid regular expression: \(error.localizedDescription)")
            }
        }
        let trimmedOTLP = openbao.telemetry.otlpEndpoint.trimmingCharacters(in: .whitespacesAndNewlines)
        if !trimmedOTLP.isEmpty {
            guard let otlpURL = URL(string: trimmedOTLP),
                  let otlpScheme = otlpURL.scheme?.lowercased(),
                  let otlpHost = otlpURL.host, !otlpHost.isEmpty,
                  otlpScheme == "https" || (otlpScheme == "http" && ProfileText.isLoopback(otlpHost)) else {
                throw ProfileError.invalidField("openbao.telemetry.otlp_endpoint", "must be an https:// URL (or loopback http://)")
            }
        }
        let jwt = openbao.jwtAuth
        try apiPath(jwt.mount, "jwt_auth.mount")
        try identifier(jwt.role, "jwt_auth.role")
        try identifier(jwt.subject, "jwt_auth.subject")
        try plain(jwt.issuer, "jwt_auth.issuer")
        try plain(jwt.audience, "jwt_auth.audience")
        let trimmedAudience = jwt.audience.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmedAudience.lowercased().hasPrefix("baobuddy://") {
            let expected = openbao.expectedOriginMountAudience
            guard trimmedAudience == expected else {
                throw ProfileError.invalidField(
                    "jwt_auth.audience",
                    "'\(trimmedAudience)' does not match this server deployment ('\(expected)'); leave audience empty to derive it automatically"
                )
            }
        }
        try identifier(openbao.tokenRoles.mac, "token_roles.local")
        try identifier(openbao.tokenRoles.t3, "token_roles.remote")

        let cfg = openbao.policies
        try identifier(cfg.read, "policies.read", allowEmpty: true)
        try identifier(cfg.write, "policies.write", allowEmpty: true)
        try identifier(cfg.keyPrefix, "policies.key_prefix", allowEmpty: true)
        try identifier(cfg.keyWriteSuffix, "policies.key_write_suffix", allowEmpty: true)

        // Every policy `name` and every non-empty `write` is unique across the whole catalog, ignoring
        // case, because Vault lowercases policy names and a write variant is a policy in its own right.
        var seenPolicies = Set<String>()
        for policy in openbao.grantPolicies {
            try identifier(policy.name, "grant_policies.name")
            try plain(policy.label, "grant_policies.label")
            try plain(policy.description, "grant_policies.description")
            try plain(policy.group, "grant_policies.group")
            try plain(policy.path, "grant_policies.path")
            guard policy.group.count <= ScopedGrantRules.maxGroupLength else {
                throw ProfileError.invalidField("grant_policies.group", "must be \(ScopedGrantRules.maxGroupLength) characters or fewer")
            }
            guard policy.path.count <= ScopedGrantRules.maxPathLength else {
                throw ProfileError.invalidField("grant_policies.path", "must be \(ScopedGrantRules.maxPathLength) characters or fewer")
            }
            guard !ScopedGrantRules.isReservedPolicyName(policy.name) else {
                throw ProfileError.invalidField("grant_policies.name", "'\(policy.name)' is never granted")
            }
            guard seenPolicies.insert(policy.name.lowercased()).inserted else {
                throw ProfileError.duplicateName("policy", policy.name)
            }
            if !policy.write.isEmpty {
                try identifier(policy.write, "grant_policies.write")
                guard policy.write.lowercased() != policy.name.lowercased() else {
                    throw ProfileError.invalidField("grant_policies.write", "'\(policy.write)' must differ from the policy's name")
                }
                guard !ScopedGrantRules.isReservedPolicyName(policy.write) else {
                    throw ProfileError.invalidField("grant_policies.write", "'\(policy.write)' is never granted")
                }
                guard seenPolicies.insert(policy.write.lowercased()).inserted else {
                    throw ProfileError.duplicateName("policy", policy.write)
                }
            }
        }
        try validateScopedGrantSettings(seenPolicies: seenPolicies)
        var seenKeys = Set<String>()
        for key in openbao.keys {
            try identifier(key.name, "keys.name")
            try plain(key.item, "keys.item")
            guard seenKeys.insert(key.name.lowercased()).inserted else {
                throw ProfileError.duplicateName("key", key.name)
            }
        }
        try identifier(openbao.ssh.role, "ssh.role", allowEmpty: true)
        var seenHosts = Set<String>()
        for sshHost in openbao.ssh.hosts {
            try identifier(sshHost.name, "ssh.hosts.name")
            try identifier(sshHost.user, "ssh.hosts.user")
            try identifier(sshHost.principal, "ssh.hosts.principal")
            guard seenHosts.insert(sshHost.name.lowercased()).inserted else {
                throw ProfileError.duplicateName("SSH host", sshHost.name)
            }
        }
        try apiPath(openbao.githubAppItem, "github_app_item", allowEmpty: true)
        try apiPath(openbao.githubTokenPath, "github_token_path", allowEmpty: true)
        guard (1...168).contains(openbao.maxHours) else {
            throw ProfileError.invalidField("openbao.max_hours", "must be between 1 and 168")
        }

        var seenExtensions = Set<String>()
        var seenDeliverAs = Set<String>()
        for ext in openbao.extensions {
            try identifier(ext.id, "extensions.id")
            try plain(ext.label, "extensions.label")
            try plain(ext.description, "extensions.description")
            try apiPath(ext.endpoint, "extensions.endpoint")
            // An imported profile must not be able to point an extension at the server's own
            // control plane: token creation, auth config, policy, or identity endpoints.
            let firstSegment = ext.endpoint.split(separator: "/").first.map { String($0).lowercased() } ?? ""
            if ["sys", "auth", "identity", "cubbyhole"].contains(firstSegment) {
                throw ProfileError.invalidField("extensions.endpoint", "'\(ext.endpoint)' must be a secrets engine path, not under \(firstSegment)/")
            }
            // Same filename rules as baobuddy-receiver, which writes the file.
            let fileChars = CharacterSet(charactersIn: "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-")
            guard !ext.deliverAs.isEmpty, ext.deliverAs.count <= 64,
                  ext.deliverAs.unicodeScalars.allSatisfy({ fileChars.contains($0) }),
                  !ext.deliverAs.hasPrefix("."), !ext.deliverAs.contains("..") else {
                throw ProfileError.invalidField("extensions.deliver_as", "'\(ext.deliverAs)' must be a plain filename of letters, digits, . _ -")
            }
            guard seenExtensions.insert(ext.id.lowercased()).inserted else {
                throw ProfileError.duplicateName("extension", ext.id)
            }
            if !ext.policy.isEmpty {
                try identifier(ext.policy, "extensions.policy")
                guard ext.policy != "root" else {
                    throw ProfileError.invalidField("extensions.policy", "an extension can't add the root policy")
                }
            }
            guard ext.requestBody.keys.allSatisfy({ ProfileText.isIdentifier($0) }),
                  ext.requestBody.values.allSatisfy({ ProfileText.isPlain($0) }) else {
                throw ProfileError.invalidField("extensions.request_body", "keys must be identifiers and values plain text")
            }
            guard seenDeliverAs.insert(ext.deliverAs).inserted else {
                throw ProfileError.duplicateName("extension deliver_as", ext.deliverAs)
            }
        }

        var seenRemoteNames = Set<String>()
        for target in configuredRemoteTargets {
            try plain(target.name, "remote_target.name")
            try target.validateForSSH()
            guard !requireHostKey || !target.hostKey.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
                throw ProfileError.missingHostKey
            }
            try plain(target.hostKey, "remote_target.host_key")
            let normalizedName = target.displayName.lowercased()
            guard seenRemoteNames.insert(normalizedName).inserted else {
                throw ProfileError.duplicateName("remote target", target.displayName)
            }
        }

        // Bundles are parsed last, because they name hosts, keys, policies and extensions that the
        // checks above have just confirmed.
        for bundle in openbao.bundles {
            do {
                try GrantRequest.validateBundleRequest(bundle.request, in: self)
            } catch {
                throw ProfileError.invalidField("bundles.request", "bundle '\(bundle.id)': \(error.localizedDescription)")
            }
        }
    }

    /// Patterns, the no-secrets policy, personal-token policies and bundle metadata. The names
    /// they refer to come from the catalog, whose lower-cased names and writes are `seenPolicies`.
    private func validateScopedGrantSettings(seenPolicies: Set<String>) throws {
        let config = openbao
        let hasCatalog = !config.grantPolicies.isEmpty
        if !config.grantPolicyPatterns.isEmpty || !config.noSecretsPolicy.isEmpty {
            guard hasCatalog else {
                throw ProfileError.invalidField(
                    "openbao.grant_policy_patterns",
                    "grant_policy_patterns and no_secrets_policy need a non-empty grant_policies catalog"
                )
            }
        }
        guard config.grantPolicyPatterns.count <= ScopedGrantRules.maxPatterns else {
            throw ProfileError.invalidField("openbao.grant_policy_patterns", "at most \(ScopedGrantRules.maxPatterns) patterns")
        }
        for pattern in config.grantPolicyPatterns where !ScopedGrantRules.isValidPolicyPattern(pattern) {
            throw ProfileError.invalidField(
                "openbao.grant_policy_patterns",
                "'\(pattern)' must use letters, digits, . _ - @ : and * with at least \(ScopedGrantRules.minLiteralPrefix) literal characters before the first *"
            )
        }
        if !config.noSecretsPolicy.isEmpty {
            guard ProfileText.isIdentifier(config.noSecretsPolicy) else {
                throw ProfileError.invalidField("openbao.no_secrets_policy", "'\(config.noSecretsPolicy)' must be ASCII letters, digits, or . _ - @ :")
            }
            guard !ScopedGrantRules.isReservedPolicyName(config.noSecretsPolicy) else {
                throw ProfileError.invalidField("openbao.no_secrets_policy", "'\(config.noSecretsPolicy)' is never granted")
            }
            guard !seenPolicies.contains(config.noSecretsPolicy.lowercased()) else {
                throw ProfileError.invalidField("openbao.no_secrets_policy", "'\(config.noSecretsPolicy)' must not be one of the catalog's policies")
            }
        }
        if !config.personalTokenPolicies.isEmpty {
            guard hasCatalog else {
                throw ProfileError.invalidField("openbao.personal_token_policies", "needs a non-empty grant_policies catalog")
            }
            guard config.personalTokenPolicies.count <= ScopedGrantRules.maxPersonalTokenPolicies else {
                throw ProfileError.invalidField("openbao.personal_token_policies", "at most \(ScopedGrantRules.maxPersonalTokenPolicies) policies")
            }
            for name in config.personalTokenPolicies {
                guard config.grantPolicies.contains(where: { $0.name == name || (!$0.write.isEmpty && $0.write == name) }) else {
                    throw ProfileError.invalidField("openbao.personal_token_policies", "'\(name)' isn't a policy or write policy in grant_policies")
                }
            }
        }
        guard config.bundles.count <= ScopedGrantRules.maxBundles else {
            throw ProfileError.invalidField("openbao.bundles", "at most \(ScopedGrantRules.maxBundles) bundles")
        }
        var seenBundles = Set<String>()
        for bundle in config.bundles {
            guard ProfileText.isIdentifier(bundle.id) else {
                throw ProfileError.invalidField("bundles.id", "'\(bundle.id)' must be ASCII letters, digits, or . _ - @ :")
            }
            guard ProfileText.isPlain(bundle.label), bundle.label.count <= ScopedGrantRules.maxBundleLabelLength else {
                throw ProfileError.invalidField("bundles.label", "plain text of \(ScopedGrantRules.maxBundleLabelLength) characters or fewer")
            }
            guard ProfileText.isPlain(bundle.description), bundle.description.count <= ScopedGrantRules.maxBundleDescriptionLength else {
                throw ProfileError.invalidField("bundles.description", "plain text of \(ScopedGrantRules.maxBundleDescriptionLength) characters or fewer")
            }
            guard ProfileText.isPlain(bundle.request) else {
                throw ProfileError.invalidField("bundles.request", "contains control or invisible formatting characters")
            }
            guard seenBundles.insert(bundle.id.lowercased()).inserted else {
                throw ProfileError.duplicateName("bundle", bundle.id)
            }
        }
    }
}
