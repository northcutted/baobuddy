import Foundation

/// Generates tailored AI agent rules (`AGENTS.md` / `CLAUDE.md`), MCP client configurations,
/// and canonical `baobuddy://grant` deep links so agents can request hardware-approved grants safely.
public enum BaoAgentPrompts {
    /// Builds a percent-encoded `baobuddy://grant?...` deep link for a validated request.
    /// Carries stable `profile_id` and `remote_target_id` alongside canonical endpoint/mount hints
    /// so same-device links never suffer name collisions and cross-device links resolve safely.
    public static func buildGrantDeepLink(profile: BaoProfile, request: GrantRequest) -> String {
        var components = URLComponents()
        components.scheme = "baobuddy"
        components.host = "grant"
        var items: [URLQueryItem] = []
        if !profile.id.isEmpty {
            items.append(URLQueryItem(name: "profile_id", value: profile.id))
        }
        if !profile.displayName.isEmpty {
            items.append(URLQueryItem(name: "profile", value: profile.displayName))
        }
        items.append(URLQueryItem(name: "server", value: profile.openbao.normalizedBaseEndpoint))
        items.append(URLQueryItem(name: "mount", value: profile.openbao.jwtAuth.mount))
        let ns = profile.openbao.namespace.trimmingCharacters(in: .whitespacesAndNewlines)
        items.append(URLQueryItem(name: "namespace", value: ns))
        items.append(URLQueryItem(name: "issuer_binding", value: profile.openbao.issuerBindingKey))
        items.append(URLQueryItem(name: "target", value: request.target == .t3 ? "remote" : "local"))
        if request.target == .t3, profile.hasRemoteTarget {
            items.append(URLQueryItem(name: "remote_target_id", value: profile.t3Granter.id))
            items.append(URLQueryItem(name: "remote_target", value: profile.targetDisplayName))
            items.append(URLQueryItem(name: "remote_ssh", value: profile.t3Granter.sshDestination))
            let hostKeyFP = profile.t3Granter.hostKeyFingerprint
            if !hostKeyFP.isEmpty {
                items.append(URLQueryItem(name: "remote_host_key_fp", value: hostKeyFP))
            }
        }
        components.queryItems = items
        // The request text can carry a command with `&`, `=`, `+`, `%`, quotes or `;`. URLComponents
        // leaves some of those unescaped in a query value, so `r` is escaped here, leaving only
        // letters, digits and `-._~`, and added after the other items.
        let query = (components.percentEncodedQuery.map { $0 + "&" } ?? "") + "r=" + percentEncodeStrictly(request.canonicalText)
        components.percentEncodedQuery = query
        return components.string ?? "baobuddy://grant"
    }

    /// Percent-encodes everything except RFC 3986 unreserved characters (`A-Za-z0-9-._~`).
    static func percentEncodeStrictly(_ text: String) -> String {
        let unreserved = CharacterSet(charactersIn: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~")
        return text.addingPercentEncoding(withAllowedCharacters: unreserved) ?? ""
    }

    /// Generates a drop-in `.mcp.json` / Claude Code / Cursor MCP configuration snippet.
    public static func renderMCPConfigJSON(
        binaryPath: String = "/Applications/BaoBuddyHelper.app/Contents/MacOS/BaoBuddyHelper"
    ) -> String {
        """
        {
          "mcpServers": {
            "baobuddy": {
              "command": "\(binaryPath)",
              "args": ["mcp"]
            }
          }
        }
        """
    }

    /// Generates a drop-in OpenAI Codex `config.toml` MCP block.
    public static func renderCodexMCPConfigTOML(
        binaryPath: String = "/Applications/BaoBuddyHelper.app/Contents/MacOS/BaoBuddyHelper"
    ) -> String {
        """
        [mcp_servers.baobuddy]
        command = "\(binaryPath)"
        args = ["mcp"]
        tool_timeout_sec = 120
        """
    }

    /// Lines that describe a profile's policy catalog, patterns, bundles, no-secrets policy and
    /// fixed-command setting, for the agent rules file.
    static func catalogSection(_ profile: BaoProfile) -> String {
        let config = profile.openbao
        var lines: [String] = []
        func describe(_ policy: BaoBuddyPolicy) -> String {
            var text = "`\(policy.name)`"
            if !policy.path.isEmpty { text += " (covers `\(policy.path)`)" }
            if !policy.write.isEmpty { text += ", write variant `\(policy.write)` *(elevated)*" }
            if policy.elevated { text += " *(elevated)*" }
            return text
        }
        let groups = Dictionary(grouping: config.grantPolicies, by: \.group)
        let groupNames = config.grantPolicies.map(\.group).reduce(into: [String]()) { names, group in
            if !names.contains(group) { names.append(group) }
        }
        if groups.keys.contains(where: { !$0.isEmpty }) {
            lines.append("- Available policies, by group (a policy name is read access; a write variant is a separate policy and always elevated; \"read and write\" means naming both):")
            for group in groupNames {
                let entries = (groups[group] ?? []).map(describe).joined(separator: ", ")
                lines.append("  - \(group.isEmpty ? "ungrouped" : group): \(entries)")
            }
        } else {
            lines.append("- Available policies: \(config.grantPolicies.map(describe).joined(separator: ", ")). A write variant is a separate policy and always elevated; \"read and write\" means naming both.")
        }
        if !config.grantPolicyPatterns.isEmpty {
            let patterns = config.grantPolicyPatterns.map { "`\($0)`" }.joined(separator: ", ")
            lines.append("- Policies matching \(patterns) may also be named, one per stored item. The approval screen flags them as not in the catalog and marks the request elevated; the server decides whether they exist.")
        }
        if !config.noSecretsPolicy.isEmpty {
            lines.append("- `policies: [\"none\"]` selects the no-secrets policy `\(config.noSecretsPolicy)`, which grants nothing. Use it when you only need `ssh`, a GitHub push token or an extension, and no secret; it can't be requested alone.")
        }
        if !config.bundles.isEmpty {
            lines.append("- Bundles (pass `bundle` with an id, plus at most `hours` and `why`):")
            for bundle in config.bundles {
                let note = bundle.description.isEmpty ? "" : ": \(bundle.description)"
                lines.append("  - `\(bundle.id)` — \(bundle.displayLabel)\(note) (`\(bundle.request)`)")
            }
        }
        if !config.ssh.hosts.isEmpty {
            let hosts = config.ssh.hosts.map { "`\($0.name)`" }.joined(separator: ", ")
            switch config.ssh.commands {
            case .allowed:
                lines.append("- SSH hosts \(hosts). Pass `command` to limit the certificate to that one command (printable ASCII, at most 256 bytes) instead of a shell. A command limits what is started, not what that program can do: `docker exec -it x sh` is a shell.")
            case .required:
                lines.append("- SSH hosts \(hosts). Every SSH request needs a `command`; this profile never grants shells. A command limits what is started, not what that program can do.")
            case .off:
                lines.append("- SSH hosts \(hosts). Fixed commands are turned off, so SSH grants are shells.")
            }
        }
        return lines.joined(separator: "\n")
    }

    /// Generates a tailored `AGENTS.md` / `CLAUDE.md` rule block for an active profile (or generic defaults).
    public static func renderAgentsMarkdown(profile: BaoProfile? = nil) -> String {
        let serverLine: String
        let policySection: String
        let auditNote: String
        let remoteNote: String

        if let profile {
            let nsSuffix = profile.openbao.namespace.isEmpty ? "" : " (namespace `\(profile.openbao.namespace)`)"
            serverLine = "Active OpenBao / Vault server: **\(profile.displayName)** (`\(profile.openbao.address)`)\(nsSuffix)."

            if profile.openbao.usesCustomPolicies {
                policySection = Self.catalogSection(profile)
            } else {
                policySection = "- Standard policies: read (`\(profile.openbao.policies.read)`), write (`\(profile.openbao.policies.write)`)."
            }

            let audit = profile.openbao.auditPolicy
            if audit.requireReason || audit.requireReasonForElevated {
                let scope = audit.requireReason ? "all grants" : "elevated grants"
                let patternHint = audit.reasonPattern.isEmpty ? "" : " matching `\(audit.reasonPattern)`"
                auditNote = "- **Audit policy**: A clear `why` reason is **required** for \(scope)\(patternHint)."
            } else {
                auditNote = "- Always include a concise `why` reason explaining the task (for OpenBao audit logs)."
            }

            let targets = profile.configuredRemoteTargets
            if targets.isEmpty {
                remoteNote = "- Delivery target: `local` (this Mac's Keychain)."
            } else {
                let names = targets.map { "`\($0.displayName)`" }.joined(separator: ", ")
                remoteNote = "- Delivery targets: `local` (this Mac) or `remote` (\(names))."
            }
        } else {
            serverLine = "Secrets and ephemeral credentials are managed by **BaoBuddy** (OpenBao / HashiCorp Vault with Touch ID / Face ID)."
            policySection = "- Call `baobuddy_list_profiles` first to inspect available servers and policies."
            auditNote = "- Always include a concise `why` reason (or change-ticket ID) for OpenBao audit logs."
            remoteNote = "- Request only the target (`local` or `remote`) required for the current task."
        }

        let execCommand: String
        let artifactService: String
        if let profile {
            execCommand = "bao-buddy exec --profile-id \(BaoMCPServer.shellQuote(profile.id))"
            artifactService = "openbao-grant-artifact.\(profile.openbao.issuerBindingKey)"
        } else {
            execCommand = "bao-buddy exec"
            artifactService = "<openbao-grant-artifact-service-from-bao-buddy-status>"
        }

        return """
        ## Secrets & Ephemeral Access (BaoBuddy)

        \(serverLine)

        **Never ask the user to paste passwords, static Vault tokens, or API keys in chat.**
        **For a local Mac task**, check `baobuddy_list_profiles` and call `baobuddy_request_access` once when available. Give a reason and the narrowest policies or local bundle. Prefer 15 minutes for a short task. For `base_plus_keys`, omit policies and remember that keys add to the base grant. Wait for the owner to approve on the Mac or a paired iPhone on that call. Continue only on `approved: true` and `state: "ready"`. Append the trusted command to the returned `exec_prefix` argument array. Always call `baobuddy_end_access` with that `grant_id` on the same connection, even if the command fails. Verify the result. Stop on denial, timeout or error. Never substitute another grant or expose credentials.

        For shared grants, extensions and remote hosts only, follow these steps.

        1. Confirm the profile and destination.
        2. **Check status first**: Call `baobuddy_status` (or run `bao-buddy status`) before requesting a new grant.
        3. **Request the narrowest scope that does the job**: Call `baobuddy_request_grant` with the smallest set of policies and shortest duration (`hours`) needed. Prefer one item's policy over a group, read over write, a fixed `command` over a shell, and a `bundle` when one fits:
        \(policySection)
        \(auditNote)
        \(remoteNote)
        4. **Wait for human biometric approval**: BaoBuddy triggers Touch ID / Face ID (or produces a `baobuddy://` link). Never attempt to work around a missing or expired grant; call `baobuddy_wait_for_grant` or pause until the human approves.
        5. **Revoke immediately when done**: Call `baobuddy_revoke_grant` (or run `bao-buddy revoke`) as soon as the task finishes instead of leaving an active grant open until TTL expiry.
        6. **Never handle a token directly**: don't run `bao-buddy grant --on direct` or `bao-buddy personal-token`, and don't print, store, or pass tokens as arguments. Use a local grant by running the command that needs it through `\(execCommand) -- <command>`, for example `\(execCommand) -- ./check-staging`. It sets the token and server address for that command only. Extension credentials still come from `security find-generic-password -s \(artifactService) -a <deliver_as> -w`, expanded only inside the command that needs them.
        """
    }
}

// MARK: - Zero-Dependency MCP Server Core (JSON-RPC 2.0)

public struct BaoMCPStatusSnapshot: Equatable, Sendable {
    public let serverName: String
    public let namespace: String
    public let localUnavailable: Bool
    public let localActive: Bool
    public let localTTLSeconds: Int
    public let localPolicies: [String]
    public let localWhy: String
    public let remoteTargetName: String?
    public let remoteStatusText: String?

    public init(
        serverName: String,
        namespace: String = "",
        localActive: Bool,
        localUnavailable: Bool = false,
        localTTLSeconds: Int = 0,
        localPolicies: [String] = [],
        localWhy: String = "",
        remoteTargetName: String? = nil,
        remoteStatusText: String? = nil
    ) {
        self.serverName = serverName
        self.namespace = namespace
        self.localUnavailable = localUnavailable
        self.localActive = localActive
        self.localTTLSeconds = localTTLSeconds
        self.localPolicies = localPolicies
        self.localWhy = localWhy
        self.remoteTargetName = remoteTargetName
        self.remoteStatusText = remoteStatusText
    }

    static func sanitizeHostText(_ raw: String) -> String {
        let lines = raw.split(whereSeparator: \.isNewline).prefix(10).map { line in
            String(String.UnicodeScalarView(line.unicodeScalars.filter { scalar in
                switch scalar.properties.generalCategory {
                case .control, .format, .lineSeparator, .paragraphSeparator: return false
                default: return true
                }
            }).prefix(200))
        }
        return lines.joined(separator: "\n")
    }

    public func toDictionary() -> [String: Any] {
        var dict: [String: Any] = [
            "server": serverName,
            "local": [
                "active": localActive,
                "ttl_seconds": localTTLSeconds,
                "policies": localPolicies,
                "why": localWhy
            ] as [String: Any]
        ]
        if localUnavailable { dict["local"] = ["status": "unknown", "active": NSNull()] as [String: Any] }
        if !namespace.isEmpty { dict["namespace"] = namespace }
        if let remoteTargetName {
            // The remote host writes this text, so it's untrusted input to the agent: strip
            // control and formatting characters, cap its length, and label it.
            dict["remote"] = [
                "target": remoteTargetName,
                "status_reported_by_host": Self.sanitizeHostText(remoteStatusText ?? "unavailable")
            ]
        }
        return dict
    }
}

/// Platform abstraction for `BaoMCPServer` so all JSON-RPC dispatch, validation,
/// redaction, prompts, and resources are 100% unit-tested without Keychain/UI side effects.
public struct BaoMCPArgumentError: Error, LocalizedError {
    public let message: String
    public init(_ message: String) { self.message = message }
    public var errorDescription: String? { message }
}

/// What a revoke actually achieved. `revokedOnServer` is true only when OpenBao confirmed it;
/// a remote host's own report of deleting its copy isn't proof the token is dead.
public struct BaoMCPRevokeResult: Equatable, Sendable {
    public let revokedOnServer: Bool
    public let message: String
    public let warning: String?

    public init(revokedOnServer: Bool, message: String, warning: String? = nil) {
        self.revokedOnServer = revokedOnServer
        self.message = message
        self.warning = warning
    }

    public func toDictionary() -> [String: Any] {
        var dict: [String: Any] = ["revoked_on_server": revokedOnServer, "message": message]
        if let warning { dict["warning"] = warning }
        return dict
    }
}

public protocol BaoMCPBackend: Sendable {
    func listProfiles() async -> [BaoProfile]
    func activeProfile(selector: String?) async throws -> BaoProfile
    func status(profile: BaoProfile, targetScope: String, remoteTarget: String?) async -> BaoMCPStatusSnapshot
    func checkHealth(profile: BaoProfile) async throws -> ServerHealth
    func openApprovalUI(deepLink: String) async -> Bool
    func revokeGrant(profile: BaoProfile, target: GrantTarget, remoteTarget: String?) async throws -> BaoMCPRevokeResult
}

/// Least-privilege, zero-dependency MCP (Model Context Protocol) JSON-RPC 2.0 server.
///
/// Security invariants:
/// - Never returns raw OpenBao tokens, private keys, or CA PEMs in any tool or resource.
/// - A live provider must review the validated scope and require biometric approval.
///   The shared-grant path opens the approval UI or returns a link.
/// - Never mutates profiles, TLS pins, or hardware keys.
public struct BaoMCPServer: Sendable {
    public let backend: any BaoMCPBackend
    public let serverVersion: String
    private let agentAccess: (any AgentAccessProvider)?
    private let agentExecutable: String

    /// MCP protocol revisions this server implements, newest first.
    public static let supportedProtocolVersions = ["2025-06-18", "2025-03-26", "2024-11-05"]

    public init(backend: any BaoMCPBackend, serverVersion: String = "0.1.0",
                agentAccess: (any AgentAccessProvider)? = nil, agentExecutable: String = "bao-buddy") {
        self.agentExecutable = agentExecutable
        self.agentAccess = agentAccess
        self.backend = backend
        self.serverVersion = serverVersion
    }

    /// Handles a single JSON-RPC 2.0 request line and returns an optional response JSON object.
    /// Returns `nil` for JSON-RPC notifications (messages without an `id`).
    public func handleLine(_ line: String) async -> String? {
        let trimmed = line.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }
        guard let data = trimmed.data(using: .utf8),
              let parsed = try? JSONSerialization.jsonObject(with: data) else {
            return encodeJSON(errorResponse(id: NSNull(), code: -32700, message: "Parse error"))
        }
        guard let object = parsed as? [String: Any] else {
            return encodeJSON(errorResponse(id: NSNull(), code: -32600, message: "Invalid Request: batch requests aren't supported"))
        }

        let id = object["id"]
        guard let method = object["method"] as? String else {
            guard let id else { return nil }
            return encodeJSON(errorResponse(id: id, code: -32600, message: "Invalid Request: missing method"))
        }
        let params = object["params"] as? [String: Any] ?? [:]

        // Notifications have no `id` and expect no response.
        if id == nil {
            return nil
        }
        let reqID = id ?? NSNull()

        let response: [String: Any]
        switch method {
        case "initialize":
            // Answer with the client's version only if this server implements it; otherwise offer
            // the newest one it does, and the client decides whether to continue.
            let requested = params["protocolVersion"] as? String ?? ""
            let negotiated = Self.supportedProtocolVersions.contains(requested)
                ? requested
                : Self.supportedProtocolVersions[0]
            response = successResponse(id: reqID, result: [
                "protocolVersion": negotiated,
                "capabilities": [
                    "tools": ["listChanged": false],
                    "resources": ["subscribe": false, "listChanged": false],
                    "prompts": ["listChanged": false]
                ],
                "serverInfo": [
                    "name": "baobuddy",
                    "version": serverVersion
                ]
            ])
        case "ping":
            response = successResponse(id: reqID, result: [:])
        case "tools/list":
            response = successResponse(id: reqID, result: ["tools": Self.toolDefinitions() + (agentAccess == nil ? [] : Self.accessTools)])
        case "tools/call":
            let name = params["name"] as? String ?? ""
            let args = params["arguments"] as? [String: Any] ?? [:]
            response = await handleToolCall(id: reqID, name: name, args: args)
        case "resources/list":
            response = successResponse(id: reqID, result: ["resources": Self.resourceDefinitions()])
        case "resources/read":
            let uri = params["uri"] as? String ?? ""
            response = await handleResourceRead(id: reqID, uri: uri)
        case "prompts/list":
            response = successResponse(id: reqID, result: ["prompts": Self.promptDefinitions()])
        case "prompts/get":
            let name = params["name"] as? String ?? ""
            let rawArgs = params["arguments"] as? [String: Any] ?? [:]
            let args = rawArgs.compactMapValues { $0 as? String }
            response = await handlePromptGet(id: reqID, name: name, args: args)
        default:
            response = errorResponse(id: reqID, code: -32601, message: "Method not found: \(method)")
        }
        return encodeJSON(response)
    }

    // MARK: - Tool Execution

    private func handleToolCall(id: Any, name: String, args: [String: Any]) async -> [String: Any] {
        do {
            guard args["grant_id"] == nil || name == "baobuddy_end_access" else {
                throw BaoMCPArgumentError("Only baobuddy_end_access accepts a grant_id. Shared tools cannot manage a task grant.")
            }
            switch name {
            case "baobuddy_list_profiles":
                let profiles = await backend.listProfiles()
                let summaries = profiles.map(Self.redactedProfileSummary)
                return toolSuccess(id: id, json: ["profiles": summaries])

            case "baobuddy_status":
                let profile = try await resolveProfile(args)
                let scope = try Self.stringArg(args, "target", default: "all").lowercased()
                let snapshot = await backend.status(profile: profile, targetScope: scope, remoteTarget: nil)
                return toolSuccess(id: id, json: snapshot.toDictionary())

            case "baobuddy_health":
                let profile = try await backend.activeProfile(selector: args["profile"] as? String)
                let health = try await backend.checkHealth(profile: profile)
                return toolSuccess(id: id, json: [
                    "server": profile.displayName,
                    "address": profile.openbao.address,
                    "initialized": health.initialized,
                    "sealed": health.sealed,
                    "version": health.version,
                    "tls_pinned": profile.openbao.isTLSPinned
                ])

            case "baobuddy_request_access", "baobuddy_end_access":
                guard let agentAccess else {
                    throw BaoMCPArgumentError("This helper does not support request-specific access.")
                }
                if name == "baobuddy_end_access" {
                    guard args.count == 1, let raw = args["grant_id"] as? String, let key = UUID(uuidString: raw) else {
                        throw BaoMCPArgumentError("Pass only the grant_id returned by baobuddy_request_access.")
                    }
                    let end = await agentAccess.endAccess(id: key)
                    return toolSuccess(id: id, json: [
                        "state": end.rawValue,
                        "grant_id": key.uuidString,
                        "revoked_on_server": end == .revoked || end == .cleanupPending
                    ])
                }
                let request = try await localAccessRequest(args)
                let decision = await agentAccess.requestAccess(request)
                var result: [String: Any] = ["approved": false, "grant_id": request.id.uuidString]
                switch decision {
                case let .ready(expiresAt):
                    guard expiresAt > Date(), !Task.isCancelled else {
                        let end = await Task.detached { await agentAccess.endAccess(id: request.id) }.value
                        result["state"] = "expired_or_cancelled"
                        result["cleanup"] = end.rawValue
                        break
                    }
                    result["approved"] = true
                    result["state"] = "ready"
                    result["expires_at"] = ISO8601DateFormatter().string(from: expiresAt)
                    result["policies"] = request.grant.openBaoPolicies(profile: request.profile)
                    result["exec_prefix"] = [agentExecutable, "agent-exec", request.id.uuidString, request.profile.id, "--"]
                    result["next_step"] = "Append your trusted command to exec_prefix. Call baobuddy_end_access with grant_id when done."
                case .denied: result["state"] = "denied"
                case .timedOut: result["state"] = "timed_out"
                case .failed: result["state"] = "failed"
                case .cleanupPending: result["state"] = "cleanup_pending"
                }
                return toolSuccess(id: id, json: result)

            case "baobuddy_request_grant":
                return try await handleRequestGrant(id: id, args: args)

            case "baobuddy_wait_for_grant":
                return try await handleWaitForGrant(id: id, args: args)

            case "baobuddy_revoke_grant":
                let profile = try await resolveProfile(args)
                let target = try Self.targetArg(args, default: .mac, profile: profile)
                let result = try await backend.revokeGrant(profile: profile, target: target, remoteTarget: nil)
                return toolSuccess(id: id, json: result.toDictionary())

            default:
                return errorResponse(id: id, code: -32602, message: "Unknown tool: \(name)")
            }
        } catch {
            return toolError(id: id, message: error.localizedDescription)
        }
    }

    /// The profile named by `profile`, focused on `remote_target` when given. An unknown or
    /// ambiguous remote target is an error rather than a silent fall back to the default host.
    private func resolveProfile(_ args: [String: Any]) async throws -> BaoProfile {
        let selector = try Self.optionalStringArg(args, "profile")
        var profile = try await backend.activeProfile(selector: selector)
        if let remoteName = try Self.optionalStringArg(args, "remote_target"), !remoteName.isEmpty {
            guard let matched = try profile.resolveRemoteTarget(named: remoteName) else {
                let known = profile.configuredRemoteTargets.map { "\($0.displayName) [\($0.id)]" }.joined(separator: ", ")
                throw BaoMCPArgumentError("remote_target '\(remoteName)' isn't configured (configured: \(known.isEmpty ? "none" : known))")
            }
            profile = profile.focusing(remoteTarget: matched)
        }
        return profile
    }

    /// Use the same parser as the device. Never turn an empty list or a special selector
    /// such as "all" into a broader set of policies than the caller actually named.
    private func localAccessRequest(_ args: [String: Any]) async throws -> AgentAccessRequest {
        guard Set(args.keys).isSubset(of: Self.accessFields.keys), !args.values.contains(where: { $0 is NSNull }) else {
            throw BaoMCPArgumentError("Use only the documented local access fields.")
        }
        let profile = try await resolveProfile(args)
        let why = try Self.stringArg(args, "why", default: "")
        guard !why.isEmpty, GrantRequest.sanitizeWhy(why) == why else {
            throw BaoMCPArgumentError("Use a short, plain audit reason of up to 120 characters.")
        }
        // The link parser treats these as shorthand for a selection, including all keys.
        let selectors = ["all", "none", "yes", "no", "0", "1"]
        var words: [String] = []
        if let bundle = try Self.optionalStringArg(args, "bundle") {
            guard ProfileText.isIdentifier(bundle), args["policies"] == nil, args["keys"] == nil, args["write"] == nil else {
                throw BaoMCPArgumentError("Combine a bundle only with profile, duration and why.")
            }
            words.append("BUNDLE=\(bundle)")
        } else if profile.openbao.usesCustomPolicies {
            let names = try Self.stringArrayArg(args, "policies")
            guard !names.isEmpty, args["keys"] == nil, args["write"] == nil,
                  names.allSatisfy({ ProfileText.isIdentifier($0) && !selectors.contains($0.lowercased()) }) else {
                throw BaoMCPArgumentError("Name specific policies or one bundle for this profile.")
            }
            words.append("POLICIES=" + names.joined(separator: ","))
        } else {
            let keys = try Self.stringArrayArg(args, "keys")
            guard args["policies"] == nil, keys.allSatisfy({ ProfileText.isIdentifier($0) && !selectors.contains($0.lowercased()) }) else {
                throw BaoMCPArgumentError("Use write and keys for this profile.")
            }
            if try Self.boolArg(args, "write", default: false) { words.append("WRITE=1") }
            if !keys.isEmpty { words.append("KEYS=" + keys.joined(separator: ",")) }
        }
        let minutes = try Self.intArg(args, "minutes", default: 0)
        if args["minutes"] != nil {
            guard args["hours"] == nil, [15, 30, 45].contains(minutes) else {
                throw BaoMCPArgumentError("Choose 15, 30 or 45 minutes, or use hours alone.")
            }
            words.append("HOURS=1")
        } else if args["hours"] != nil || args["bundle"] == nil {
            let hours = try Self.intArg(args, "hours", default: 1)
            words.append("HOURS=\(hours)")
        }
        words.append("WHY=" + why)
        let grant = try GrantRequest.parse(requestString: words.joined(separator: " "), target: .mac,
                                           profile: profile, allowUncataloguedPolicies: false)
        return try AgentAccessRequest(profile: profile, grant: grant, minutes: minutes == 0 ? nil : minutes)
    }

    private func handleRequestGrant(id: Any, args: [String: Any]) async throws -> [String: Any] {
        let profile = try await resolveProfile(args)
        let target = try Self.targetArg(args, default: profile.hasRemoteTarget ? .t3 : .mac, profile: profile)
        let hoursGiven = args["hours"] != nil && !(args["hours"] is NSNull)
        let hours = try Self.intArg(args, "hours", default: 2)
        let write = try Self.boolArg(args, "write", default: false)
        let policies = try Self.stringArrayArg(args, "policies")
        let keys = try Self.stringArrayArg(args, "keys")
        let sshHosts = try Self.stringArrayArg(args, "ssh")
        let extensionIDs = try Self.stringArrayArg(args, "extensions")
        let why = try Self.stringArg(args, "why", default: "")
        let bundleID = try Self.stringArg(args, "bundle", default: "").trimmingCharacters(in: .whitespacesAndNewlines)
        let command = try Self.stringArg(args, "command", default: "").trimmingCharacters(in: .whitespacesAndNewlines)
        let mode = try Self.stringArg(args, "mode", default: "open_ui").lowercased()

        let request: GrantRequest
        var requestedPolicies = policies
        if !bundleID.isEmpty {
            // A bundle is a pre-written scope: it stands alone, with at most hours and why.
            guard ProfileText.isIdentifier(bundleID) else {
                throw BaoMCPArgumentError("bundle must be one of the profile's bundle ids")
            }
            if !policies.isEmpty || write || !keys.isEmpty || !sshHosts.isEmpty || !extensionIDs.isEmpty || !command.isEmpty {
                throw BaoMCPArgumentError("bundle can only be combined with hours and why")
            }
            var text = "BUNDLE=\(bundleID)"
            if hoursGiven { text += " HOURS=\(hours)" }
            if !why.isEmpty { text += " WHY=\(why)" }
            request = try GrantRequest.parse(requestString: text, target: target, profile: profile, allowUncataloguedPolicies: false)
            requestedPolicies = []
        } else {
            // Same rule as deep links: an agent may only name policies the catalog lists or its
            // patterns match. `none` is the profile's no-secrets policy; `all` and the like are not
            // available to an agent, which should ask for the narrowest scope.
            var customPolicies: [String] = []
            if !policies.isEmpty {
                guard profile.openbao.usesCustomPolicies else {
                    throw GrantRequestError.policiesNeedCatalog
                }
                for name in policies where name.lowercased() != "none" && !ProfileText.isIdentifier(name) {
                    throw GrantRequestError.unknownPolicy(name, profile.openbao.grantPolicies.map(\.name))
                }
                if policies.contains(where: { $0.lowercased() == "none" }) {
                    guard !profile.openbao.noSecretsPolicy.isEmpty else {
                        throw GrantRequestError.noSecretsNotConfigured
                    }
                }
                for name in policies where ["all", "yes", "no"].contains(name.lowercased()) {
                    throw GrantRequestError.unknownPolicy(name, profile.openbao.grantPolicies.map(\.name))
                }
                customPolicies = try GrantRequest.resolvePolicyNames(policies.joined(separator: ","), profile: profile)
            }
            request = GrantRequest(
                target: target,
                hours: hours,
                write: write,
                keys: keys,
                sshHosts: sshHosts,
                push: false,
                customPolicies: customPolicies,
                why: why,
                extensions: extensionIDs,
                command: command
            )
            try request.validate(against: profile)
        }

        let deepLink = BaoAgentPrompts.buildGrantDeepLink(profile: profile, request: request)
        var openedUI = false
        if mode != "link_only" {
            openedUI = await backend.openApprovalUI(deepLink: deepLink)
        }

        var cliParts = ["bao-buddy", "grant"]
        if !profile.id.isEmpty {
            cliParts += ["--profile-id", profile.id]
        } else if !profile.displayName.isEmpty {
            cliParts += ["--profile", profile.displayName]
        }
        cliParts += ["--on", target == .t3 ? "remote" : "local"]
        if bundleID.isEmpty || hoursGiven { cliParts += ["--hours", "\(request.hours)"] }
        if target == .t3, profile.hasRemoteTarget {
            cliParts += ["--target-id", profile.t3Granter.id]
            cliParts += ["--target-ssh", profile.t3Granter.sshDestination]
            let hostKeyFP = profile.t3Granter.hostKeyFingerprint
            if !hostKeyFP.isEmpty {
                cliParts += ["--target-host-key-fp", hostKeyFP]
            }
        }
        if !bundleID.isEmpty { cliParts += ["--bundle", request.bundle] }
        if !requestedPolicies.isEmpty { cliParts += ["--policies", requestedPolicies.joined(separator: ",")] }
        if write { cliParts += ["--write", "1"] }
        if !keys.isEmpty { cliParts += ["--keys", keys.joined(separator: ",")] }
        if !sshHosts.isEmpty { cliParts += ["--ssh", sshHosts.joined(separator: ",")] }
        if !extensionIDs.isEmpty { cliParts += ["--ext", extensionIDs.joined(separator: ",")] }
        // `--cmd=<text>` keeps a command that starts with `-` from being read as another flag.
        if !request.command.isEmpty { cliParts += ["--cmd=\(request.command)"] }
        if !request.why.isEmpty { cliParts += ["--why", request.why] }

        return toolSuccess(id: id, json: [
            "approval_required": true,
            "opened_ui": openedUI,
            "profile_id": profile.id,
            "server": profile.displayName,
            "target": target == .t3 ? profile.targetDisplayName : "This Mac",
            "target_id": target == .t3 ? profile.t3Granter.id : "local",
            "elevated": request.isElevated(profile: profile),
            "summary": request.summary(profile: profile),
            "policies": request.openBaoPolicies(profile: profile),
            "uncatalogued_policies": request.uncataloguedPolicies(profile: profile),
            "bundle": request.bundle,
            "command": request.command,
            "deep_link": deepLink,
            "cli_command": cliParts.map(Self.shellQuote).joined(separator: " "),
            "next_step": openedUI
                ? "BaoBuddy approval popover opened on this Mac. Ask the user to approve with Touch ID, or call baobuddy_wait_for_grant."
                : "Present the deep_link (for Mac/iPhone) or cli_command to the user for biometric approval, then call baobuddy_wait_for_grant."
        ])
    }

    /// Waits until a grant is active. `approved` is true only when the active grant has every
    /// policy in `policies` (if given); a grant that was already active may predate the request.
    private func handleWaitForGrant(id: Any, args: [String: Any]) async throws -> [String: Any] {
        let profile = try await resolveProfile(args)
        let target = try Self.targetArg(args, default: .mac, profile: profile)
        let wanted = Set(try Self.stringArrayArg(args, "policies"))
        let timeoutSec = max(1, min(try Self.intArg(args, "timeout_seconds", default: 60), 300))
        let deadline = Date().addingTimeInterval(TimeInterval(timeoutSec))
        let scope = target == .t3 ? "remote" : "local"

        while true {
            let snap = await backend.status(profile: profile, targetScope: scope, remoteTarget: nil)
            let isReady: Bool
            if target == .t3 {
                // The remote host's own report; it can't be checked against policies here.
                isReady = (snap.remoteStatusText ?? "").lowercased().hasPrefix("secrets: active")
            } else {
                isReady = snap.localActive && snap.localTTLSeconds > 0 && wanted.isSubset(of: Set(snap.localPolicies))
            }
            if isReady {
                var out = snap.toDictionary()
                out["approved"] = true
                out["note"] = "A grant is active. It may have been approved before this request; check its policies and TTL."
                return toolSuccess(id: id, json: out)
            }
            if Date() >= deadline {
                var out = snap.toDictionary()
                out["approved"] = false
                out["timed_out"] = true
                return toolSuccess(id: id, json: out)
            }
            try? await Task.sleep(for: .seconds(2))
        }
    }

    // MARK: - Argument parsing (wrong types are errors, not silent defaults)

    static func optionalStringArg(_ args: [String: Any], _ key: String) throws -> String? {
        guard let value = args[key], !(value is NSNull) else { return nil }
        guard let string = value as? String else {
            throw BaoMCPArgumentError("\(key) must be a string")
        }
        return string
    }

    static func stringArg(_ args: [String: Any], _ key: String, default fallback: String) throws -> String {
        try optionalStringArg(args, key) ?? fallback
    }

    static func intArg(_ args: [String: Any], _ key: String, default fallback: Int) throws -> Int {
        guard let value = args[key], !(value is NSNull) else { return fallback }
        guard let number = value as? NSNumber, CFGetTypeID(number) != CFBooleanGetTypeID(),
              let int = Int(exactly: number.doubleValue) else {
            throw BaoMCPArgumentError("\(key) must be a whole number")
        }
        return int
    }

    static func boolArg(_ args: [String: Any], _ key: String, default fallback: Bool) throws -> Bool {
        guard let value = args[key], !(value is NSNull) else { return fallback }
        guard let number = value as? NSNumber, CFGetTypeID(number) == CFBooleanGetTypeID() else {
            throw BaoMCPArgumentError("\(key) must be true or false")
        }
        return number.boolValue
    }

    static func stringArrayArg(_ args: [String: Any], _ key: String) throws -> [String] {
        guard let value = args[key], !(value is NSNull) else { return [] }
        guard let list = value as? [String] else {
            throw BaoMCPArgumentError("\(key) must be an array of strings")
        }
        return list
    }

    static func targetArg(_ args: [String: Any], default fallback: GrantTarget, profile: BaoProfile) throws -> GrantTarget {
        switch try optionalStringArg(args, "target")?.lowercased() {
        case nil, "":
            return fallback
        case "local", "mac":
            return .mac
        case "remote", "t3":
            guard profile.hasRemoteTarget else {
                throw BaoMCPArgumentError("target 'remote': \(profile.displayName) has no remote target")
            }
            return .t3
        case let other?:
            throw BaoMCPArgumentError("target must be 'local' or 'remote', not '\(other)'")
        }
    }

    /// POSIX single-quoting, so a value can never run as shell syntax when the user pastes it.
    static func shellQuote(_ word: String) -> String {
        let safe = CharacterSet(charactersIn: "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_./,=:@")
        if !word.isEmpty && word.unicodeScalars.allSatisfy({ safe.contains($0) }) {
            return word
        }
        return "'" + word.replacingOccurrences(of: "'", with: "'\\''") + "'"
    }

    // MARK: - Resources & Prompts

    private func handleResourceRead(id: Any, uri: String) async -> [String: Any] {
        switch uri {
        case "baobuddy://profiles":
            let profiles = await backend.listProfiles()
            let text = encodeJSON(["profiles": profiles.map(Self.redactedProfileSummary)])
            return successResponse(id: id, result: [
                "contents": [[
                    "uri": uri,
                    "mimeType": "application/json",
                    "text": text
                ]]
            ])
        case "baobuddy://status":
            do {
                let profile = try await backend.activeProfile(selector: nil)
                let snap = await backend.status(profile: profile, targetScope: "all", remoteTarget: nil)
                let text = encodeJSON(snap.toDictionary())
                return successResponse(id: id, result: [
                    "contents": [[
                        "uri": uri,
                        "mimeType": "application/json",
                        "text": text
                    ]]
                ])
            } catch {
                return errorResponse(id: id, code: -32000, message: error.localizedDescription)
            }
        default:
            return errorResponse(id: id, code: -32602, message: "Unknown resource URI: \(uri)")
        }
    }

    private func localAccessPrompt(id: Any, profile: BaoProfile?, _ scope: String) -> [String: Any] {
        guard let profile else {
            return errorResponse(id: id, code: -32602, message: "Choose a configured BaoBuddy profile first.")
        }
        let text = """
        \(scope)
        For this Mac, check baobuddy_list_profiles and call baobuddy_request_access once with profile ID \(profile.id), scope and reason.
        Only continue on approved=true. Append the trusted command to the exec_prefix argument array.
        Always call baobuddy_end_access with that grant_id when done, including on command failure.
        Stop on denial, timeout or error. Never substitute a shared grant or display secrets.
        """
        return promptSuccess(id: id, description: "Request and end local task access", text: text)
    }

    private func handlePromptGet(id: Any, name: String, args: [String: String]) async -> [String: Any] {
        let server = args["server"] ?? ""
        let profile = try? await backend.activeProfile(selector: server.isEmpty ? nil : server)

        switch name {
        case "request-readonly-access":
            let why = args["why"] ?? "read-only investigation"
            if agentAccess != nil {
                return localAccessPrompt(id: id, profile: profile, "Request the narrowest read-only access for one hour. Reason supplied by caller — \(why)")
            }
            let text = """
            Check active BaoBuddy grant status with `baobuddy_status`. If no read-only grant is active, call `baobuddy_request_grant` with minimal read-only policies for 1 hour and reason "\(why)". Never ask the user for raw tokens or passwords. When finished, call `baobuddy_revoke_grant`.
            """
            return promptSuccess(id: id, description: "Request minimal read-only OpenBao/Vault access", text: text)

        case "request-elevated-deploy":
            let policies = args["policies"] ?? "deploy"
            let ticket = args["ticket"] ?? "<CHANGE-TICKET>"
            let hours = args["hours"] ?? "1"
            if agentAccess != nil {
                return localAccessPrompt(id: id, profile: profile, "Confirm the plan with the user first. Requested policies [\(policies)] for \(hours)h. Ticket — \(ticket)")
            }
            let text = """
            Prepare an elevated BaoBuddy grant request for policies [\(policies)], duration \(hours)h, with audit reason "\(ticket)". First verify what changes will be applied, then call `baobuddy_request_grant` and wait for human Touch ID / Face ID approval. Immediately call `baobuddy_revoke_grant` after the deployment finishes.
            """
            return promptSuccess(id: id, description: "Request audited elevated access for a deployment", text: text)

        case "finish-and-revoke":
            let target = args["target"] ?? "local"
            if agentAccess != nil, target == "local" || target == "mac" {
                let text = "End the task grant with baobuddy_end_access and its grant_id on this connection. Check state and revoked_on_server. If the ID is missing, stop. Use baobuddy_revoke_grant only for an explicitly requested shared grant."
                return promptSuccess(id: id, description: "End local task access", text: text)
            }
            let text = "Verify no remaining commands need OpenBao secrets, then call `baobuddy_revoke_grant` for target `\(target)` and confirm revocation."
            return promptSuccess(id: id, description: "Revoke active grant immediately upon task completion", text: text)

        case "agents-md-rule":
            let rule = BaoAgentPrompts.renderAgentsMarkdown(profile: profile)
            return promptSuccess(id: id, description: "Drop-in AGENTS.md / CLAUDE.md rule tailored to your server", text: rule)

        default:
            return errorResponse(id: id, code: -32602, message: "Unknown prompt: \(name)")
        }
    }

    // MARK: - Schema Definitions

    private static func redactedProfileSummary(_ profile: BaoProfile) -> [String: Any] {
        var dict: [String: Any] = [
            "id": profile.id,
            "name": profile.displayName,
            "address": profile.openbao.address,
            "tls_pinned": profile.openbao.isTLSPinned,
            "max_hours": profile.openbao.maxHours,
            "local_access_scope": profile.openbao.usesCustomPolicies ? "policies" : "base_plus_keys",
            "remote_targets": profile.configuredRemoteTargets.map(\.displayName),
            "remote_target_details": profile.configuredRemoteTargets.map { [
                "id": $0.id,
                "name": $0.displayName,
                "host": $0.host,
                "port": $0.port
            ] as [String: Any] }
        ]
        if !profile.openbao.namespace.isEmpty {
            dict["namespace"] = profile.openbao.namespace
        }
        if profile.openbao.usesCustomPolicies {
            dict["policies"] = profile.openbao.grantPolicies.map { policy -> [String: Any] in
                var entry: [String: Any] = [
                    "name": policy.name,
                    "label": policy.displayLabel,
                    "elevated": policy.elevated
                ]
                if !policy.group.isEmpty { entry["group"] = policy.group }
                if !policy.write.isEmpty { entry["write_policy"] = policy.write }
                if !policy.path.isEmpty { entry["path"] = policy.path }
                return entry
            }
            if !profile.openbao.grantPolicyPatterns.isEmpty {
                dict["policy_patterns"] = profile.openbao.grantPolicyPatterns
            }
            if !profile.openbao.noSecretsPolicy.isEmpty {
                dict["no_secrets_policy"] = profile.openbao.noSecretsPolicy
            }
            if !profile.openbao.bundles.isEmpty {
                dict["bundles"] = profile.openbao.bundles.map { [
                    "id": $0.id,
                    "label": $0.displayLabel,
                    "description": $0.description,
                    "request": $0.request
                ] as [String: Any] }
            }
        } else {
            dict["keys"] = profile.openbao.keys.map(\.name)
            dict["policies"] = [
                ["name": profile.openbao.policies.read, "label": "Read", "elevated": false],
                ["name": profile.openbao.policies.write, "label": "Write", "elevated": true]
            ]
        }
        if !profile.openbao.ssh.hosts.isEmpty {
            dict["ssh"] = [
                "commands": profile.openbao.ssh.commands.rawValue,
                "hosts": profile.openbao.ssh.hosts.map { ["name": $0.name, "user": $0.user] }
            ] as [String: Any]
        }
        let extensions = profile.openbao.enabledExtensions
        if !extensions.isEmpty {
            dict["credential_extensions"] = extensions.map { [
                "id": $0.id,
                "label": $0.displayLabel,
                "endpoint": $0.endpoint,
                "deliver_as": $0.deliverAs,
                "elevated": $0.elevated
            ] as [String: Any] }
        }
        let audit = profile.openbao.auditPolicy
        if !audit.isEmpty {
            dict["audit_policy"] = [
                "require_reason": audit.requireReason,
                "require_reason_for_elevated": audit.requireReasonForElevated,
                "reason_pattern": audit.reasonPattern,
                "reason_placeholder": audit.reasonPlaceholder
            ] as [String: Any]
        }
        return dict
    }

    private static var accessFields: [String: Any] {
        [
            "profile": ["type": "string", "description": "Saved local profile name or ID."],
            "why": ["type": "string", "minLength": 1, "maxLength": 120],
            "minutes": ["type": "integer", "enum": [15, 30, 45], "description": "For short tasks. Omit hours."],
            "hours": ["type": "integer", "minimum": 1, "description": "Defaults to one hour or the saved bundle duration."],
            "policies": ["type": "array", "minItems": 1, "items": ["type": "string"]],
            "bundle": ["type": "string", "description": "One saved local scope in place of policies, write and keys."],
            "write": ["type": "boolean", "description": "Only for a profile without a policy catalog."],
            "keys": ["type": "array", "items": ["type": "string"], "description": "Adds restricted keys to the base grant on a profile without a catalog."]
        ]
    }

    private static var accessTools: [[String: Any]] {
        [
            [
                "name": "baobuddy_request_access",
                "description": "Preferred for a local Mac task. Check baobuddy_list_profiles. Use exact policies or one local bundle. For base_plus_keys omit policies. Waits for review and Touch ID. Append trusted command arguments to exec_prefix only when approved is true. Always end this grant with baobuddy_end_access. Stop on denial or error. No remote delivery or extensions.",
                "inputSchema": ["type": "object", "properties": accessFields, "additionalProperties": false, "required": ["why"]]
            ],
            [
                "name": "baobuddy_end_access",
                "description": "End only the specified task grant on this MCP connection. Check state and revoked_on_server.",
                "inputSchema": ["type": "object", "properties": ["grant_id": ["type": "string", "format": "uuid"]],
                                "additionalProperties": false, "required": ["grant_id"]]
            ]
        ]
    }

    private static func toolDefinitions() -> [[String: Any]] {
        [
            [
                "name": "baobuddy_list_profiles",
                "description": "List configured OpenBao / HashiCorp Vault servers, namespaces, available policies (with elevated flags), audit reason rules, and remote targets. Returns zero secrets.",
                "inputSchema": ["type": "object", "properties": [:] as [String: Any]]
            ],
            [
                "name": "baobuddy_status",
                "description": "Check shared local or remote grants, remaining TTL and policies. This cannot confirm a task grant. Never returns raw tokens.",
                "inputSchema": [
                    "type": "object",
                    "properties": [
                        "profile": ["type": "string", "description": "Optional server profile name"],
                        "target": ["type": "string", "enum": ["all", "local", "remote"]],
                        "remote_target": ["type": "string", "description": "Optional remote host name when multiple targets exist"]
                    ]
                ]
            ],
            [
                "name": "baobuddy_health",
                "description": "Check OpenBao / Vault server reachability and seal status over pinned TLS.",
                "inputSchema": [
                    "type": "object",
                    "properties": [
                        "profile": ["type": "string", "description": "Optional server profile name"]
                    ]
                ]
            ],
            [
                "name": "baobuddy_request_grant",
                "description": "Request a shared Mac grant, remote delivery or extensions using Touch ID or Face ID. For a dedicated local task use baobuddy_request_access if available. Validates policies, max TTL, and audit reason rules. Ask for the narrowest scope: one item's policy before a group, read before write, a fixed command before a shell, a bundle when one fits. policies may name catalog policies, names matching the profile's policy_patterns, or none (the no-secrets policy, with ssh or extensions). Never returns raw tokens.",
                "inputSchema": [
                    "type": "object",
                    "properties": [
                        "profile": ["type": "string", "description": "Optional server profile name"],
                        "target": ["type": "string", "enum": ["local", "remote"]],
                        "remote_target": ["type": "string", "description": "Optional remote host name"],
                        "hours": ["type": "integer", "minimum": 1, "maximum": 24],
                        "policies": ["type": "array", "items": ["type": "string"]],
                        "write": ["type": "boolean"],
                        "keys": ["type": "array", "items": ["type": "string"]],
                        "ssh": ["type": "array", "items": ["type": "string"]],
                        "command": [
                            "type": "string",
                            "description": "With ssh: the one command the SSH certificate may run (printable ASCII, at most 256 bytes). It limits what is started, not what that program can do. Prefer it to a shell."
                        ],
                        "bundle": [
                            "type": "string",
                            "description": "ID of one of the profile's bundles, a pre-written scope. Combine only with hours and why."
                        ],
                        "extensions": [
                            "type": "array",
                            "items": ["type": "string"],
                            "description": "IDs of the profile's credential_extensions to mint with the grant. They're delivered to the Keychain (local) or the remote host, never returned to you."
                        ],
                        "why": ["type": "string", "description": "Audit reason or change ticket ID"],
                        "mode": ["type": "string", "enum": ["open_ui", "link_only"]]
                    ],
                    "required": ["why"]
                ]
            ],
            [
                "name": "baobuddy_wait_for_grant",
                "description": "Wait up to 300s for a shared grant. This cannot confirm a task grant. For local grants, pass the requested policies so an older grant with different policies doesn't count. A grant that was already active may predate your request.",
                "inputSchema": [
                    "type": "object",
                    "properties": [
                        "profile": ["type": "string"],
                        "target": ["type": "string", "enum": ["local", "remote"]],
                        "remote_target": ["type": "string"],
                        "policies": ["type": "array", "items": ["type": "string"]],
                        "timeout_seconds": ["type": "integer", "minimum": 1, "maximum": 300]
                    ]
                ]
            ],
            [
                "name": "baobuddy_revoke_grant",
                "description": "Revoke a shared or remote grant. For a grant_id use baobuddy_end_access on the original connection.",
                "inputSchema": [
                    "type": "object",
                    "properties": [
                        "profile": ["type": "string"],
                        "target": ["type": "string", "enum": ["local", "remote"]],
                        "remote_target": ["type": "string"]
                    ]
                ]
            ]
        ]
    }

    private static func resourceDefinitions() -> [[String: Any]] {
        [
            [
                "uri": "baobuddy://profiles",
                "name": "Configured OpenBao / Vault Servers",
                "description": "Non-secret catalog of configured servers, policies, namespaces, and audit rules.",
                "mimeType": "application/json"
            ],
            [
                "uri": "baobuddy://status",
                "name": "Active Grant Status",
                "description": "Current non-secret grant status and remaining TTL for the active server.",
                "mimeType": "application/json"
            ]
        ]
    }

    private static func promptDefinitions() -> [[String: Any]] {
        [
            [
                "name": "request-readonly-access",
                "description": "Request minimal read-only OpenBao / Vault access for investigation.",
                "arguments": [
                    ["name": "server", "description": "Optional server profile name", "required": false],
                    ["name": "why", "description": "Reason for access", "required": false]
                ]
            ],
            [
                "name": "request-elevated-deploy",
                "description": "Request an audited elevated grant with a change ticket and auto-revoke after deploy.",
                "arguments": [
                    ["name": "server", "description": "Optional server profile name", "required": false],
                    ["name": "policies", "description": "Comma-separated policy names", "required": true],
                    ["name": "ticket", "description": "Change ticket ID / reason", "required": true],
                    ["name": "hours", "description": "Duration in hours (default 1)", "required": false]
                ]
            ],
            [
                "name": "finish-and-revoke",
                "description": "Revoke active grant immediately once the task is complete.",
                "arguments": [
                    ["name": "target", "description": "local or remote", "required": false]
                ]
            ],
            [
                "name": "agents-md-rule",
                "description": "Generate a tailored AGENTS.md / CLAUDE.md rule block for your server.",
                "arguments": [
                    ["name": "server", "description": "Optional server profile name", "required": false]
                ]
            ]
        ]
    }

    // MARK: - JSON-RPC Helpers

    private func successResponse(id: Any, result: [String: Any]) -> [String: Any] {
        ["jsonrpc": "2.0", "id": id, "result": result]
    }

    private func errorResponse(id: Any, code: Int, message: String) -> [String: Any] {
        ["jsonrpc": "2.0", "id": id, "error": ["code": code, "message": message]]
    }

    private func toolSuccess(id: Any, json: [String: Any]) -> [String: Any] {
        let text = encodeJSON(json)
        return successResponse(id: id, result: [
            "content": [["type": "text", "text": text]],
            "isError": false
        ])
    }

    private func toolError(id: Any, message: String) -> [String: Any] {
        successResponse(id: id, result: [
            "content": [["type": "text", "text": message]],
            "isError": true
        ])
    }

    private func promptSuccess(id: Any, description: String, text: String) -> [String: Any] {
        successResponse(id: id, result: [
            "description": description,
            "messages": [[
                "role": "user",
                "content": ["type": "text", "text": text]
            ]]
        ])
    }

    private func encodeJSON(_ obj: [String: Any]) -> String {
        guard let data = try? JSONSerialization.data(withJSONObject: obj, options: [.sortedKeys, .withoutEscapingSlashes]),
              let str = String(data: data, encoding: .utf8) else {
            return "{}"
        }
        return str
    }
}
