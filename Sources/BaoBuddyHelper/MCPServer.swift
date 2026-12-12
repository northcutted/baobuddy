#if os(macOS)
import AppKit
import BaoBuddyCore
import Foundation

/// Runs the zero-dependency stdio MCP server (`bao-buddy mcp`) and CLI agent-prompt generator.
enum MacMCPCommand {
    static func runMCP(args: [String]) async throws {
        let opts = BaoBuddyHelperCLI.parseFlags(args)
        if opts["print-config"] != nil {
            let bin = "/Applications/BaoBuddyHelper.app/Contents/MacOS/BaoBuddyHelper"
            print("# Claude Code / Cursor / Windsurf / Antigravity (.mcp.json)")
            print(BaoAgentPrompts.renderMCPConfigJSON(binaryPath: bin))
            print("\n# OpenAI Codex (~/.codex/config.toml)")
            print(BaoAgentPrompts.renderCodexMCPConfigTOML(binaryPath: bin))
            return
        }

        let version = Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String ?? "0.1.0"
        let access = MacTaskClient()
        let server = BaoMCPServer(backend: LiveMacMCPBackend(), serverVersion: version,
                                  agentAccess: access, agentExecutable: RunningExecutable.realURL()?.path ?? "bao-buddy")
        // A closed client pipe must return a failed write so we can revoke an undelivered grant.
        _ = fcntl(STDOUT_FILENO, F_SETNOSIGPIPE, 1)
        let session = MCPLineSession(handle: { await server.handleLine($0) },
                                     finishReview: { await access.finishReview(delivered: $0) },
                                     identify: { await access.rememberClient($0) })

        // Read newline-delimited JSON-RPC 2.0 messages from stdin; write strictly one JSON line per
        // response. A line over 1 MiB is answered with an error and discarded.
        let maxLine = 1 << 20
        while let line = readLine(strippingNewline: true) {
            if line.utf8.count > maxLine {
                let error = #"{"jsonrpc":"2.0","id":null,"error":{"code":-32600,"message":"Request too large"}}"#
                await session.write(error)
                continue
            }
            await session.receive(line)
        }
        await session.disconnect()
        for id in await access.close() {
            fputs("BaoBuddy could not confirm complete cleanup of agent grant \(id.uuidString).\n", stderr)
        }
    }

    /// Probe the exact executable the settings screen shares, without loading a profile or issuing access.
    static func checkIntegration(executable: URL, runner: any ListenerProcessRunner = PosixListenerProcessRunner()) async -> Bool {
        let messages = [
            #"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"BaoBuddy","version":"1"}}}"#,
            #"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
            #"{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}"#
        ]
        let result = await runner.run(.init(
            executable: executable, arguments: ["mcp"], environment: ["PATH": "/usr/bin:/bin:/usr/sbin:/sbin"],
            stdin: Data((messages.joined(separator: "\n") + "\n").utf8), timeoutSeconds: 6, maxOutputBytes: 256 * 1024))
        guard result.exitStatus == 0 else { return false }
        let lines = result.stdout.split(separator: 10)
        guard lines.count == 2,
              let first = try? JSONSerialization.jsonObject(with: Data(lines[0])) as? [String: Any],
              first["id"] as? Int == 1, let hello = first["result"] as? [String: Any],
              let info = hello["serverInfo"] as? [String: Any], info["name"] as? String == "baobuddy",
              let next = try? JSONSerialization.jsonObject(with: Data(lines[1])) as? [String: Any],
              next["id"] as? Int == 2, let list = next["result"] as? [String: Any],
              let tools = list["tools"] as? [[String: Any]] else { return false }
        return Set(tools.compactMap { $0["name"] as? String })
            .isSuperset(of: ["baobuddy_list_profiles", "baobuddy_request_access", "baobuddy_end_access"])
    }

    static func runAgentPrompt(args: [String]) throws {
        let opts = BaoBuddyHelperCLI.parseFlags(args)
        let profile = try? BaoBuddyHelperCLI.loadActiveProfile(selector: opts["profile"])
        let markdown = BaoAgentPrompts.renderAgentsMarkdown(profile: profile)
        if opts["copy"] != nil {
            let pb = NSPasteboard.general
            pb.clearContents()
            pb.setString(markdown, forType: .string)
            fputs("Copied AGENTS.md / CLAUDE.md rule to clipboard.\n", stderr)
        }
        print(markdown)
    }
}

/// Keep reading cancellation notifications and pings during native review. Serialize stdout.
actor MCPLineSession {
    let handle: @Sendable (String) async -> String?
    let finishReview: @Sendable (Bool) async -> Void
    private let identify: @Sendable (String) async -> Void
    private let output: FileHandle
    private var pending: (id: AnyHashable, work: Task<Void, Never>)?

    init(output: FileHandle = .standardOutput, handle: @escaping @Sendable (String) async -> String?,
         finishReview: @escaping @Sendable (Bool) async -> Void,
         identify: @escaping @Sendable (String) async -> Void = { _ in }) {
        self.identify = identify
        self.output = output
        self.handle = handle
        self.finishReview = finishReview
    }

    @discardableResult
    func write(_ reply: String) -> Bool {
        do {
            try output.write(contentsOf: Data((reply + "\n").utf8))
            return true
        } catch {
            return false
        }
    }

    func receive(_ line: String) async {
        let message = try? JSONSerialization.jsonObject(with: Data(line.utf8)) as? [String: Any]
        let params = message?["params"] as? [String: Any]
        let method = message?["method"] as? String
        if method == "initialize", let info = params?["clientInfo"] as? [String: Any], let name = info["name"] as? String {
            await identify(name)
        }
        if method == "notifications/cancelled" {
            if let id = params?["requestId"] as? AnyHashable, id == pending?.id {
                pending?.work.cancel()
            }
            return
        }
        if method == "tools/call", params?["name"] as? String == "baobuddy_request_access",
           let id = message?["id"] as? AnyHashable {
            guard pending == nil else {
                let error: [String: Any] = ["jsonrpc": "2.0", "id": id.base,
                                            "error": ["code": -32000, "message": "An approval is already pending."]]
                if let data = try? JSONSerialization.data(withJSONObject: error),
                   let text = String(data: data, encoding: .utf8) {
                    write(text)
                }
                return
            }
            let work = Task {
                let reply = await handle(line)
                let deliver = !Task.isCancelled && (reply.map(write) ?? false)
                // Cancellation can also arrive after the provider minted but before stdout.
                // Cleanup must run independently of the cancelled request.
                let finish = finishReview
                await Task.detached { await finish(deliver) }.value
                pending = nil
            }
            pending = (id, work)
        } else if let reply = await handle(line) {
            write(reply)
        }
    }

    func disconnect() async {
        let task = pending?.work
        task?.cancel()
        await task?.value
    }
}

private struct LiveMacMCPBackend: BaoMCPBackend {
    func listProfiles() async -> [BaoProfile] {
        BaoBuddyHelperCLI.effectiveProfiles().profiles
    }

    func activeProfile(selector: String?) async throws -> BaoProfile {
        try BaoBuddyHelperCLI.loadActiveProfile(selector: selector)
    }

    func status(profile: BaoProfile, targetScope: String, remoteTarget: String?) async -> BaoMCPStatusSnapshot {
        // The server core resolves `remote_target` (and rejects unknown names) before calling this.
        let resolved = profile

        var localUnavailable = false
        var localActive = false
        var localTTL = 0
        var localPolicies: [String] = []
        var localWhy = ""

        if targetScope == "all" || targetScope == "local" || targetScope == "mac" {
            do {
                if let token = try MacKeychainGrantStore(profile: resolved).readGrant(),
                   let info = try await OpenBaoClient(profile: resolved).lookupSavedGrant(token: token) {
                    localActive = info.ttlSeconds > 0
                    localTTL = info.ttlSeconds
                    localPolicies = info.policies.filter { $0 != "default" }
                    localWhy = info.why
                }
            } catch {
                localUnavailable = true
            }
        }

        var remoteName: String?
        var remoteText: String?
        if (targetScope == "all" || targetScope == "remote" || targetScope == "t3") && resolved.hasRemoteTarget {
            remoteName = resolved.targetDisplayName
            let granter = BaoBuddyHelperCLI.remoteTransport(for: resolved)
            remoteText = (try? await granter.status()) ?? "unavailable"
        }

        return BaoMCPStatusSnapshot(
            serverName: resolved.displayName,
            namespace: resolved.openbao.namespace,
            localActive: localActive,
            localUnavailable: localUnavailable,
            localTTLSeconds: localTTL,
            localPolicies: localPolicies,
            localWhy: localWhy,
            remoteTargetName: remoteName,
            remoteStatusText: remoteText
        )
    }

    func checkHealth(profile: BaoProfile) async throws -> ServerHealth {
        try await OpenBaoClient(profile: profile).checkHealth()
    }

    func openApprovalUI(deepLink: String) async -> Bool {
        guard let url = URL(string: deepLink) else { return false }
        return await MainActor.run {
            NSWorkspace.shared.open(url)
        }
    }

    func revokeGrant(profile: BaoProfile, target: GrantTarget, remoteTarget: String?) async throws -> BaoMCPRevokeResult {
        let openbao = try OpenBaoClient(profile: profile)
        switch target {
        case .mac:
            let store = MacKeychainGrantStore(profile: profile)
            guard let token = try store.readGrant(), !token.isEmpty else {
                return BaoMCPRevokeResult(revokedOnServer: false, message: "No grant is saved on this Mac for \(profile.displayName).")
            }
            try await openbao.revokeSelf(token: token)
            do {
                try store.deleteRevokedGrant(matching: token)
            } catch {
                throw LocalGrantCleanupError(underlying: error)
            }
            GrantActivityStore().record(GrantActivityEntry(
                action: .revoked,
                serverName: profile.displayName,
                namespace: profile.openbao.namespace,
                targetName: "This Mac",
                via: "mcp"
            ))
            return BaoMCPRevokeResult(revokedOnServer: true, message: "Revoked the grant on this Mac.")
        case .t3:
            // Revoke through OpenBao by accessor first (Touch ID), so a compromised host can't keep
            // the token by claiming it deleted it. Then ask the host to delete its copies.
            var revokedOnServer = false
            let accessors = GrantAccessorStore()
            let recorded = try accessors.entries(for: profile)
            if !recorded.isEmpty {
                let orchestrator = GrantOrchestrator(
                    profile: profile,
                    signer: BaoBuddyHelperCLI.keyStore(for: profile),
                    openbao: openbao,
                    via: "mcp"
                )
                for entry in recorded {
                    try await orchestrator.revokeRemoteGrant(accessor: entry.accessor)
                    try accessors.remove(for: profile, accessor: entry.accessor)
                }
                revokedOnServer = true
            }
            let hostMessage: String
            do {
                hostMessage = try await BaoBuddyHelperCLI.remoteTransport(for: profile).revoke()
            } catch {
                guard revokedOnServer else { throw error }
                hostMessage = "\(profile.targetDisplayName) didn't confirm deleting its copies: \(error.localizedDescription)"
            }
            GrantActivityStore().record(GrantActivityEntry(
                action: .revoked,
                serverName: profile.displayName,
                namespace: profile.openbao.namespace,
                targetName: profile.targetDisplayName,
                via: "mcp"
            ))
            return BaoMCPRevokeResult(
                revokedOnServer: revokedOnServer,
                message: hostMessage,
                warning: revokedOnServer ? nil : "No accessor was recorded for this grant, so only \(profile.targetDisplayName) reported the revocation; OpenBao didn't confirm it."
            )
        }
    }
}
#endif
