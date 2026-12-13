#if os(macOS)
import BaoBuddyCore
import Darwin
import Foundation

/// `bao-buddy exec -- <command>`: runs a command with this Mac's grant in its environment. The
/// token is read from the login Keychain by BaoBuddy itself, the app that saved it, so macOS
/// doesn't ask for the login keychain password the way `security find-generic-password` does.
/// No Touch ID and no network call; the token never appears in an argument or in output.
enum ExecCommand {
    static let usage = "usage: bao-buddy exec [--profile NAME | --profile-id ID] -- <command> [args...]"

    /// Exit code when no grant is saved for the profile, so scripts can tell it apart from a
    /// failing command (1), a usage error (2) and a command that couldn't start (126, 127).
    static let noGrantExitCode: Int32 = 3

    struct Invocation: Equatable {
        /// BaoBuddy's own arguments, before the first `--`.
        let options: [String]
        /// The command and its arguments, verbatim, after the first `--`.
        let command: [String]
    }

    /// Splits at the first `--`. Everything after it is the command, never parsed as flags, so a
    /// later `--` belongs to the command. Returns nil when there is no `--` or no command after it.
    static func split(_ args: [String]) -> Invocation? {
        guard let separator = args.firstIndex(of: "--") else { return nil }
        let command = Array(args[args.index(after: separator)...])
        guard !command.isEmpty else { return nil }
        return Invocation(options: Array(args[..<separator]), command: command)
    }

    /// The command's environment: `base` with the token and the profile's server. The address is
    /// always overwritten, because a token belongs to one server and must never be sent to
    /// whatever address the caller's environment held. The namespace is set or removed to match
    /// the profile. Everything else, including `BAO_CACERT`/`VAULT_CACERT`, is kept.
    static func environment(base: [String: String], token: String, address: String, namespace: String) -> [String: String] {
        var env = base
        env["BAO_TOKEN"] = token
        env["VAULT_TOKEN"] = token
        env["BAO_ADDR"] = address
        env["VAULT_ADDR"] = address
        let trimmedNamespace = namespace.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmedNamespace.isEmpty {
            env.removeValue(forKey: "BAO_NAMESPACE")
            env.removeValue(forKey: "VAULT_NAMESPACE")
        } else {
            env["BAO_NAMESPACE"] = trimmedNamespace
            env["VAULT_NAMESPACE"] = trimmedNamespace
        }
        return env
    }

    /// The exit code for a command that couldn't be started, as shells use them.
    static func startFailureExitCode(errno code: Int32) -> Int32 {
        code == ENOENT ? 127 : 126
    }

    struct AgentInvocation: Equatable {
        let id: UUID
        let profile: String
        let command: [String]
    }

    /// A separate subcommand makes an older CLI fail rather than ignore a new flag and use
    /// the interactive Mac grant. Resolve the exact profile, then verify the token before exec.
    static func agentArguments(_ args: [String]) -> AgentInvocation? {
        guard let input = split(args), input.options.count == 2,
              let id = UUID(uuidString: input.options[0]),
              !input.options[1].trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else { return nil }
        return AgentInvocation(id: id, profile: input.options[1], command: input.command)
    }

    static func runAgent(args: [String]) async throws -> Never {
        guard let input = agentArguments(args) else {
            fputs("usage: bao-buddy agent-exec GRANT_ID PROFILE_ID -- COMMAND [ARGS...]\n", stderr)
            exit(2)
        }
        let profile = try BaoBuddyHelperCLI.loadActiveProfile(exactID: input.profile)
        let store = AgentGrantSlot.store(input.id, profile: profile)
        guard let token = try store.readGrant() else {
            fputs("bao-buddy agent-exec: no saved grant for this request.\n", stderr)
            exit(noGrantExitCode)
        }
        let active: Bool
        do {
            let info = try await OpenBaoClient(profile: profile).lookupSavedGrant(token: token)
            active = info?.scope.hasPrefix("TASK=\(input.id.uuidString) ") == true &&
                info?.isNonrenewableOrphan == true
        } catch {
            fputs("bao-buddy agent-exec: could not verify the grant with its issuer.\n", stderr)
            exit(1)
        }
        guard active else {
            fputs("bao-buddy agent-exec: this request has no active grant.\n", stderr)
            exit(noGrantExitCode)
        }
        let env = environment(base: ProcessInfo.processInfo.environment, token: token,
                              address: profile.openbao.address, namespace: profile.openbao.namespace)
        replaceProcess(command: input.command, environment: env)
    }

    static func run(args: [String]) throws -> Never {
        guard let invocation = split(args) else {
            fputs("bao-buddy exec: name a command after --. \(usage)\n", stderr)
            exit(2)
        }
        guard BaoBuddyHelperCLI.positionalArgs(invocation.options).isEmpty else {
            fputs("bao-buddy exec: put the command after --. \(usage)\n", stderr)
            exit(2)
        }
        let opts = BaoBuddyHelperCLI.parseFlags(invocation.options)
        let profile = try BaoBuddyHelperCLI.loadActiveProfile(selector: opts["profile"], exactID: opts["profile-id"])
        guard let token = try MacKeychainGrantStore(profile: profile).readGrant(), !token.isEmpty else {
            fputs("bao-buddy exec: no grant saved on this Mac for \(profile.displayName). Approve one first with `bao-buddy grant --on local`.\n", stderr)
            exit(noGrantExitCode)
        }
        let env = environment(
            base: ProcessInfo.processInfo.environment,
            token: token,
            address: profile.openbao.address.trimmingCharacters(in: .whitespacesAndNewlines),
            namespace: profile.openbao.namespace
        )
        replaceProcess(command: invocation.command, environment: env)
    }

    /// Replaces this process with the command (`execvp`, so `PATH` lookup works and the command's
    /// exit status and signals reach the caller directly). Returns only by exiting.
    private static func replaceProcess(command: [String], environment env: [String: String]) -> Never {
        for key in ProcessInfo.processInfo.environment.keys where env[key] == nil {
            unsetenv(key)
        }
        for (key, value) in env {
            setenv(key, value, 1)
        }
        // This runs on a Dispatch worker thread, and exec keeps the calling thread's signal mask.
        var noSignals = sigset_t()
        sigemptyset(&noSignals)
        pthread_sigmask(SIG_SETMASK, &noSignals, nil)
        fflush(nil)

        var argv: [UnsafeMutablePointer<CChar>?] = command.map { strdup($0) }
        argv.append(nil)
        execvp(command[0], argv)

        let code = errno
        fputs("bao-buddy: couldn't run \(command[0]): \(String(cString: strerror(code)))\n", stderr)
        exit(startFailureExitCode(errno: code))
    }
}
#endif
