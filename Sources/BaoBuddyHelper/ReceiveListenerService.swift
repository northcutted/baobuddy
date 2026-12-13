#if os(macOS)
import BaoBuddyCore
import BaoBuddySSH
import Foundation
import OSLog

private let listenerLogger = Logger(subsystem: "com.northcutt.BaoBuddy.Helper", category: "receive-listener")

/// Runs the built-in SSH listener for the menu bar app, so a Mac can receive grants without
/// Remote Login. It listens only while `listener.json` turns it on and lists at least one key, and
/// it reconciles when `receive-setup --listener` posts `ReceiveListener.changedNotification`.
@MainActor
final class ReceiveListenerService {
    private let inbox: MacTaskInbox?
    private let base: URL
    private let loadHostKey: () throws -> SSHHostKey
    private let runner: any ListenerProcessRunner
    private let bindHosts: [String]
    private var server: SSHExecServer?
    private var hostKey: SSHHostKey?
    private var observer: NSObjectProtocol?

    init(
        base: URL = ReceiverPaths.defaultBase,
        inbox: MacTaskInbox? = nil,
        loadHostKey: @escaping () throws -> SSHHostKey = { try SSHHostKeyStore().loadOrCreate().key },
        runner: any ListenerProcessRunner = PosixListenerProcessRunner(),
        // "::" accepts IPv4 too; "0.0.0.0" is the fallback where IPv6 is off.
        bindHosts: [String] = ["::", "0.0.0.0"]
    ) {
        self.inbox = inbox
        self.base = base
        self.loadHostKey = loadHostKey
        self.runner = runner
        self.bindHosts = bindHosts
    }

    /// The port the listener is bound to, or nil when it isn't listening.
    var listeningPort: Int? { server?.boundPort }

    func start() {
        observer = DistributedNotificationCenter.default().addObserver(
            forName: ReceiveListener.changedNotification,
            object: nil,
            queue: .main
        ) { [weak self] _ in
            MainActor.assumeIsolated { self?.reconcile() }
        }
        reconcile()
    }

    func stop() {
        if let observer {
            DistributedNotificationCenter.default().removeObserver(observer)
        }
        observer = nil
        server?.stop()
        server = nil
        ListenerState.remove(base: base)
    }

    /// Starts, stops or moves the listener to match `listener.json`. A failure is logged and
    /// recorded in `listener-state.json`; the rest of the app keeps running.
    func reconcile() {
        let file = ListenerConfigFile(url: ReceiveListener.configURL(base: base))
        let config: ListenerConfig
        do {
            config = try file.read()
        } catch {
            stopServer()
            fail(error.localizedDescription)
            return
        }
        guard config.enabled, !config.keys.isEmpty else {
            stopServer()
            record(ListenerState(listening: false, pid: getpid()))
            return
        }
        if let server, server.port == config.port, server.boundPort != nil {
            record(ListenerState(listening: true, port: config.port, pid: getpid()))
            return
        }
        stopServer()

        guard let executable = RunningExecutable.realURL() else {
            fail("Couldn't find this program's path.")
            return
        }
        let key: SSHHostKey
        do {
            key = try hostKey ?? loadHostKey()
            hostKey = key
        } catch {
            fail("Couldn't load the listener's host key: \(error.localizedDescription)")
            return
        }

        let handler = ListenerCommandHandler(
            executable: executable,
            baseEnvironment: ProcessInfo.processInfo.environment,
            runner: runner
        )
        let inbox = self.inbox
        var lastError = ""
        for host in bindHosts {
            let candidate = SSHExecServer(
                hostKey: key,
                host: host,
                port: config.port,
                authorize: { key in file.authorize(key) == nil ? nil : key },
                handler: { key, command, stdin in
                    let refused = SSHExecServer.Output(stderr: Data("Request refused.".utf8), exitStatus: 1)
                    guard let entry = try? file.read().entry(for: key) else { return refused }
                    if command == "agent-v1" {
                        guard let inbox, let pairing = entry.pairing, stdin.count <= 16_384,
                              let message = try? JSONDecoder().decode(AgentPhoneCommand.self, from: stdin) else { return refused }
                        do {
                            let reply = try await inbox.phone(message, pairing: pairing) {
                                (try? file.read().entry(for: key)?.pairing) == pairing
                            }
                            let payload = try JSONEncoder().encode(reply)
                            guard payload.count <= T3GranterError.maxCommandOutputBytes else { return refused }
                            return SSHExecServer.Output(stdout: payload, exitStatus: 0)
                        } catch { return refused }
                    }
                    guard !entry.tasksOnly else { return refused }
                    return await handler.handle(profileID: entry.profileID, command: command, stdin: stdin)
                },
                log: { listenerLogger.notice("\($0, privacy: .public)") }
            )
            do {
                try candidate.start()
                server = candidate
                record(ListenerState(listening: true, port: config.port, pid: getpid()))
                return
            } catch {
                lastError = error.localizedDescription
            }
        }
        fail(lastError)
    }

    private func stopServer() {
        server?.stop()
        server = nil
    }

    private func fail(_ message: String) {
        listenerLogger.error("Receive listener didn't start: \(message, privacy: .public)")
        record(ListenerState(listening: false, pid: getpid(), error: message))
    }

    private func record(_ state: ListenerState) {
        do {
            try state.write(base: base)
        } catch {
            listenerLogger.error("Couldn't write the listener state: \(error.localizedDescription, privacy: .public)")
        }
    }
}
#endif
