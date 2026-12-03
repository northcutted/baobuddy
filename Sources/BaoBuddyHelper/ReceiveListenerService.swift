#if os(macOS)
import BaoBuddySSH
import Foundation
import OSLog

private let listenerLogger = Logger(subsystem: "com.northcutt.BaoBuddy.Helper", category: "receive-listener")

/// Runs the built-in SSH listener for the menu bar app, so a Mac can receive grants without
/// Remote Login. It listens only while `listener.json` turns it on and lists at least one key, and
/// it reconciles when `receive-setup --listener` posts `ReceiveListener.changedNotification`.
@MainActor
final class ReceiveListenerService {
    private let base: URL
    private let loadHostKey: () throws -> SSHHostKey
    private let runner: any ListenerProcessRunner
    private let bindHosts: [String]
    private var server: SSHExecServer?
    private var hostKey: SSHHostKey?
    private var observer: NSObjectProtocol?

    init(
        base: URL = ReceiverPaths.defaultBase,
        loadHostKey: @escaping () throws -> SSHHostKey = { try SSHHostKeyStore().loadOrCreate().key },
        runner: any ListenerProcessRunner = PosixListenerProcessRunner(),
        // "::" accepts IPv4 too; "0.0.0.0" is the fallback where IPv6 is off.
        bindHosts: [String] = ["::", "0.0.0.0"]
    ) {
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
        let configURL = file.url
        var lastError = ""
        for host in bindHosts {
            let candidate = SSHExecServer(
                hostKey: key,
                host: host,
                port: config.port,
                authorize: { ListenerConfigFile(url: configURL).authorize($0) },
                handler: { profileID, command, stdin in
                    await handler.handle(profileID: profileID, command: command, stdin: stdin)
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
