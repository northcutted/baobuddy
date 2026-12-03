#if os(macOS)
import CryptoKit
import Foundation
import NIOCore
import NIOPosix
import NIOSSH
import Synchronization

/// A small SSH server that runs one buffered command per connection, for keys the caller
/// accepts. It exists so a Mac can receive grants without Remote Login: it speaks only public-key
/// authentication, opens only one `session` channel per connection, and accepts only one `exec`
/// request in it. It never starts a shell, a terminal, a subsystem or a forwarded port.
///
/// The command runs after the client closes its input: the server collects standard input (up
/// to `Limits.maxStdinBytes`), calls `handler` once, then sends standard output, standard error
/// and the exit status, and closes the channel.
///
/// A final class so apps that link this module never need NIO's type layouts (see
/// `SSHClientIdentity`).
public final class SSHExecServer: Sendable {
    public struct Limits: Sendable {
        public var maxStdinBytes = 1 << 20
        public var maxCommandBytes = 256
        public var maxOutputBytes = 1 << 20
        public var maxConnections = 8
        public var maxAuthFailures = 3
        public var authTimeoutSeconds: Int64 = 10
        public var connectionLifetimeSeconds: Int64 = 90

        public init() {}
    }

    public struct Output: Sendable, Equatable {
        public var stdout: Data
        public var stderr: Data
        public var exitStatus: Int32

        public init(stdout: Data = Data(), stderr: Data = Data(), exitStatus: Int32) {
            self.stdout = stdout
            self.stderr = stderr
            self.exitStatus = exitStatus
        }
    }

    /// Takes the offered key as an OpenSSH line (`<type> <base64>`, no comment) and returns the
    /// identity it signs in as, or nil to refuse it. Called only for keys whose signature checked out.
    public typealias Authorize = @Sendable (_ openSSHPublicKey: String) -> String?
    /// Runs the command for an authenticated identity.
    public typealias Handler = @Sendable (_ identity: String, _ command: String, _ stdin: Data) async -> Output
    public typealias Log = @Sendable (String) -> Void

    public enum ServerError: Error, LocalizedError {
        case alreadyStarted
        case bindFailed(String)

        public var errorDescription: String? {
            switch self {
            case .alreadyStarted:
                return "The SSH listener is already running."
            case let .bindFailed(detail):
                return "The SSH listener couldn't open its port: \(detail)"
            }
        }
    }

    let hostKey: NIOSSHPrivateKey
    public let host: String
    public let port: Int
    public let limits: Limits
    let authorize: Authorize
    let handler: Handler
    let log: Log
    private let state = Mutex(RunState())

    private struct RunState {
        var group: MultiThreadedEventLoopGroup?
        var listener: Channel?
        var boundPort: Int?
        var connections: [ObjectIdentifier: Channel] = [:]
    }

    public init(
        hostKey: SSHHostKey,
        host: String,
        port: Int,
        limits: Limits = Limits(),
        authorize: @escaping Authorize,
        handler: @escaping Handler,
        log: @escaping Log = { _ in }
    ) {
        self.hostKey = hostKey.nioKey
        self.host = host
        self.port = port
        self.limits = limits
        self.authorize = authorize
        self.handler = handler
        self.log = log
    }

    /// The port the listener is bound to, or nil when it isn't running.
    public var boundPort: Int? {
        state.withLock { $0.boundPort }
    }

    /// Binds the port and starts accepting connections. Throws when the port can't be bound.
    public func start() throws {
        let alreadyRunning = state.withLock { $0.group != nil }
        if alreadyRunning { throw ServerError.alreadyStarted }

        let group = MultiThreadedEventLoopGroup(numberOfThreads: 1)
        let bootstrap = ServerBootstrap(group: group)
            .serverChannelOption(ChannelOptions.backlog, value: 16)
            .serverChannelOption(ChannelOptions.socketOption(.so_reuseaddr), value: 1)
            .childChannelOption(ChannelOptions.socketOption(.tcp_nodelay), value: 1)
            .childChannelInitializer { [self] channel in
                self.initializeConnection(channel)
            }
        let listener: Channel
        do {
            listener = try bootstrap.bind(host: host, port: port).wait()
        } catch {
            try? group.syncShutdownGracefully()
            throw ServerError.bindFailed(error.localizedDescription)
        }
        let bound = listener.localAddress?.port ?? port
        state.withLock {
            $0.group = group
            $0.listener = listener
            $0.boundPort = bound
        }
        log("listening on \(host) port \(bound)")
    }

    /// Closes the listener and every open connection.
    public func stop() {
        let previous = state.withLock { run -> RunState in
            defer { run = RunState() }
            return run
        }
        guard let group = previous.group else { return }
        previous.listener?.close(promise: nil)
        for connection in previous.connections.values { connection.close(promise: nil) }
        group.shutdownGracefully(queue: .global()) { _ in }
        log("stopped")
    }

    // MARK: - Connections

    private func initializeConnection(_ channel: Channel) -> EventLoopFuture<Void> {
        let accepted = state.withLock { run -> Bool in
            guard run.connections.count < limits.maxConnections else { return false }
            run.connections[ObjectIdentifier(channel)] = channel
            return true
        }
        guard accepted else {
            log("refused a connection: \(limits.maxConnections) are already open")
            return channel.eventLoop.makeFailedFuture(ConnectionRefused())
        }
        channel.closeFuture.whenComplete { [self] _ in
            _ = state.withLock { $0.connections.removeValue(forKey: ObjectIdentifier(channel)) }
        }

        let connection = ConnectionState()
        let loop = channel.eventLoop
        loop.scheduleTask(in: .seconds(limits.authTimeoutSeconds)) { [log] in
            if connection.identity == nil {
                log("closed a connection that didn't sign in within \(self.limits.authTimeoutSeconds) s")
                channel.close(promise: nil)
            }
        }
        loop.scheduleTask(in: .seconds(limits.connectionLifetimeSeconds)) { [log] in
            log("closed a connection after \(self.limits.connectionLifetimeSeconds) s")
            channel.close(promise: nil)
        }

        let authDelegate = PublicKeyOnlyAuthDelegate(
            connection: connection,
            maxFailures: limits.maxAuthFailures,
            authorize: authorize,
            log: log,
            closeConnection: { channel.close(promise: nil) }
        )
        var configuration = SSHServerConfiguration(hostKeys: [hostKey], userAuthDelegate: authDelegate)
        // NIOSSH counts every request, including "none" probes and unsigned key queries, so allow a
        // few more than the failure limit the delegate enforces.
        configuration.maxAuthAttempts = limits.maxAuthFailures * 3
        let limits = self.limits
        let handler = self.handler
        let log = self.log
        return loop.makeCompletedFuture {
            try channel.pipeline.syncOperations.addHandlers([
                NIOSSHHandler(
                    role: .server(configuration),
                    allocator: channel.allocator,
                    inboundChildChannelInitializer: { child, type in
                        guard case .session = type, let identity = connection.identity, !connection.sessionOpened else {
                            log("refused a channel of type \(Self.describe(type))")
                            return child.eventLoop.makeFailedFuture(ConnectionRefused())
                        }
                        connection.sessionOpened = true
                        return child.eventLoop.makeCompletedFuture {
                            try child.pipeline.syncOperations.addHandler(
                                ExecSessionHandler(identity: identity, limits: limits, handler: handler, log: log)
                            )
                        }
                    }
                ),
                CloseOnErrorHandler()
            ])
        }
    }

    private static func describe(_ type: SSHChannelType) -> String {
        switch type {
        case .session: return "session"
        case .directTCPIP: return "direct-tcpip"
        case .forwardedTCPIP: return "forwarded-tcpip"
        }
    }

    /// `SHA256:<base64>` of the key blob, as `ssh-keygen -l` prints it.
    static func fingerprint(openSSHPublicKey line: String) -> String {
        let fields = line.split(separator: " ")
        guard fields.count >= 2, let blob = Data(base64Encoded: String(fields[1])) else { return "unknown key" }
        let digest = Data(SHA256.hash(data: blob)).base64EncodedString()
        return "SHA256:" + digest.replacingOccurrences(of: "=", with: "")
    }
}

/// Per-connection state, touched only on the connection's event loop.
private final class ConnectionState: @unchecked Sendable {
    var identity: String?
    var sessionOpened = false
    var failures = 0
}

private struct ConnectionRefused: Error {}

private final class CloseOnErrorHandler: ChannelInboundHandler, Sendable {
    typealias InboundIn = Any

    func errorCaught(context: ChannelHandlerContext, error: Error) {
        context.close(promise: nil)
    }
}

/// Accepts only signed public-key requests whose key `authorize` maps to an identity. NIOSSH
/// checks the signature before it asks this delegate.
private final class PublicKeyOnlyAuthDelegate: NIOSSHServerUserAuthenticationDelegate, @unchecked Sendable {
    private let connection: ConnectionState
    private let maxFailures: Int
    private let authorize: SSHExecServer.Authorize
    private let log: SSHExecServer.Log
    private let closeConnection: () -> Void

    init(
        connection: ConnectionState,
        maxFailures: Int,
        authorize: @escaping SSHExecServer.Authorize,
        log: @escaping SSHExecServer.Log,
        closeConnection: @escaping () -> Void
    ) {
        self.connection = connection
        self.maxFailures = maxFailures
        self.authorize = authorize
        self.log = log
        self.closeConnection = closeConnection
    }

    var supportedAuthenticationMethods: NIOSSHAvailableUserAuthenticationMethods { .publicKey }

    func requestReceived(
        request: NIOSSHUserAuthenticationRequest,
        responsePromise: EventLoopPromise<NIOSSHUserAuthenticationOutcome>
    ) {
        switch request.request {
        case let .publicKey(offer):
            let line = String(openSSHPublicKey: offer.publicKey)
            if let identity = authorize(line) {
                connection.identity = identity
                log("signed in key \(SSHExecServer.fingerprint(openSSHPublicKey: line))")
                responsePromise.succeed(.success)
                return
            }
            log("refused key \(SSHExecServer.fingerprint(openSSHPublicKey: line))")
            fail(responsePromise)
        case .none:
            // Clients probe with "none" to learn the methods; that isn't a failed attempt.
            responsePromise.succeed(.failure)
        default:
            log("refused a sign-in method other than public key")
            fail(responsePromise)
        }
    }

    private func fail(_ promise: EventLoopPromise<NIOSSHUserAuthenticationOutcome>) {
        connection.failures += 1
        promise.succeed(.failure)
        if connection.failures >= maxFailures {
            log("closed a connection after \(maxFailures) failed sign-ins")
            closeConnection()
        }
    }
}

/// Handles the one session channel of a connection: one `exec`, buffered input and output.
private final class ExecSessionHandler: ChannelInboundHandler, @unchecked Sendable {
    typealias InboundIn = SSHChannelData
    typealias OutboundOut = SSHChannelData

    private enum Phase {
        case awaitingExec
        case collecting(command: String)
        case running
        case done
    }

    private let identity: String
    private let limits: SSHExecServer.Limits
    private let handler: SSHExecServer.Handler
    private let log: SSHExecServer.Log
    private var phase = Phase.awaitingExec
    private var stdin = Data()
    private var task: Task<Void, Never>?

    init(identity: String, limits: SSHExecServer.Limits, handler: @escaping SSHExecServer.Handler, log: @escaping SSHExecServer.Log) {
        self.identity = identity
        self.limits = limits
        self.handler = handler
        self.log = log
    }

    func handlerAdded(context: ChannelHandlerContext) {
        let loopBound = NIOLoopBound(context, eventLoop: context.eventLoop)
        context.channel.setOption(ChannelOptions.allowRemoteHalfClosure, value: true).whenFailure { error in
            loopBound.value.fireErrorCaught(error)
        }
    }

    func channelInactive(context: ChannelHandlerContext) {
        phase = .done
        task?.cancel()
        task = nil
        context.fireChannelInactive()
    }

    func channelRead(context: ChannelHandlerContext, data: NIOAny) {
        let message = unwrapInboundIn(data)
        guard case let .byteBuffer(buffer) = message.data else { return }
        switch phase {
        case .collecting:
            guard case .channel = message.type else { return }
            guard stdin.count + buffer.readableBytes <= limits.maxStdinBytes else {
                log("refused input over \(limits.maxStdinBytes) bytes")
                stdin = Data()
                finish(
                    context: context,
                    output: .init(stderr: Data("The input is larger than \(limits.maxStdinBytes) bytes.\n".utf8), exitStatus: 1)
                )
                return
            }
            stdin.append(contentsOf: buffer.readableBytesView)
        case .awaitingExec:
            log("closed a channel that sent data before its command")
            phase = .done
            context.close(promise: nil)
        case .running, .done:
            break
        }
    }

    func userInboundEventTriggered(context: ChannelHandlerContext, event: Any) {
        switch event {
        case let exec as SSHChannelRequestEvent.ExecRequest:
            handleExec(context: context, exec)
        case let closed as ChannelEvent where closed == .inputClosed:
            if case let .collecting(command) = phase {
                run(context: context, command: command)
            } else if case .awaitingExec = phase {
                phase = .done
                context.close(promise: nil)
            }
        case is ChannelSuccessEvent, is ChannelFailureEvent, is ChannelEvent:
            break
        default:
            // pty-req, shell, env, subsystem, x11, signals, window changes and anything else.
            log("refused a channel request: \(Self.describe(event))")
            refuse(context: context, wantReply: Self.wantsReply(event))
        }
    }

    private func handleExec(context: ChannelHandlerContext, _ exec: SSHChannelRequestEvent.ExecRequest) {
        guard case .awaitingExec = phase else {
            log("refused a second exec request")
            refuse(context: context, wantReply: exec.wantReply)
            return
        }
        let command = exec.command
        guard !command.isEmpty, command.utf8.count <= limits.maxCommandBytes else {
            log("refused a command of \(command.utf8.count) bytes")
            refuse(context: context, wantReply: exec.wantReply)
            return
        }
        phase = .collecting(command: command)
        if exec.wantReply {
            context.triggerUserOutboundEvent(ChannelSuccessEvent(), promise: nil)
        }
    }

    private func refuse(context: ChannelHandlerContext, wantReply: Bool) {
        phase = .done
        guard wantReply else {
            context.close(promise: nil)
            return
        }
        let loopBound = NIOLoopBound(context, eventLoop: context.eventLoop)
        context.triggerUserOutboundEvent(ChannelFailureEvent()).whenComplete { _ in
            loopBound.value.close(promise: nil)
        }
    }

    private func run(context: ChannelHandlerContext, command: String) {
        phase = .running
        let input = stdin
        stdin = Data()
        let word = Self.commandWord(command)
        log("running \(word) for \(identity)")
        let loopBound = NIOLoopBound((self, context), eventLoop: context.eventLoop)
        let loop = context.eventLoop
        let handler = self.handler
        let identity = self.identity
        task = Task {
            let output = await handler(identity, command, input)
            // The channel closed while the command ran (the client left, or the listener
            // stopped). Its event loop may be shut down, so don't schedule on it.
            guard !Task.isCancelled else { return }
            loop.execute {
                let (this, context) = loopBound.value
                guard case .running = this.phase else { return }
                this.log("\(word) for \(identity) ended with exit status \(output.exitStatus)")
                this.finish(context: context, output: output)
            }
        }
    }

    private func finish(context: ChannelHandlerContext, output: SSHExecServer.Output) {
        phase = .done
        task = nil
        let cap = limits.maxOutputBytes
        if !output.stdout.isEmpty {
            let buffer = context.channel.allocator.buffer(bytes: output.stdout.prefix(cap))
            context.write(wrapOutboundOut(SSHChannelData(type: .channel, data: .byteBuffer(buffer))), promise: nil)
        }
        if !output.stderr.isEmpty {
            let buffer = context.channel.allocator.buffer(bytes: output.stderr.prefix(cap))
            context.write(wrapOutboundOut(SSHChannelData(type: .stdErr, data: .byteBuffer(buffer))), promise: nil)
        }
        context.flush()
        // A negative status can't be sent; report it as a failure, never as 0.
        let code = output.exitStatus < 0 ? 255 : Int(output.exitStatus)
        let status = SSHChannelRequestEvent.ExitStatus(exitStatus: code)
        let loopBound = NIOLoopBound(context, eventLoop: context.eventLoop)
        context.triggerUserOutboundEvent(status).whenComplete { _ in
            loopBound.value.close(promise: nil)
        }
    }

    /// The command's first word, limited to safe characters, for the log.
    private static func commandWord(_ command: String) -> String {
        let first = command.split(separator: " ", maxSplits: 1).first.map(String.init) ?? ""
        let safe = first.unicodeScalars.filter { $0.isASCII && (CharacterSet.alphanumerics.contains($0) || $0 == "-") }
        let word = String(String.UnicodeScalarView(safe.prefix(32)))
        return word.isEmpty ? "(unnamed command)" : word
    }

    private static func wantsReply(_ event: Any) -> Bool {
        switch event {
        case let request as SSHChannelRequestEvent.PseudoTerminalRequest: return request.wantReply
        case let request as SSHChannelRequestEvent.ShellRequest: return request.wantReply
        case let request as SSHChannelRequestEvent.EnvironmentRequest: return request.wantReply
        case let request as SSHChannelRequestEvent.SubsystemRequest: return request.wantReply
        default: return false
        }
    }

    private static func describe(_ event: Any) -> String {
        switch event {
        case is SSHChannelRequestEvent.PseudoTerminalRequest: return "pty-req"
        case is SSHChannelRequestEvent.ShellRequest: return "shell"
        case is SSHChannelRequestEvent.EnvironmentRequest: return "env"
        case is SSHChannelRequestEvent.SubsystemRequest: return "subsystem"
        case is SSHChannelRequestEvent.WindowChangeRequest: return "window-change"
        case is SSHChannelRequestEvent.SignalRequest: return "signal"
        case is SSHChannelRequestEvent.LocalFlowControlRequest: return "xon-xoff"
        default: return "other"
        }
    }
}
#endif
