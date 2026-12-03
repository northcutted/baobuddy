#if os(macOS)
import BaoBuddyCore
import CryptoKit
import Foundation
import NIOCore
import NIOPosix
import NIOSSH
import Synchronization
import XCTest
@testable import BaoBuddySSH

/// Drives `SSHExecServer` over loopback with the real `NIOSSHGranterClient`, and with a small raw
/// NIOSSH client for requests the granter client never sends.
final class SSHExecServerTests: XCTestCase {
    private struct Call {
        var identity: String
        var command: String
        var stdin: Data
    }

    private final class Recorder: Sendable {
        let calls = Mutex<[Call]>([])
        let logLines = Mutex<[String]>([])

        var callCount: Int { calls.withLock { $0.count } }
        var log: [String] { logLines.withLock { $0 } }
    }

    private var servers: [SSHExecServer] = []

    override func tearDown() {
        for server in servers { server.stop() }
        servers = []
        super.tearDown()
    }

    private func line(_ key: Curve25519.Signing.PrivateKey) -> String {
        String(openSSHPublicKey: NIOSSHPrivateKey(ed25519Key: key).publicKey)
    }

    private func startServer(
        authorized: [String: String],
        limits: SSHExecServer.Limits = SSHExecServer.Limits(),
        recorder: Recorder,
        reply: @escaping @Sendable (String, Data) -> SSHExecServer.Output = { _, _ in .init(stdout: Data("ok\n".utf8), exitStatus: 0) }
    ) throws -> (server: SSHExecServer, hostLine: String) {
        let hostKey = SSHHostKey.ed25519(Curve25519.Signing.PrivateKey())
        let server = SSHExecServer(
            hostKey: hostKey,
            host: "127.0.0.1",
            port: 0,
            limits: limits,
            authorize: { authorized[$0] },
            handler: { identity, command, stdin in
                recorder.calls.withLock { $0.append(Call(identity: identity, command: command, stdin: stdin)) }
                return reply(command, stdin)
            },
            log: { message in recorder.logLines.withLock { $0.append(message) } }
        )
        try server.start()
        servers.append(server)
        return (server, hostKey.openSSHPublicKey)
    }

    private func client(
        port: Int,
        hostLine: String,
        key: Curve25519.Signing.PrivateKey,
        timeoutSeconds: Int64 = 5
    ) -> NIOSSHGranterClient {
        NIOSSHGranterClient(
            config: BaoT3GranterConfig(name: "Test Mac", host: "127.0.0.1", port: port, user: "anyone", hostKey: hostLine),
            identity: .ed25519(key),
            timeoutSeconds: timeoutSeconds
        )
    }

    // MARK: - Through NIOSSHGranterClient

    func testAuthorizedKeyGetsStatusOutput() async throws {
        let recorder = Recorder()
        let clientKey = Curve25519.Signing.PrivateKey()
        let (server, hostLine) = try startServer(
            authorized: [line(clientKey): "work"],
            recorder: recorder,
            reply: { command, _ in .init(stdout: Data("Secrets: no grant (\(command)).\n".utf8), exitStatus: 0) }
        )
        let port = try XCTUnwrap(server.boundPort)
        let out = try await client(port: port, hostLine: hostLine, key: clientKey).status()
        XCTAssertEqual(out, "Secrets: no grant (status).")
        let call = try XCTUnwrap(recorder.calls.withLock { $0.first })
        XCTAssertEqual(call.identity, "work")
        XCTAssertEqual(call.command, "status")
        XCTAssertEqual(call.stdin, Data())
        XCTAssertTrue(recorder.log.contains { $0.hasPrefix("signed in key SHA256:") })
    }

    func testInstallDeliversStdinIntact() async throws {
        let recorder = Recorder()
        let clientKey = Curve25519.Signing.PrivateKey()
        let (server, hostLine) = try startServer(
            authorized: [line(clientKey): "work"],
            recorder: recorder,
            reply: { _, _ in .init(stdout: Data("Granted until 10:00\n".utf8), exitStatus: 0) }
        )
        let payload = GrantInstallPayload(token: "s." + String(repeating: "x", count: 4000), sshCert: "cert-line", pushToken: "push")
        let out = try await client(port: try XCTUnwrap(server.boundPort), hostLine: hostLine, key: clientKey).install(payload)
        XCTAssertEqual(out, "Granted until 10:00")
        let call = try XCTUnwrap(recorder.calls.withLock { $0.first })
        XCTAssertEqual(call.command, "install")
        XCTAssertEqual(call.stdin, Data(try payload.encoded().utf8))
        XCTAssertFalse(recorder.log.joined().contains("xxxx"), "the log must never hold input")
    }

    func testNonZeroExitAndStderrReachTheClient() async throws {
        let recorder = Recorder()
        let clientKey = Curve25519.Signing.PrivateKey()
        let (server, hostLine) = try startServer(
            authorized: [line(clientKey): "work"],
            recorder: recorder,
            reply: { _, _ in .init(stderr: Data("receiver said no\n".utf8), exitStatus: 3) }
        )
        do {
            _ = try await client(port: try XCTUnwrap(server.boundPort), hostLine: hostLine, key: clientKey).revoke()
            XCTFail("expected a failure")
        } catch let T3GranterError.sshFailed(code, detail) {
            XCTAssertEqual(code, 3)
            XCTAssertEqual(detail, "receiver said no")
        }
    }

    func testUnregisteredKeyIsRefused() async throws {
        let recorder = Recorder()
        let registered = Curve25519.Signing.PrivateKey()
        let stranger = Curve25519.Signing.PrivateKey()
        let (server, hostLine) = try startServer(authorized: [line(registered): "work"], recorder: recorder)
        do {
            _ = try await client(port: try XCTUnwrap(server.boundPort), hostLine: hostLine, key: stranger, timeoutSeconds: 1).status()
            XCTFail("expected a refusal")
        } catch {}
        XCTAssertEqual(recorder.callCount, 0)
        XCTAssertTrue(recorder.log.contains { $0.hasPrefix("refused key SHA256:") }, "\(recorder.log)")
    }

    func testWrongPinnedHostKeyIsRefusedByTheClient() async throws {
        let recorder = Recorder()
        let clientKey = Curve25519.Signing.PrivateKey()
        let (server, _) = try startServer(authorized: [line(clientKey): "work"], recorder: recorder)
        let otherHost = SSHHostKey.ed25519(Curve25519.Signing.PrivateKey()).openSSHPublicKey
        do {
            _ = try await client(port: try XCTUnwrap(server.boundPort), hostLine: otherHost, key: clientKey, timeoutSeconds: 1).status()
            XCTFail("expected a host key mismatch")
        } catch {}
        XCTAssertEqual(recorder.callCount, 0)
    }

    func testStdinOverTheCapIsRefused() async throws {
        let recorder = Recorder()
        let clientKey = Curve25519.Signing.PrivateKey()
        var limits = SSHExecServer.Limits()
        limits.maxStdinBytes = 64
        let (server, hostLine) = try startServer(authorized: [line(clientKey): "work"], limits: limits, recorder: recorder)
        let payload = GrantInstallPayload(token: String(repeating: "t", count: 500))
        do {
            _ = try await client(port: try XCTUnwrap(server.boundPort), hostLine: hostLine, key: clientKey).install(payload)
            XCTFail("expected a refusal")
        } catch {}
        XCTAssertEqual(recorder.callCount, 0)
        XCTAssertTrue(recorder.log.contains("refused input over 64 bytes"), "\(recorder.log)")
    }

    func testOverlongCommandIsRefused() async throws {
        let recorder = Recorder()
        let clientKey = Curve25519.Signing.PrivateKey()
        let (server, _) = try startServer(authorized: [line(clientKey): "work"], recorder: recorder)
        let result = try await RawSession.run(
            port: try XCTUnwrap(server.boundPort),
            key: clientKey,
            request: SSHChannelRequestEvent.ExecRequest(command: String(repeating: "a", count: 257), wantReply: true)
        )
        XCTAssertFalse(result.requestAccepted)
        XCTAssertTrue(result.channelClosed)
        XCTAssertEqual(recorder.callCount, 0)
        XCTAssertTrue(recorder.log.contains("refused a command of 257 bytes"), "\(recorder.log)")
    }

    // MARK: - Raw NIOSSH client

    func testShellRequestIsRefused() async throws {
        let recorder = Recorder()
        let clientKey = Curve25519.Signing.PrivateKey()
        let (server, _) = try startServer(authorized: [line(clientKey): "work"], recorder: recorder)
        let result = try await RawSession.run(
            port: try XCTUnwrap(server.boundPort),
            key: clientKey,
            request: SSHChannelRequestEvent.ShellRequest(wantReply: true)
        )
        XCTAssertFalse(result.requestAccepted)
        XCTAssertTrue(result.channelClosed)
        XCTAssertEqual(recorder.callCount, 0)
        XCTAssertTrue(recorder.log.contains("refused a channel request: shell"), "\(recorder.log)")
    }

    func testPtyRequestIsRefused() async throws {
        let recorder = Recorder()
        let clientKey = Curve25519.Signing.PrivateKey()
        let (server, _) = try startServer(authorized: [line(clientKey): "work"], recorder: recorder)
        let pty = SSHChannelRequestEvent.PseudoTerminalRequest(
            wantReply: true, term: "xterm", terminalCharacterWidth: 80, terminalRowHeight: 24,
            terminalPixelWidth: 0, terminalPixelHeight: 0, terminalModes: .init([:])
        )
        let result = try await RawSession.run(port: try XCTUnwrap(server.boundPort), key: clientKey, request: pty)
        XCTAssertFalse(result.requestAccepted)
        XCTAssertTrue(result.channelClosed)
        XCTAssertTrue(recorder.log.contains("refused a channel request: pty-req"), "\(recorder.log)")
    }

    func testThreeFailedSignInsCloseTheConnection() async throws {
        let recorder = Recorder()
        let (server, _) = try startServer(authorized: [:], recorder: recorder)
        let keys = (0..<6).map { _ in Curve25519.Signing.PrivateKey() }
        let offers = try await RawSession.countOffers(port: try XCTUnwrap(server.boundPort), keys: keys)
        XCTAssertEqual(offers, 3)
        XCTAssertTrue(recorder.log.contains("closed a connection after 3 failed sign-ins"), "\(recorder.log)")
    }

    func testConnectionsOverTheLimitAreClosed() async throws {
        let recorder = Recorder()
        var limits = SSHExecServer.Limits()
        limits.maxConnections = 1
        let (server, _) = try startServer(authorized: [:], limits: limits, recorder: recorder)
        let port = try XCTUnwrap(server.boundPort)
        let group = MultiThreadedEventLoopGroup.singleton
        let first = try await ClientBootstrap(group: group).connect(host: "127.0.0.1", port: port).get()
        // Give the server time to register the first connection.
        try await Task.sleep(for: .milliseconds(100))
        let second = try await ClientBootstrap(group: group).connect(host: "127.0.0.1", port: port).get()
        try await withTimeout(seconds: 2) { try await second.closeFuture.get() }
        XCTAssertTrue(first.isActive)
        XCTAssertTrue(recorder.log.contains("refused a connection: 1 are already open"), "\(recorder.log)")
        try await first.close()
    }

    func testUnauthenticatedConnectionIsClosedAfterTheTimeout() async throws {
        let recorder = Recorder()
        var limits = SSHExecServer.Limits()
        limits.authTimeoutSeconds = 1
        let (server, _) = try startServer(authorized: [:], limits: limits, recorder: recorder)
        let group = MultiThreadedEventLoopGroup.singleton
        let idle = try await ClientBootstrap(group: group).connect(host: "127.0.0.1", port: try XCTUnwrap(server.boundPort)).get()
        try await withTimeout(seconds: 3) { try await idle.closeFuture.get() }
    }

    func testStopClosesTheListener() throws {
        let recorder = Recorder()
        let (server, _) = try startServer(authorized: [:], recorder: recorder)
        let port = try XCTUnwrap(server.boundPort)
        server.stop()
        XCTAssertNil(server.boundPort)
        let again = SSHExecServer(
            hostKey: .ed25519(Curve25519.Signing.PrivateKey()), host: "127.0.0.1", port: port,
            authorize: { _ in nil }, handler: { _, _, _ in .init(exitStatus: 0) }
        )
        // The port is free again once the old listener is gone.
        try again.start()
        again.stop()
    }

    func testBindFailureThrows() throws {
        let recorder = Recorder()
        let (server, _) = try startServer(authorized: [:], recorder: recorder)
        let clash = SSHExecServer(
            hostKey: .ed25519(Curve25519.Signing.PrivateKey()), host: "127.0.0.1", port: try XCTUnwrap(server.boundPort),
            authorize: { _ in nil }, handler: { _, _, _ in .init(exitStatus: 0) }
        )
        // SO_REUSEADDR doesn't allow two listeners on one port on Darwin.
        XCTAssertThrowsError(try clash.start())
    }

    func testHostKeyStoreFallsBackToEd25519AndReloadsIt() throws {
        let memory = MemoryItems()
        let store = SSHHostKeyStore(items: memory, secureEnclaveAvailable: false)
        let first = try store.loadOrCreate()
        XCTAssertTrue(first.openSSHPublicKey.hasPrefix("ssh-ed25519 "))
        XCTAssertFalse(first.key.isHardwareBacked)
        XCTAssertNotNil(memory.items[SSHHostKeyStore.softwareAccount])
        XCTAssertNil(memory.items[SSHHostKeyStore.secureEnclaveAccount])
        XCTAssertEqual(try store.loadOrCreate().openSSHPublicKey, first.openSSHPublicKey)
    }

    private func withTimeout(seconds: Double, _ body: @escaping @Sendable () async throws -> Void) async throws {
        try await withThrowingTaskGroup(of: Bool.self) { group in
            group.addTask { try await body(); return true }
            group.addTask { try await Task.sleep(for: .seconds(seconds)); return false }
            let finished = try await group.next() ?? false
            group.cancelAll()
            XCTAssertTrue(finished, "timed out after \(seconds) s")
        }
    }
}

/// Key data in memory instead of the Keychain.
private final class MemoryItems: SSHKeyItemStore, @unchecked Sendable {
    var items: [String: Data] = [:]
    func load(account: String) throws -> Data? { items[account] }
    func save(account: String, data: Data) throws { items[account] = data }
}

/// Sends one channel request and reports whether the server accepted it.
private final class RawRequestHandler: ChannelInboundHandler, @unchecked Sendable {
    typealias InboundIn = SSHChannelData

    let request: Any & Sendable
    let accepted: EventLoopPromise<Bool>

    init(request: Any & Sendable, accepted: EventLoopPromise<Bool>) {
        self.request = request
        self.accepted = accepted
    }

    func channelActive(context: ChannelHandlerContext) {
        // The promise completes when the request is sent; the answer arrives as an event.
        context.triggerUserOutboundEvent(request).whenFailure { [accepted] _ in
            accepted.succeed(false)
        }
    }

    func userInboundEventTriggered(context: ChannelHandlerContext, event: Any) {
        if event is ChannelSuccessEvent {
            accepted.succeed(true)
        } else if event is ChannelFailureEvent {
            accepted.succeed(false)
        }
    }

    func channelInactive(context: ChannelHandlerContext) {
        accepted.succeed(false)
    }
}

/// A minimal NIOSSH client that opens a session and sends one channel request.
private enum RawSession {
    struct Result {
        var requestAccepted: Bool
        var channelClosed: Bool
    }

    final class AcceptAnyHostKey: NIOSSHClientServerAuthenticationDelegate, Sendable {
        func validateHostKey(hostKey: NIOSSHPublicKey, validationCompletePromise: EventLoopPromise<Void>) {
            validationCompletePromise.succeed(())
        }
    }

    final class OfferKeys: NIOSSHClientUserAuthenticationDelegate, @unchecked Sendable {
        private var remaining: [NIOSSHPrivateKey]
        private(set) var offers = 0

        init(_ keys: [Curve25519.Signing.PrivateKey]) {
            remaining = keys.map { NIOSSHPrivateKey(ed25519Key: $0) }
        }

        func nextAuthenticationType(
            availableMethods: NIOSSHAvailableUserAuthenticationMethods,
            nextChallengePromise: EventLoopPromise<NIOSSHUserAuthenticationOffer?>
        ) {
            guard !remaining.isEmpty else {
                nextChallengePromise.succeed(nil)
                return
            }
            offers += 1
            let key = remaining.removeFirst()
            nextChallengePromise.succeed(.init(username: "anyone", serviceName: "", offer: .privateKey(.init(privateKey: key))))
        }
    }

    static func connect(group: EventLoopGroup, port: Int, auth: OfferKeys) async throws -> Channel {
        let bootstrap = ClientBootstrap(group: group).channelInitializer { channel in
            channel.eventLoop.makeCompletedFuture {
                try channel.pipeline.syncOperations.addHandler(
                    NIOSSHHandler(
                        role: .client(.init(userAuthDelegate: auth, serverAuthDelegate: AcceptAnyHostKey())),
                        allocator: channel.allocator,
                        inboundChildChannelInitializer: nil
                    )
                )
            }
        }
        return try await bootstrap.connect(host: "127.0.0.1", port: port).get()
    }

    static func run(port: Int, key: Curve25519.Signing.PrivateKey, request: Any & Sendable) async throws -> Result {
        let group = MultiThreadedEventLoopGroup.singleton
        let channel = try await connect(group: group, port: port, auth: OfferKeys([key]))
        let accepted = channel.eventLoop.makePromise(of: Bool.self)
        let child: Channel = try await channel.eventLoop.flatSubmit {
            let created = channel.eventLoop.makePromise(of: Channel.self)
            do {
                let ssh = try channel.pipeline.syncOperations.handler(type: NIOSSHHandler.self)
                ssh.createChannel(created) { child, _ in
                    child.eventLoop.makeCompletedFuture {
                        try child.pipeline.syncOperations.addHandler(RawRequestHandler(request: request, accepted: accepted))
                    }
                }
            } catch {
                created.fail(error)
            }
            return created.futureResult
        }.get()
        let wasAccepted = try await accepted.futureResult.get()
        let closed = try await waitClosed(child, seconds: 2)
        try? await channel.close()
        return Result(requestAccepted: wasAccepted, channelClosed: closed)
    }

    /// Offers keys one at a time until the server closes the connection; returns how many it offered.
    static func countOffers(port: Int, keys: [Curve25519.Signing.PrivateKey]) async throws -> Int {
        let group = MultiThreadedEventLoopGroup.singleton
        let auth = OfferKeys(keys)
        let channel = try await connect(group: group, port: port, auth: auth)
        // Asking for a channel starts authentication; it fails once the server gives up.
        _ = try? await channel.eventLoop.flatSubmit {
            let created = channel.eventLoop.makePromise(of: Channel.self)
            if let ssh = try? channel.pipeline.syncOperations.handler(type: NIOSSHHandler.self) {
                ssh.createChannel(created) { child, _ in child.eventLoop.makeSucceededVoidFuture() }
            } else {
                created.fail(ChannelError.ioOnClosedChannel)
            }
            return created.futureResult
        }.get()
        _ = try await waitClosed(channel, seconds: 2)
        return try await channel.eventLoop.submit { auth.offers }.get()
    }

    static func waitClosed(_ channel: Channel, seconds: Int64) async throws -> Bool {
        let loop = channel.eventLoop
        let closed = loop.makePromise(of: Bool.self)
        channel.closeFuture.whenComplete { _ in closed.succeed(true) }
        let timer = loop.scheduleTask(in: .seconds(seconds)) { closed.succeed(false) }
        let result = try await closed.futureResult.get()
        timer.cancel()
        return result
    }
}
#endif
