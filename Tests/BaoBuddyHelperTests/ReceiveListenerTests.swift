#if os(macOS)
import BaoBuddyCore
import BaoBuddySSH
import CryptoKit
import Foundation
import XCTest
@testable import BaoBuddyHelper

private func listenerProfile(id: String) -> BaoProfile {
    let openbao = BaoOpenBaoConfig(
        address: "https://bao.example:8200",
        caPEM: "",
        mtlsClientIdentity: "",
        jwtAuth: BaoJWTAuthConfig(mount: "jwt-alice", role: "granter", issuer: "bao-granter", audience: "", subject: "alice"),
        tokenRoles: BaoTokenRolesConfig(mac: "grant", t3: "grant"),
        grantPolicies: [BaoBuddyPolicy(name: "app-read", label: "Read", elevated: false, defaultSelected: true)],
        maxHours: 8,
        keys: [],
        ssh: BaoSSHConfig(role: "", hosts: []),
        githubAppItem: ""
    )
    return BaoProfile(id: id, version: 1, name: "Build \(id)", openbao: openbao)
}

/// An `ssh-ed25519` public key line with a comment, and the private key behind it.
private func ed25519Line(comment: String = "iphone") -> (line: String, key: Curve25519.Signing.PrivateKey) {
    let key = Curve25519.Signing.PrivateKey()
    var blob = Data()
    for part in [Data("ssh-ed25519".utf8), key.publicKey.rawRepresentation] {
        var length = UInt32(part.count).bigEndian
        blob.append(Data(bytes: &length, count: 4))
        blob.append(part)
    }
    return ("ssh-ed25519 \(blob.base64EncodedString()) \(comment)", key)
}

private func makeTemporaryDirectory() throws -> URL {
    let url = FileManager.default.temporaryDirectory.appendingPathComponent("baobuddy-listener-" + UUID().uuidString, isDirectory: true)
    try FileManager.default.createDirectory(at: url, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
    return url
}

private func permissions(of url: URL) -> Int {
    ((try? FileManager.default.attributesOfItem(atPath: url.path)[.posixPermissions]) as? Int) ?? -1
}

private final class RecordingRunner: ListenerProcessRunner, @unchecked Sendable {
    private let lock = NSLock()
    private var recorded: [ListenerProcessRequest] = []
    let output: SSHExecServer.Output

    init(output: SSHExecServer.Output = .init(stdout: Data("ok\n".utf8), exitStatus: 0)) {
        self.output = output
    }

    var requests: [ListenerProcessRequest] {
        lock.lock()
        defer { lock.unlock() }
        return recorded
    }

    func run(_ request: ListenerProcessRequest) async -> SSHExecServer.Output {
        lock.withLock { recorded.append(request) }
        return output
    }
}

// MARK: - listener.json

final class ListenerConfigTests: XCTestCase {
    private var directory = URL(fileURLWithPath: "/")

    override func setUpWithError() throws {
        directory = try makeTemporaryDirectory()
    }

    override func tearDown() {
        try? FileManager.default.removeItem(at: directory)
    }

    private var file: ListenerConfigFile {
        ListenerConfigFile(url: ReceiveListener.configURL(base: directory))
    }

    func testAddRemoveAndConflict() throws {
        let (line, _) = ed25519Line()
        let key = try SSHPublicKey.parse(line)
        var config = ListenerConfig.empty
        XCTAssertEqual(try config.add(key, profileID: "p1"), .added)
        XCTAssertEqual(try config.add(key, profileID: "p1"), .alreadyRegistered)
        XCTAssertEqual(config.keys, [.init(key: "ssh-ed25519 \(key.blob)", profileID: "p1", comment: "iphone")])
        XCTAssertThrowsError(try config.add(key, profileID: "p2")) { error in
            XCTAssertTrue(error.localizedDescription.contains("another profile (p1)"), error.localizedDescription)
        }
        XCTAssertThrowsError(try config.add(key, profileID: "../p1"))

        XCTAssertEqual(config.remove(key, profileID: "p2"), .init(removed: 0, otherProfiles: ["p1"]))
        XCTAssertEqual(config.keys.count, 1)
        XCTAssertEqual(config.remove(key, profileID: "p1"), .init(removed: 1, otherProfiles: []))
        XCTAssertTrue(config.keys.isEmpty)
    }

    func testProfileLookupNeedsTheListenerOnAndIgnoresComments() throws {
        let (line, _) = ed25519Line(comment: "phone")
        let key = try SSHPublicKey.parse(line)
        var config = ListenerConfig.empty
        _ = try config.add(key, profileID: "p1")
        XCTAssertNil(config.profileID(forKey: "ssh-ed25519 \(key.blob)"), "disabled")
        config.enabled = true
        XCTAssertEqual(config.profileID(forKey: "ssh-ed25519 \(key.blob)"), "p1")
        XCTAssertEqual(config.profileID(forKey: "ssh-ed25519 \(key.blob) other-comment"), "p1")
        XCTAssertNil(config.profileID(forKey: ed25519Line().line))
        XCTAssertNil(config.profileID(forKey: "not a key"))
    }

    func testMissingFileIsEmptyAndWritesArePrivate() throws {
        XCTAssertEqual(try file.read(), .empty)
        XCTAssertEqual(ListenerConfig.empty.port, 22622)
        var config = ListenerConfig.empty
        _ = try config.add(try SSHPublicKey.parse(ed25519Line().line), profileID: "p1")
        config.enabled = true
        try file.write(config)
        XCTAssertEqual(permissions(of: file.url), 0o600)
        XCTAssertEqual(try file.read(), config)
        let json = try String(contentsOf: file.url, encoding: .utf8)
        XCTAssertTrue(json.contains("\"profile_id\" : \"p1\""), json)
        XCTAssertTrue(json.contains("\"port\" : 22622"), json)
    }

    func testRefusesFilesOthersCanWriteAndSymlinks() throws {
        try file.write(.empty)
        chmod(file.url.path, 0o620)
        XCTAssertThrowsError(try file.read()) { error in
            XCTAssertTrue(error.localizedDescription.contains("Other users can change"), error.localizedDescription)
        }
        XCTAssertNil(file.authorize(ed25519Line().line))
        chmod(file.url.path, 0o602)
        XCTAssertThrowsError(try file.read())
        chmod(file.url.path, 0o644)
        XCTAssertNoThrow(try file.read(), "readable by others is fine; writable isn't")

        let real = directory.appendingPathComponent("real.json")
        try FileManager.default.moveItem(at: file.url, to: real)
        try FileManager.default.createSymbolicLink(at: file.url, withDestinationURL: real)
        XCTAssertThrowsError(try file.read()) { error in
            XCTAssertTrue(error.localizedDescription.contains("isn't a regular file"), error.localizedDescription)
        }
    }

    func testRefusesInvalidContents() throws {
        let key = try SSHPublicKey.parse(ed25519Line().line)
        let cases = [
            #"{"enabled": true, "port": 22, "keys": []}"#,
            #"{"enabled": true, "port": 70000, "keys": []}"#,
            #"{"enabled": true, "port": 22622, "keys": [{"key": "ssh-rsa AAAA", "profile_id": "p1", "comment": ""}]}"#,
            #"{"enabled": true, "port": 22622, "keys": [{"key": "ssh-ed25519 \#(key.blob)", "profile_id": "../x", "comment": ""}]}"#,
            #"{"enabled": true, "port": 22622, "keys": [{"key": "ssh-ed25519 \#(key.blob)", "profile_id": "p1", "comment": ""}, {"key": "ssh-ed25519 \#(key.blob)", "profile_id": "p2", "comment": ""}]}"#,
            "not json"
        ]
        for text in cases {
            try ReceiverFiles.writeIfChanged(Data(text.utf8), to: file.url)
            XCTAssertThrowsError(try file.read(), text)
        }
    }
}

// MARK: - Running the receiver

final class ListenerCommandHandlerTests: XCTestCase {
    func testArgvAndEnvironment() async throws {
        let runner = RecordingRunner()
        let handler = ListenerCommandHandler(
            executable: URL(fileURLWithPath: "/Applications/BaoBuddyHelper.app/Contents/MacOS/BaoBuddyHelper"),
            baseEnvironment: [
                "HOME": "/Users/someone", "USER": "someone", "LOGNAME": "someone", "TMPDIR": "/var/folders/x/T/",
                "PATH": "/opt/homebrew/bin:/usr/bin", "SSH_AUTH_SOCK": "/tmp/agent", "BAO_TOKEN": "s.secret",
                "DYLD_INSERT_LIBRARIES": "/tmp/evil.dylib"
            ],
            runner: runner
        )
        let output = await handler.handle(profileID: "p1", command: "install", stdin: Data("payload\n".utf8))
        XCTAssertEqual(output.stdout, Data("ok\n".utf8))
        let request = try XCTUnwrap(runner.requests.first)
        XCTAssertEqual(request.executable.path, "/Applications/BaoBuddyHelper.app/Contents/MacOS/BaoBuddyHelper")
        XCTAssertEqual(request.arguments, ["receive", "--profile", "p1"])
        XCTAssertEqual(request.environment, [
            "HOME": "/Users/someone", "USER": "someone", "LOGNAME": "someone", "TMPDIR": "/var/folders/x/T/",
            "PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "SSH_ORIGINAL_COMMAND": "install"
        ])
        XCTAssertEqual(request.stdin, Data("payload\n".utf8))
        XCTAssertEqual(request.timeoutSeconds, 60)
        XCTAssertEqual(request.maxOutputBytes, 1 << 20)
    }

    func testUnsafeProfileNeverRuns() async {
        let runner = RecordingRunner()
        let handler = ListenerCommandHandler(executable: URL(fileURLWithPath: "/bin/true"), baseEnvironment: [:], runner: runner)
        let output = await handler.handle(profileID: "../p1", command: "status", stdin: Data())
        XCTAssertEqual(output.exitStatus, 1)
        XCTAssertTrue(runner.requests.isEmpty)
    }

    private func run(_ script: String, stdin: Data = Data(), timeout: TimeInterval = 10, cap: Int = 1 << 20) -> SSHExecServer.Output {
        PosixListenerProcessRunner.runBlocking(ListenerProcessRequest(
            executable: URL(fileURLWithPath: "/bin/sh"),
            arguments: ["-c", script],
            environment: ["PATH": "/usr/bin:/bin", "ONLY": "this"],
            stdin: stdin,
            timeoutSeconds: timeout,
            maxOutputBytes: cap
        ))
    }

    func testRunnerPassesStdinAndCollectsOutput() {
        let input = Data(String(repeating: "line of input\n", count: 20_000).utf8)
        let output = run("cat; echo done >&2; exit 7", stdin: input)
        XCTAssertEqual(output.stdout, input)
        XCTAssertEqual(output.stderr, Data("done\n".utf8))
        XCTAssertEqual(output.exitStatus, 7)
    }

    func testRunnerGivesOnlyTheEnvironmentAndNoExtraDescriptors() throws {
        var fds: [Int32] = [-1, -1]
        XCTAssertEqual(pipe(&fds), 0)
        XCTAssertEqual(dup2(fds[0], 200), 200)
        defer {
            close(200)
            fds.forEach { close($0) }
        }
        let output = run("env | sort; if [ -e /dev/fd/200 ]; then echo fd-open; else echo fd-closed; fi")
        let text = String(bytes: output.stdout, encoding: .utf8) ?? ""
        XCTAssertTrue(text.contains("ONLY=this"), text)
        XCTAssertFalse(text.contains("HOME="), text)
        XCTAssertTrue(text.contains("fd-closed"), text)
    }

    func testRunnerCapsOutputWithoutDeadlock() {
        let output = run("head -c 3000000 /dev/zero; head -c 3000000 /dev/zero >&2", cap: 1 << 20)
        XCTAssertEqual(output.stdout.count, 1 << 20)
        XCTAssertEqual(output.stderr.count, 1 << 20)
        XCTAssertEqual(output.exitStatus, 0)
    }

    func testRunnerStopsAChildPastTheTimeout() {
        let started = Date()
        let output = run("trap '' TERM; sleep 30", timeout: 0.3)
        XCTAssertEqual(output.exitStatus, 124)
        XCTAssertEqual(String(bytes: output.stderr, encoding: .utf8), "BaoBuddy stopped the receiver after 0 seconds.\n")
        XCTAssertLessThan(Date().timeIntervalSince(started), 5)
    }

    func testRunnerReportsSignals() {
        XCTAssertEqual(run("kill -9 $$").exitStatus, 128 + 9)
    }
}

// MARK: - receive-setup --listener

final class ReceiveSetupListenerTests: XCTestCase {
    private var directory = URL(fileURLWithPath: "/")
    private var posts = 0
    private let hostKey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHostKeyForTestsOnly"

    override func setUpWithError() throws {
        directory = try makeTemporaryDirectory()
        posts = 0
    }

    override func tearDown() {
        try? FileManager.default.removeItem(at: directory)
    }

    private func environment(status: ListenerStatus = .listening, receiver: Bool = true) -> ReceiveSetupEnvironment {
        var env = ReceiveSetupEnvironment(
            authorizedKeys: directory.appendingPathComponent(".ssh/authorized_keys"),
            executablePath: "/Applications/BaoBuddyHelper.app/Contents/MacOS/BaoBuddyHelper",
            computerName: { "Test Mac" },
            localHostName: { "test-mac.local" },
            userName: { "tester" },
            remoteLoginAnswers: { XCTFail("the listener mode doesn't check Remote Login"); return false },
            receiverAvailable: { receiver }
        )
        env.listenerBase = directory
        env.listenerHostKey = { [hostKey] in hostKey }
        env.postListenerChange = { [weak self] in self?.posts += 1 }
        env.listenerStatus = { _ in status }
        return env
    }

    private func config() throws -> ListenerConfig {
        try ListenerConfigFile(url: ReceiveListener.configURL(base: directory)).read()
    }

    func testAddRegistersKeyAndPrintsListenerValues() throws {
        let (line, _) = ed25519Line()
        let env = environment()
        let report = try ReceiveSetup.runListener(keyLine: line, profile: listenerProfile(id: "p1"), remove: false, port: nil, env: env)
        let saved = try config()
        XCTAssertTrue(saved.enabled)
        XCTAssertEqual(saved.port, 22622)
        XCTAssertEqual(saved.keys.map(\.profileID), ["p1"])
        XCTAssertEqual(posts, 1)
        XCTAssertFalse(FileManager.default.fileExists(atPath: env.authorizedKeys.path), "authorized_keys stays untouched")

        XCTAssertTrue(report.contains("Registered this key in \(ReceiveListener.configURL(base: directory).path)."), report)
        XCTAssertTrue(report.contains("Listener: BaoBuddy is running and listening on port 22622."), report)
        XCTAssertTrue(report.contains("Target Name:         Test Mac"), report)
        XCTAssertTrue(report.contains("Host or IP:          test-mac.local"), report)
        XCTAssertTrue(report.contains("Port:                22622"), report)
        XCTAssertTrue(report.contains("SSH User:            tester"), report)
        XCTAssertTrue(report.contains("Pinned SSH Host Key: \(hostKey)\n"), report)
        XCTAssertTrue(report.contains("\"port\" : 22622"), report)
        XCTAssertTrue(report.contains("\"host_key\" : \"\(hostKey)\""), report)
        XCTAssertFalse(report.contains("Remote Login"), report)

        let again = try ReceiveSetup.runListener(keyLine: line, profile: listenerProfile(id: "p1"), remove: false, port: nil, env: env)
        XCTAssertTrue(again.contains("already registered"), again)
    }

    func testPortIsKeptUnlessGiven() throws {
        let env = environment()
        _ = try ReceiveSetup.runListener(keyLine: ed25519Line().line, profile: listenerProfile(id: "p1"), remove: false, port: 40000, env: env)
        XCTAssertEqual(try config().port, 40000)
        let report = try ReceiveSetup.runListener(keyLine: ed25519Line().line, profile: listenerProfile(id: "p1"), remove: false, port: nil, env: env)
        XCTAssertEqual(try config().port, 40000)
        XCTAssertTrue(report.contains("Port:                40000"), report)
        XCTAssertThrowsError(try ReceiveSetup.runListener(keyLine: ed25519Line().line, profile: listenerProfile(id: "p1"), remove: false, port: 80, env: env))
        XCTAssertThrowsError(try ReceiveSetup.runListener(keyLine: ed25519Line().line, profile: listenerProfile(id: "p1"), remove: false, port: 65536, env: env))
    }

    func testSameKeyForAnotherProfileIsAConflict() throws {
        let (line, _) = ed25519Line()
        let env = environment()
        _ = try ReceiveSetup.runListener(keyLine: line, profile: listenerProfile(id: "p1"), remove: false, port: nil, env: env)
        XCTAssertThrowsError(try ReceiveSetup.runListener(keyLine: line, profile: listenerProfile(id: "p2"), remove: false, port: nil, env: env)) { error in
            XCTAssertTrue(error.localizedDescription.contains("another profile"), error.localizedDescription)
        }
        XCTAssertEqual(try config().keys.map(\.profileID), ["p1"])
    }

    func testRemovingTheLastKeyTurnsTheListenerOff() throws {
        let first = ed25519Line().line
        let second = ed25519Line().line
        let env = environment()
        _ = try ReceiveSetup.runListener(keyLine: first, profile: listenerProfile(id: "p1"), remove: false, port: nil, env: env)
        _ = try ReceiveSetup.runListener(keyLine: second, profile: listenerProfile(id: "p1"), remove: false, port: nil, env: env)

        var report = try ReceiveSetup.runListener(keyLine: first, profile: listenerProfile(id: "p1"), remove: true, port: nil, env: env)
        XCTAssertTrue(report.contains("Removed this key"), report)
        XCTAssertTrue(try config().enabled)

        report = try ReceiveSetup.runListener(keyLine: first, profile: listenerProfile(id: "p1"), remove: true, port: nil, env: env)
        XCTAssertTrue(report.contains("Nothing changed"), report)

        report = try ReceiveSetup.runListener(keyLine: second, profile: listenerProfile(id: "p2"), remove: true, port: nil, env: env)
        XCTAssertTrue(report.contains("registered for profile p1"), report)

        report = try ReceiveSetup.runListener(keyLine: second, profile: listenerProfile(id: "p1"), remove: true, port: nil, env: env)
        XCTAssertTrue(report.contains("No keys remain, so the listener is off."), report)
        XCTAssertFalse(try config().enabled)
        XCTAssertEqual(posts, 6)
    }

    func testReportsWhenTheAppIsntListening() throws {
        var report = try ReceiveSetup.runListener(
            keyLine: ed25519Line().line, profile: listenerProfile(id: "p1"), remove: false, port: nil,
            env: environment(status: .appNotRunning, receiver: false)
        )
        XCTAssertTrue(report.contains("BaoBuddy isn't running. Open BaoBuddy"), report)
        XCTAssertTrue(report.contains("doesn't include the receiver"), report)
        report = try ReceiveSetup.runListener(
            keyLine: ed25519Line().line, profile: listenerProfile(id: "p1"), remove: false, port: nil,
            env: environment(status: .notListening("port in use"))
        )
        XCTAssertTrue(report.contains("isn't listening on port 22622 yet. It reported: port in use"), report)
    }

    func testStatusWaitReadsTheStateFile() throws {
        XCTAssertEqual(ListenerStatus.wait(base: directory, port: 22622, seconds: 0.1), .appNotRunning)
        try ListenerState(listening: true, port: 22622, pid: getpid()).write(base: directory)
        XCTAssertEqual(ListenerStatus.wait(base: directory, port: 22622, seconds: 0.1), .listening)
        try ListenerState(listening: false, pid: getpid(), error: "address in use").write(base: directory)
        XCTAssertEqual(ListenerStatus.wait(base: directory, port: 22622, seconds: 0.1), .notListening("address in use"))
    }
}

// MARK: - The menu bar app's listener

@MainActor
final class ReceiveListenerServiceTests: XCTestCase {
    private var directory = URL(fileURLWithPath: "/")

    override func setUp() async throws {
        directory = try makeTemporaryDirectory()
    }

    override func tearDown() async throws {
        try? FileManager.default.removeItem(at: directory)
    }

    private func freePort() throws -> Int {
        let probe = SSHExecServer(
            hostKey: .ed25519(Curve25519.Signing.PrivateKey()), host: "127.0.0.1", port: 0,
            authorize: { _ in nil }, handler: { _, _, _ in .init(exitStatus: 0) }
        )
        try probe.start()
        defer { probe.stop() }
        return try XCTUnwrap(probe.boundPort)
    }

    func testListensOnlyWhenEnabledAndDeliversThroughTheReceiver() async throws {
        let hostKey = SSHHostKey.ed25519(Curve25519.Signing.PrivateKey())
        let runner = RecordingRunner(output: .init(stdout: Data("Secrets: no grant.\n".utf8), exitStatus: 0))
        let service = ReceiveListenerService(base: directory, loadHostKey: { hostKey }, runner: runner, bindHosts: ["127.0.0.1"])
        let file = ListenerConfigFile(url: ReceiveListener.configURL(base: directory))
        defer { service.stop() }

        service.reconcile()
        XCTAssertNil(service.listeningPort)
        XCTAssertEqual(ListenerState.read(base: directory)?.listening, false)

        let (line, clientKey) = ed25519Line()
        var config = ListenerConfig.empty
        _ = try config.add(try SSHPublicKey.parse(line), profileID: "p1")
        config.enabled = true
        config.port = try freePort()
        try file.write(config)
        service.reconcile()
        XCTAssertEqual(service.listeningPort, config.port)
        XCTAssertEqual(ListenerState.read(base: directory), ListenerState(listening: true, port: config.port, pid: getpid()))

        let client = NIOSSHGranterClient(
            config: BaoT3GranterConfig(name: "Test", host: "127.0.0.1", port: config.port, user: "anyone", hostKey: hostKey.openSSHPublicKey),
            identity: .ed25519(clientKey),
            timeoutSeconds: 5
        )
        let status = try await client.status()
        XCTAssertEqual(status, "Secrets: no grant.")
        let request = try XCTUnwrap(runner.requests.first)
        XCTAssertEqual(request.arguments, ["receive", "--profile", "p1"])
        XCTAssertEqual(request.environment["SSH_ORIGINAL_COMMAND"], "status")

        // A key removed from the file stops working without a restart.
        config.keys = []
        try file.write(config)
        do {
            _ = try await NIOSSHGranterClient(
                config: BaoT3GranterConfig(name: "Test", host: "127.0.0.1", port: config.port, user: "anyone", hostKey: hostKey.openSSHPublicKey),
                identity: .ed25519(clientKey),
                timeoutSeconds: 1
            ).status()
            XCTFail("a removed key must be refused")
        } catch {}

        service.reconcile()
        XCTAssertNil(service.listeningPort, "no keys left, so nothing listens")

        service.stop()
        XCTAssertNil(ListenerState.read(base: directory))
    }

    func testUnsafeFileIsReportedAndNothingListens() throws {
        let file = ListenerConfigFile(url: ReceiveListener.configURL(base: directory))
        var config = ListenerConfig.empty
        _ = try config.add(try SSHPublicKey.parse(ed25519Line().line), profileID: "p1")
        config.enabled = true
        try file.write(config)
        chmod(file.url.path, 0o666)
        let service = ReceiveListenerService(
            base: directory, loadHostKey: { .ed25519(Curve25519.Signing.PrivateKey()) },
            runner: RecordingRunner(), bindHosts: ["127.0.0.1"]
        )
        defer { service.stop() }
        service.reconcile()
        XCTAssertNil(service.listeningPort)
        let state = try XCTUnwrap(ListenerState.read(base: directory))
        XCTAssertFalse(state.listening)
        XCTAssertTrue(state.error?.contains("Other users can change") ?? false, "\(state)")
    }
}
#endif
