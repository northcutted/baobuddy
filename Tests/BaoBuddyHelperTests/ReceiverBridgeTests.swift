#if os(macOS)
import BaoBuddyCore
import CryptoKit
import Foundation
import XCTest
@testable import BaoBuddyHelper

/// A distinctive token that must never show up in an error, an answer's error field or stderr.
private let secretToken = "hvs.CAESIJ-DISTINCTIVE-TOKEN-0123456789abcdef"

private final class Counter: @unchecked Sendable {
    private let lock = NSLock()
    private var value = 0
    func increment() {
        lock.lock()
        value += 1
        lock.unlock()
    }
    var count: Int {
        lock.lock()
        defer { lock.unlock() }
        return value
    }
}

/// An in-memory stand-in for the login Keychain store.
private final class FakeGrantStore: ReceiverGrantStore, @unchecked Sendable {
    struct Failure: Error, LocalizedError {
        var errorDescription: String? { "boom \(secretToken)" }
    }

    private let lock = NSLock()
    private var token: String?
    private var artifacts: [MintedExtensionArtifact] = []
    private var failing = false
    private(set) var lastArtifacts: [MintedExtensionArtifact] = []

    init(token: String? = nil, failing: Bool = false) {
        self.token = token
        self.failing = failing
    }

    var storedToken: String? {
        lock.lock()
        defer { lock.unlock() }
        return token
    }

    func readGrant() throws -> String? {
        lock.lock()
        defer { lock.unlock() }
        if failing { throw Failure() }
        return token
    }

    func artifactNames() throws -> [String] {
        lock.lock()
        defer { lock.unlock() }
        return artifacts.map(\.name).sorted()
    }

    func replaceGrant(_ token: String, artifacts: [MintedExtensionArtifact]) throws -> String? {
        lock.lock()
        defer { lock.unlock() }
        if failing { throw Failure() }
        let previous = self.token
        self.token = token
        self.artifacts = artifacts
        lastArtifacts = artifacts
        return previous
    }

    func deleteRevokedGrant(matching token: String) throws {
        lock.lock()
        defer { lock.unlock() }
        if failing { throw Failure() }
        guard self.token == token else { return }
        self.token = nil
        artifacts = []
    }
}

private func makeProfile(
    id: String = "11111111-2222-3333-4444-555555555555",
    name: String = "Build",
    address: String = "https://bao.example:8200",
    caPEM: String = "",
    namespace: String = "",
    mtls: String = "",
    maxHours: Int = 8
) -> BaoProfile {
    var openbao = BaoOpenBaoConfig(
        address: address,
        caPEM: caPEM,
        mtlsClientIdentity: mtls,
        jwtAuth: BaoJWTAuthConfig(mount: "jwt-alice", role: "granter", issuer: "bao-granter", audience: "", subject: "alice"),
        tokenRoles: BaoTokenRolesConfig(mac: "grant", t3: "grant"),
        grantPolicies: [BaoBuddyPolicy(name: "app-read", label: "Read", elevated: false, defaultSelected: true)],
        maxHours: maxHours,
        keys: [],
        ssh: BaoSSHConfig(role: "", hosts: []),
        githubAppItem: ""
    )
    openbao.namespace = namespace
    return BaoProfile(id: id, version: 1, name: name, openbao: openbao)
}

private func temporaryDirectory(short: Bool = false) throws -> URL {
    // A Unix socket path holds about 100 bytes, so socket tests use a short name under /tmp.
    let base = short ? URL(fileURLWithPath: "/tmp", isDirectory: true) : FileManager.default.temporaryDirectory
    let name = short ? "bb" + UUID().uuidString.prefix(6).lowercased() : "baobuddy-test-" + UUID().uuidString
    let url = base.appendingPathComponent(name, isDirectory: true)
    try FileManager.default.createDirectory(at: url, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
    return url
}

private func mode(of url: URL) -> Int {
    ((try? FileManager.default.attributesOfItem(atPath: url.path)[.posixPermissions]) as? Int) ?? -1
}

// MARK: - Receiver configuration

final class ReceiverConfigTests: XCTestCase {
    private func decode(_ plan: ReceiverConfigPlan) throws -> [String: Any] {
        try XCTUnwrap(JSONSerialization.jsonObject(with: plan.config) as? [String: Any])
    }

    private let directory = URL(fileURLWithPath: "/Users/x/.config/baobuddy/receiver/p1", isDirectory: true)
    private let helper = "/Applications/BaoBuddyHelper.app/Contents/MacOS/BaoBuddyHelper"

    func testBasicConfig() throws {
        let profile = makeProfile(id: "p1", maxHours: 8)
        let plan = try ReceiverConfig.make(profile: profile, directory: directory, helperExecutable: helper)
        let config = try decode(plan)
        XCTAssertEqual(config["openbao_addr"] as? String, "https://bao.example:8200")
        XCTAssertEqual(config["state_dir"] as? String, directory.path + "/state")
        XCTAssertEqual(config["credential_store_command"] as? [String], [helper, "receiver-store", "--profile", "p1"])
        XCTAssertEqual(config["max_ttl_seconds"] as? Int, 8 * 3600)
        XCTAssertEqual(config["required_meta"] as? [String: String], ["on": "remote"])
        XCTAssertNil(config["namespace"])
        XCTAssertNil(config["ca_cert_path"])
        XCTAssertNil(plan.caPEM)
        // No grant files: the receiver rejects these next to credential_store_command.
        for key in ["token_path", "ssh_cert_path", "push_token_path", "ssh_pubkey_path", "file_owner_gid"] {
            XCTAssertNil(config[key], key)
        }
        XCTAssertEqual(plan.config.last, 0x0A)
    }

    func testNamespaceAndPinnedCA() throws {
        let pem = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n\n"
        let profile = makeProfile(id: "p1", address: "https://bao.example/prefix/", caPEM: pem, namespace: " team/a ")
        let plan = try ReceiverConfig.make(profile: profile, directory: directory, helperExecutable: helper)
        let config = try decode(plan)
        XCTAssertEqual(config["namespace"] as? String, "team/a")
        XCTAssertEqual(config["ca_cert_path"] as? String, directory.path + "/ca.pem")
        XCTAssertEqual(config["openbao_addr"] as? String, "https://bao.example/prefix")
        XCTAssertEqual(plan.caPEM, Data("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n".utf8))
    }

    func testRefusesMTLSDemoAndBadAddresses() {
        func message(_ profile: BaoProfile) -> String? {
            do {
                _ = try ReceiverConfig.make(profile: profile, directory: directory, helperExecutable: helper)
                return nil
            } catch {
                return error.localizedDescription
            }
        }
        XCTAssertTrue(message(makeProfile(id: "p1", mtls: "Corp Identity"))?.contains("mTLS") == true)
        XCTAssertTrue(message(makeProfile(id: BaoDemo.profileID, address: BaoDemo.serverAddress))?.contains("demo") == true)
        XCTAssertNotNil(message(makeProfile(id: "p1", address: "http://bao.example:8200")))
        XCTAssertNotNil(message(makeProfile(id: "p1", address: "https://user:pw@bao.example")))
        XCTAssertNotNil(message(makeProfile(id: "p1", address: "https://bao.example?x=1")))
        XCTAssertNotNil(message(makeProfile(id: "../evil")))
        XCTAssertNil(message(makeProfile(id: "p1", address: "http://127.0.0.1:8200")))
    }

    func testRefusesRelativeExecutable() {
        XCTAssertThrowsError(try ReceiverConfig.make(profile: makeProfile(id: "p1"), directory: directory, helperExecutable: "bao-buddy"))
    }
}

// MARK: - SSH keys and authorized_keys

private enum KeyFixtures {
    static func wire(_ parts: [Data]) -> Data {
        var out = Data()
        for part in parts {
            var length = UInt32(part.count).bigEndian
            out.append(Data(bytes: &length, count: 4))
            out.append(part)
        }
        return out
    }

    static func ed25519(comment: String = "iphone") -> String {
        let raw = Curve25519.Signing.PrivateKey().publicKey.rawRepresentation
        let blob = wire([Data("ssh-ed25519".utf8), raw]).base64EncodedString()
        return "ssh-ed25519 \(blob) \(comment)"
    }

    static func ecdsa(comment: String = "iphone") -> String {
        let point = P256.Signing.PrivateKey().publicKey.x963Representation
        let blob = wire([Data("ecdsa-sha2-nistp256".utf8), Data("nistp256".utf8), point]).base64EncodedString()
        return "ecdsa-sha2-nistp256 \(blob) \(comment)"
    }
}

final class SSHPublicKeyTests: XCTestCase {
    func testAcceptsBothSupportedTypes() throws {
        let ed = try SSHPublicKey.parse(KeyFixtures.ed25519(comment: "Eddie's iPhone!"))
        XCTAssertEqual(ed.type, "ssh-ed25519")
        XCTAssertEqual(ed.comment, "Eddie-s-iPhone")
        let ec = try SSHPublicKey.parse(KeyFixtures.ecdsa() + "\n")
        XCTAssertEqual(ec.type, "ecdsa-sha2-nistp256")
    }

    func testCommentFallbackAndCharacters() {
        XCTAssertEqual(SSHPublicKey.sanitizeComment(""), "baobuddy")
        XCTAssertEqual(SSHPublicKey.sanitizeComment("a\"b c$(x)"), "a-b-c-x")
        XCTAssertEqual(SSHPublicKey.sanitizeComment("me@host.local_1-x"), "me@host.local_1-x")
    }

    func testRejectsMalformedKeys() throws {
        let good = KeyFixtures.ed25519()
        let blob = try XCTUnwrap(good.split(separator: " ").dropFirst().first.map(String.init))
        let invalid = [
            "",
            "   ",
            good + "\n" + good,
            "command=\"/bin/sh\" " + good,
            "restrict " + good,
            "ssh-rsa " + blob + " x",
            "ssh-ed25519",
            "ssh-ed25519 not-base64!! x",
            "ecdsa-sha2-nistp256 " + blob + " x",
            "ssh-ed25519 " + Data("short".utf8).base64EncodedString() + " x",
            "ssh-ed25519 " + KeyFixtures.wire([Data("ssh-ed25519".utf8), Data(count: 31)]).base64EncodedString()
        ]
        for line in invalid {
            XCTAssertThrowsError(try SSHPublicKey.parse(line), line)
        }
    }
}

final class AuthorizedKeysTests: XCTestCase {
    private let executable = "/Applications/BaoBuddyHelper.app/Contents/MacOS/BaoBuddyHelper"
    private var directory = URL(fileURLWithPath: "/")

    override func setUpWithError() throws {
        directory = try temporaryDirectory()
    }

    override func tearDown() {
        try? FileManager.default.removeItem(at: directory)
    }

    private func environment(
        loginAnswers: Bool = true,
        hostKeyPath: String? = nil,
        receiver: Bool = true
    ) -> ReceiveSetupEnvironment {
        var env = ReceiveSetupEnvironment(
            authorizedKeys: directory.appendingPathComponent(".ssh/authorized_keys"),
            executablePath: executable,
            computerName: { "Eddie's Mac" },
            localHostName: { "eddies-mac.local" },
            userName: { "eddie" },
            remoteLoginAnswers: { loginAnswers },
            receiverAvailable: { receiver }
        )
        if let hostKeyPath { env.hostKeyPath = hostKeyPath }
        return env
    }

    private func read(_ env: ReceiveSetupEnvironment) throws -> String {
        try String(contentsOf: env.authorizedKeys, encoding: .utf8)
    }

    func testAddCreatesPrivateFileAndDirectory() throws {
        let env = environment()
        let key = KeyFixtures.ed25519()
        let profile = makeProfile(id: "p1")
        let report = try ReceiveSetup.run(keyLine: key, profile: profile, remove: false, env: env)
        let parsed = try SSHPublicKey.parse(key)
        XCTAssertEqual(
            try read(env),
            "command=\"\(executable) receive --profile p1\",restrict ssh-ed25519 \(parsed.blob) iphone\n"
        )
        XCTAssertEqual(mode(of: env.authorizedKeys), 0o600)
        XCTAssertEqual(mode(of: env.authorizedKeys.deletingLastPathComponent()), 0o700)
        XCTAssertTrue(report.contains("Authorized this key"))
        XCTAssertTrue(report.contains("Remote Login: on"))
    }

    func testReportListsHostValuesAndJSON() throws {
        let hostKey = directory.appendingPathComponent("host.pub")
        let hostBlob = KeyFixtures.wire([Data("ssh-ed25519".utf8), Data(count: 32)]).base64EncodedString()
        try "ssh-ed25519 \(hostBlob) root@host\n".write(to: hostKey, atomically: true, encoding: .utf8)
        let report = try ReceiveSetup.run(
            keyLine: KeyFixtures.ecdsa(),
            profile: makeProfile(id: "p1"),
            remove: false,
            env: environment(loginAnswers: false, hostKeyPath: hostKey.path)
        )
        XCTAssertTrue(report.contains("Remote Login: off"))
        XCTAssertTrue(report.contains("System Settings → General → Sharing → Remote Login"))
        XCTAssertTrue(report.contains("PasswordAuthentication no"))
        XCTAssertTrue(report.contains("Target Name:         Eddie's Mac"))
        XCTAssertTrue(report.contains("Host or IP:          eddies-mac.local"))
        XCTAssertTrue(report.contains("Port:                22"))
        XCTAssertTrue(report.contains("SSH User:            eddie"))
        XCTAssertTrue(report.contains("Pinned SSH Host Key: ssh-ed25519 \(hostBlob)\n"))
        XCTAssertFalse(report.contains("root@host"))
        XCTAssertTrue(report.contains("\"remote_targets\""))
        XCTAssertTrue(report.contains("\"host_key\" : \"ssh-ed25519 \(hostBlob)\""))
    }

    func testUnreadableHostKeyExplainsKeyscan() throws {
        let report = try ReceiveSetup.run(
            keyLine: KeyFixtures.ed25519(),
            profile: makeProfile(id: "p1"),
            remove: false,
            env: environment(hostKeyPath: directory.appendingPathComponent("missing.pub").path, receiver: false)
        )
        XCTAssertTrue(report.contains("ssh-keyscan -t ed25519 eddies-mac.local"))
        XCTAssertTrue(report.contains("doesn't include the receiver"))
    }

    func testExistingLinesSurviveByteForByte() throws {
        let env = environment()
        try FileManager.default.createDirectory(at: env.authorizedKeys.deletingLastPathComponent(), withIntermediateDirectories: true)
        let existing = "# my keys\r\nssh-rsa AAAAB3Nza old@laptop\r\n\r\ncommand=\"/bin/true\",restrict ssh-ed25519 AAAAC3Nz other"
        try existing.write(to: env.authorizedKeys, atomically: true, encoding: .utf8)
        try FileManager.default.setAttributes([.posixPermissions: 0o644], ofItemAtPath: env.authorizedKeys.path)
        let key = KeyFixtures.ed25519()
        _ = try ReceiveSetup.run(keyLine: key, profile: makeProfile(id: "p1"), remove: false, env: env)
        let after = try read(env)
        XCTAssertTrue(after.hasPrefix(existing + "\ncommand=\""))
        XCTAssertEqual(mode(of: env.authorizedKeys), 0o644)

        _ = try ReceiveSetup.run(keyLine: key, profile: makeProfile(id: "p1"), remove: true, env: env)
        XCTAssertEqual(try read(env), existing + "\n")
    }

    func testAlreadyAuthorizedChangesNothing() throws {
        let env = environment()
        let key = KeyFixtures.ed25519()
        _ = try ReceiveSetup.run(keyLine: key, profile: makeProfile(id: "p1"), remove: false, env: env)
        let first = try read(env)
        let report = try ReceiveSetup.run(keyLine: key + "-changed", profile: makeProfile(id: "p1"), remove: false, env: env)
        XCTAssertTrue(report.contains("already authorized"))
        XCTAssertEqual(try read(env), first)
    }

    func testConflictingLineIsRefused() throws {
        let env = environment()
        let key = KeyFixtures.ed25519()
        let parsed = try SSHPublicKey.parse(key)
        try FileManager.default.createDirectory(at: env.authorizedKeys.deletingLastPathComponent(), withIntermediateDirectories: true)
        let existing = "ssh-rsa AAAAB3Nza old@laptop\nssh-ed25519 \(parsed.blob) unrestricted\n"
        try existing.write(to: env.authorizedKeys, atomically: true, encoding: .utf8)
        XCTAssertThrowsError(try ReceiveSetup.run(keyLine: key, profile: makeProfile(id: "p1"), remove: false, env: env)) { error in
            XCTAssertTrue(error.localizedDescription.contains("Line 2"))
            XCTAssertTrue(error.localizedDescription.contains("Remove that line first"))
        }
        XCTAssertEqual(try read(env), existing)

        // Remove leaves a line this command didn't write.
        let report = try ReceiveSetup.run(keyLine: key, profile: makeProfile(id: "p1"), remove: true, env: env)
        XCTAssertTrue(report.contains("left alone"))
        XCTAssertEqual(try read(env), existing)
    }

    func testRemoveOnlyTouchesLinesForThatKeyAndProfile() throws {
        let env = environment()
        let key = KeyFixtures.ed25519()
        let other = KeyFixtures.ecdsa()
        let p1 = makeProfile(id: "p1")
        _ = try ReceiveSetup.run(keyLine: key, profile: p1, remove: false, env: env)
        _ = try ReceiveSetup.run(keyLine: other, profile: p1, remove: false, env: env)
        let both = try read(env)

        // A different profile id means a different line, so nothing is removed.
        let miss = try ReceiveSetup.run(keyLine: key, profile: makeProfile(id: "p2"), remove: true, env: env)
        XCTAssertTrue(miss.contains("No line written"))
        XCTAssertTrue(miss.contains("left alone"))
        XCTAssertEqual(try read(env), both)

        let hit = try ReceiveSetup.run(keyLine: key, profile: p1, remove: true, env: env)
        XCTAssertTrue(hit.contains("Removed the line"))
        let remaining = try read(env)
        XCTAssertEqual(remaining.split(separator: "\n").count, 1)
        XCTAssertTrue(remaining.contains("ecdsa-sha2-nistp256"))
        XCTAssertFalse(remaining.contains("ssh-ed25519"))
    }

    func testSymlinkIsRefused() throws {
        let env = environment()
        try FileManager.default.createDirectory(at: env.authorizedKeys.deletingLastPathComponent(), withIntermediateDirectories: true)
        let target = directory.appendingPathComponent("elsewhere")
        try "x\n".write(to: target, atomically: true, encoding: .utf8)
        try FileManager.default.createSymbolicLink(at: env.authorizedKeys, withDestinationURL: target)
        XCTAssertThrowsError(try ReceiveSetup.run(keyLine: KeyFixtures.ed25519(), profile: makeProfile(id: "p1"), remove: false, env: env)) { error in
            XCTAssertTrue(error.localizedDescription.contains("symbolic link"))
        }
        XCTAssertEqual(try String(contentsOf: target, encoding: .utf8), "x\n")
    }

    func testUnsafeCharactersAreNamed() throws {
        var env = environment()
        env.executablePath = "/Users/Jane Doe/Applications/BaoBuddyHelper.app/Contents/MacOS/BaoBuddyHelper"
        XCTAssertThrowsError(try ReceiveSetup.run(keyLine: KeyFixtures.ed25519(), profile: makeProfile(id: "p1"), remove: false, env: env)) { error in
            XCTAssertTrue(error.localizedDescription.contains("program path"))
            XCTAssertTrue(error.localizedDescription.contains("a space"))
        }
        XCTAssertThrowsError(try AuthorizedKeys.options(executable: executable, profileID: "a\"b")) { error in
            XCTAssertTrue(error.localizedDescription.contains("profile id"))
        }
        XCTAssertFalse(FileManager.default.fileExists(atPath: env.authorizedKeys.path))
    }

    func testProfileThatCannotBeServedIsRefusedBeforeAuthorizing() throws {
        let env = environment()
        XCTAssertThrowsError(try ReceiveSetup.run(keyLine: KeyFixtures.ed25519(), profile: makeProfile(id: "p1", mtls: "Id"), remove: false, env: env))
        XCTAssertFalse(FileManager.default.fileExists(atPath: env.authorizedKeys.path))
    }
}

// MARK: - Store request handler

final class ReceiverStoreHandlerTests: XCTestCase {
    private func handler(
        store: FakeGrantStore,
        profiles: [BaoProfile] = [makeProfile(id: "p1")],
        events: Counter = Counter()
    ) -> ReceiverStoreHandler {
        ReceiverStoreHandler(
            profile: { id in profiles.first { $0.id == id } },
            store: { _ in store },
            didChange: { _ in events.increment() }
        )
    }

    private func call(_ handler: ReceiverStoreHandler, _ request: [String: Any]) throws -> [String: Any] {
        let data = try JSONSerialization.data(withJSONObject: request)
        return try XCTUnwrap(JSONSerialization.jsonObject(with: handler.handle(data)) as? [String: Any])
    }

    private func callRaw(_ handler: ReceiverStoreHandler, _ data: Data) throws -> [String: Any] {
        try XCTUnwrap(JSONSerialization.jsonObject(with: handler.handle(data)) as? [String: Any])
    }

    func testPutReturnsPreviousTokenAndStoresArtifacts() throws {
        let store = FakeGrantStore(token: "old-token")
        let events = Counter()
        let h = handler(store: store, events: events)
        let answer = try call(h, [
            "version": 1, "op": "put", "profile": "p1", "token": secretToken,
            "artifacts": [
                ["name": "aws", "content": "creds", "expires_at": 1_800_000_000],
                ["name": "forever", "content": "x", "expires_at": 0]
            ]
        ])
        XCTAssertEqual(answer["ok"] as? Bool, true)
        XCTAssertEqual((answer["result"] as? [String: Any])?["previous_token"] as? String, "old-token")
        XCTAssertEqual(store.storedToken, secretToken)
        XCTAssertEqual(store.lastArtifacts.map(\.expiresAt), [1_800_000_000, nil])
        XCTAssertEqual(events.count, 1)

        let second = try call(h, ["version": 1, "op": "put", "profile": "p1", "token": "newer", "artifacts": []])
        XCTAssertEqual((second["result"] as? [String: Any])?["previous_token"] as? String, secretToken)
    }

    func testPutWithNothingStoredReturnsEmptyPrevious() throws {
        let answer = try call(handler(store: FakeGrantStore()), ["version": 1, "op": "put", "profile": "p1", "token": "t1", "artifacts": []])
        XCTAssertEqual((answer["result"] as? [String: Any])?["previous_token"] as? String, "")
    }

    func testGetReportsTokenAndArtifactNames() throws {
        let store = FakeGrantStore()
        let h = handler(store: store)
        var answer = try call(h, ["version": 1, "op": "get", "profile": "p1"])
        var result = try XCTUnwrap(answer["result"] as? [String: Any])
        XCTAssertEqual(result["token"] as? String, "")
        XCTAssertEqual(result["artifacts"] as? [String], [])

        _ = try call(h, ["version": 1, "op": "put", "profile": "p1", "token": "t1", "artifacts": [["name": "b", "content": "1", "expires_at": 0], ["name": "a", "content": "2", "expires_at": 0]]])
        answer = try call(h, ["version": 1, "op": "get", "profile": "p1"])
        result = try XCTUnwrap(answer["result"] as? [String: Any])
        XCTAssertEqual(result["token"] as? String, "t1")
        XCTAssertEqual(result["artifacts"] as? [String], ["a", "b"])
        XCTAssertNil(result["content"])
    }

    func testDeleteOnlyRemovesMatchingToken() throws {
        let store = FakeGrantStore(token: "t1")
        let events = Counter()
        let h = handler(store: store, events: events)
        var answer = try call(h, ["version": 1, "op": "delete", "profile": "p1", "token": "different"])
        XCTAssertEqual(answer["ok"] as? Bool, true)
        XCTAssertEqual((answer["result"] as? [String: Any])?.count, 0)
        XCTAssertEqual(store.storedToken, "t1")
        answer = try call(h, ["version": 1, "op": "delete", "profile": "p1", "token": "t1"])
        XCTAssertEqual(answer["ok"] as? Bool, true)
        XCTAssertNil(store.storedToken)
        // Deleting when nothing is stored is also success.
        answer = try call(h, ["version": 1, "op": "delete", "profile": "p1", "token": "t1"])
        XCTAssertEqual(answer["ok"] as? Bool, true)
        XCTAssertEqual(events.count, 3)
    }

    func testUnknownAndDemoProfilesAreRefused() throws {
        let demo = makeProfile(id: BaoDemo.profileID, address: BaoDemo.serverAddress)
        let store = FakeGrantStore()
        let h = handler(store: store, profiles: [makeProfile(id: "p1"), demo])
        let unknown = try call(h, ["version": 1, "op": "put", "profile": "nope", "token": "t1", "artifacts": []])
        XCTAssertEqual(unknown["ok"] as? Bool, false)
        let demoAnswer = try call(h, ["version": 1, "op": "put", "profile": BaoDemo.profileID, "token": "t1", "artifacts": []])
        XCTAssertEqual(demoAnswer["ok"] as? Bool, false)
        XCTAssertNil(store.storedToken)
        let missing = try call(h, ["version": 1, "op": "get"])
        XCTAssertEqual(missing["ok"] as? Bool, false)
    }

    func testMalformedRequestsAreRefused() throws {
        let store = FakeGrantStore()
        let h = handler(store: store)
        let bad: [Data] = [
            Data("not json".utf8),
            Data("[]".utf8),
            Data("{}".utf8),
            Data(#"{"version":2,"op":"get","profile":"p1"}"#.utf8),
            Data(#"{"version":1,"op":"explode","profile":"p1"}"#.utf8),
            Data(#"{"version":1,"op":"put","profile":"p1"}"#.utf8),
            Data(#"{"version":1,"op":"put","profile":"p1","token":"has space"}"#.utf8),
            Data(#"{"version":1,"op":"put","profile":"p1","token":"t","artifacts":[{"name":"a","content":"x"}]}"#.utf8),
            Data(#"{"version":1,"op":"put","profile":"p1","token":"t","artifacts":[{"name":"a","content":"x","expires_at":0},{"name":"a","content":"y","expires_at":0}]}"#.utf8),
            Data(#"{"version":1,"op":"put","profile":"p1","token":"t","artifacts":[{"name":"","content":"x","expires_at":0}]}"#.utf8),
            Data(#"{"version":1,"op":"delete","profile":"p1"}"#.utf8)
        ]
        for data in bad {
            let answer = try callRaw(h, data)
            XCTAssertEqual(answer["ok"] as? Bool, false, String(decoding: data, as: UTF8.self))
            XCTAssertTrue((answer["error"] as? String)?.isEmpty == false)
        }
        XCTAssertNil(store.storedToken)
    }

    func testOversizedRequestIsRefused() throws {
        let filler = String(repeating: "a", count: ReceiverStoreWire.maxMessageBytes)
        let data = Data(#"{"version":1,"op":"get","profile":"p1","x":"\#(filler)"}"#.utf8)
        let answer = try callRaw(handler(store: FakeGrantStore()), data)
        XCTAssertEqual(answer["ok"] as? Bool, false)
        XCTAssertTrue((answer["error"] as? String)?.contains("too large") == true)
    }

    func testStoreFailureNeverEchoesTheToken() throws {
        let store = FakeGrantStore(failing: true)
        let h = handler(store: store)
        for request in [
            ["version": 1, "op": "put", "profile": "p1", "token": secretToken, "artifacts": []],
            ["version": 1, "op": "get", "profile": "p1"],
            ["version": 1, "op": "delete", "profile": "p1", "token": secretToken]
        ] as [[String: Any]] {
            let data = h.handle(try JSONSerialization.data(withJSONObject: request))
            let text = String(decoding: data, as: UTF8.self)
            XCTAssertFalse(text.contains(secretToken), text)
            XCTAssertTrue(text.contains("\"ok\":false"))
            XCTAssertFalse(text.contains("\n"))
        }
    }

    func testEveryRefusalOmitsTheToken() throws {
        let h = handler(store: FakeGrantStore())
        let requests: [[String: Any]] = [
            ["version": 1, "op": "put", "profile": "nope", "token": secretToken, "artifacts": []],
            ["version": 9, "op": "put", "profile": "p1", "token": secretToken],
            ["version": 1, "op": "nonsense", "profile": "p1", "token": secretToken],
            ["version": 1, "op": "put", "profile": "p1", "token": secretToken, "artifacts": [["name": "a"]]]
        ]
        for request in requests {
            let text = String(decoding: h.handle(try JSONSerialization.data(withJSONObject: request)), as: UTF8.self)
            XCTAssertFalse(text.contains(secretToken), text)
        }
    }
}

// MARK: - Socket round trip and client behaviour

final class ReceiverStoreSocketTests: XCTestCase {
    private var directory = URL(fileURLWithPath: "/")
    private var servers: [ReceiverStoreServer] = []

    override func setUpWithError() throws {
        directory = try temporaryDirectory(short: true)
    }

    override func tearDown() {
        servers.forEach { $0.stop() }
        servers = []
        try? FileManager.default.removeItem(at: directory)
    }

    private var socketPath: String { directory.appendingPathComponent("receiver.sock").path }

    private func makeServer(
        store: FakeGrantStore = FakeGrantStore(),
        readTimeout: TimeInterval = 5,
        maxBytes: Int = ReceiverStoreWire.maxMessageBytes
    ) -> ReceiverStoreServer {
        let profiles = [makeProfile(id: "p1")]
        let server = ReceiverStoreServer(
            socketPath: socketPath,
            handler: ReceiverStoreHandler(profile: { id in profiles.first { $0.id == id } }, store: { _ in store }),
            readTimeout: readTimeout,
            maxMessageBytes: maxBytes
        )
        servers.append(server)
        return server
    }

    private func client(launch: @escaping @Sendable () -> Void = {}) -> ReceiverStoreClient {
        ReceiverStoreClient(socketPath: socketPath, launchApp: launch, retryInterval: 0.02, retryWindow: 0.3, responseTimeout: 3)
    }

    private func run(_ client: ReceiverStoreClient, args: [String] = ["--profile", "p1"], input: String) -> (status: Int32, out: String, err: [String]) {
        var out = Data()
        var err: [String] = []
        let status = ReceiverStoreCommand.run(
            args: args,
            input: Data(input.utf8),
            client: client,
            stdout: { out.append($0) },
            stderr: { err.append($0) }
        )
        return (status, String(decoding: out, as: UTF8.self), err)
    }

    func testRoundTripForAllOperations() throws {
        let store = FakeGrantStore(token: "old")
        XCTAssertEqual(try makeServer(store: store).start(), .listening)
        let c = client()

        var result = run(c, input: #"{"version":1,"op":"put","token":"\#(secretToken)","artifacts":[{"name":"n","content":"c","expires_at":0}]}"#)
        XCTAssertEqual(result.status, 0, result.err.joined())
        XCTAssertEqual(result.out, "{\"previous_token\":\"old\"}\n")
        XCTAssertEqual(store.storedToken, secretToken)

        result = run(c, input: #"{"version":1,"op":"get"}"#)
        XCTAssertEqual(result.status, 0)
        XCTAssertEqual(result.out, "{\"artifacts\":[\"n\"],\"token\":\"\(secretToken)\"}\n")

        result = run(c, input: #"{"version":1,"op":"delete","token":"\#(secretToken)"}"#)
        XCTAssertEqual(result.status, 0)
        XCTAssertEqual(result.out, "{}\n")
        XCTAssertNil(store.storedToken)
    }

    func testServerErrorsBecomeOneStderrLineAndExitOne() throws {
        XCTAssertEqual(try makeServer(store: FakeGrantStore(failing: true)).start(), .listening)
        let c = client()
        var result = run(c, args: ["--profile", "other"], input: #"{"version":1,"op":"get"}"#)
        XCTAssertEqual(result.status, 1)
        XCTAssertEqual(result.out, "")
        XCTAssertEqual(result.err.count, 1)
        XCTAssertTrue(result.err[0].contains("No saved profile"))

        result = run(c, input: #"{"version":1,"op":"put","token":"\#(secretToken)","artifacts":[]}"#)
        XCTAssertEqual(result.status, 1)
        XCTAssertEqual(result.out, "")
        XCTAssertEqual(result.err.count, 1)
        XCTAssertFalse(result.err.joined().contains(secretToken))
    }

    func testClientRedactsATokenAServerErrorEchoes() {
        XCTAssertEqual(ReceiverStoreCommand.oneLine("bad \(secretToken)\n  line", redacting: secretToken), "bad [token]   line")
    }

    func testSocketFileIsPrivateAndRemovedOnStop() throws {
        let server = makeServer()
        XCTAssertEqual(try server.start(), .listening)
        XCTAssertEqual(mode(of: URL(fileURLWithPath: socketPath)), 0o600)
        server.stop()
        XCTAssertFalse(FileManager.default.fileExists(atPath: socketPath))
    }

    func testStaleSocketFileIsReplaced() throws {
        let stale = try ReceiverSocket.listen(path: socketPath)
        close(stale)
        XCTAssertTrue(FileManager.default.fileExists(atPath: socketPath))
        XCTAssertEqual(try makeServer().start(), .listening)
        XCTAssertEqual(run(client(), input: #"{"version":1,"op":"get"}"#).status, 0)
    }

    func testLiveInstanceIsNotStolenAndNonSocketsAreNotRemoved() throws {
        let first = makeServer()
        XCTAssertEqual(try first.start(), .listening)
        let second = makeServer()
        XCTAssertEqual(try second.start(), .alreadyRunning)
        second.stop()
        // The first server still answers, and stopping the second didn't unlink its socket.
        XCTAssertEqual(run(client(), input: #"{"version":1,"op":"get"}"#).status, 0)
        first.stop()

        try "keep me".write(toFile: socketPath, atomically: true, encoding: .utf8)
        XCTAssertThrowsError(try makeServer().start())
        XCTAssertEqual(try String(contentsOfFile: socketPath, encoding: .utf8), "keep me")
    }

    func testTooLongSocketPathFailsClearly() {
        let long = "/tmp/" + String(repeating: "a", count: 120) + "/receiver.sock"
        let server = ReceiverStoreServer(socketPath: long, handler: ReceiverStoreHandler(profile: { _ in nil }, store: { _ in FakeGrantStore() }))
        XCTAssertThrowsError(try server.start()) { error in
            XCTAssertTrue(error.localizedDescription.contains("shorter"))
        }
    }

    func testOversizedRequestGetsAnError() throws {
        XCTAssertEqual(try makeServer(maxBytes: 1024).start(), .listening)
        let fd = try ReceiverSocket.connect(path: socketPath)
        defer { close(fd) }
        let big = Data(#"{"version":1,"op":"get","profile":"p1","x":""#.utf8) + Data(repeating: 0x61, count: 4000) + Data("\"}\n".utf8)
        XCTAssertTrue(ReceiverSocket.writeAll(fd: fd, big, deadline: Date().addingTimeInterval(2)))
        guard case let .message(answer) = ReceiverSocket.readMessage(fd: fd, maxBytes: 4096, deadline: Date().addingTimeInterval(2)) else {
            return XCTFail("no answer")
        }
        XCTAssertTrue(String(decoding: answer, as: UTF8.self).contains("too large"))
    }

    func testSlowClientTimesOut() throws {
        XCTAssertEqual(try makeServer(readTimeout: 0.3).start(), .listening)
        let fd = try ReceiverSocket.connect(path: socketPath)
        defer { close(fd) }
        let started = Date()
        guard case let .message(answer) = ReceiverSocket.readMessage(fd: fd, maxBytes: 4096, deadline: Date().addingTimeInterval(3)) else {
            return XCTFail("no answer")
        }
        XCTAssertLessThan(Date().timeIntervalSince(started), 2)
        XCTAssertTrue(String(decoding: answer, as: UTF8.self).contains("Timed out"))
    }

    func testNothingListeningTriesTheLauncherOnceThenGivesTheFixedMessage() {
        let launches = Counter()
        let started = Date()
        let result = run(client(launch: { launches.increment() }), input: #"{"version":1,"op":"put","token":"\#(secretToken)","artifacts":[]}"#)
        XCTAssertEqual(result.status, 1)
        XCTAssertEqual(result.out, "")
        XCTAssertEqual(result.err, ["BaoBuddy isn't running on this Mac. Open BaoBuddy, or turn on Launch at Login, and try again."])
        XCTAssertEqual(launches.count, 1)
        XCTAssertGreaterThanOrEqual(Date().timeIntervalSince(started), 0.25)
        XCTAssertFalse(result.err.joined().contains(secretToken))
    }

    func testClientConnectsOnceTheLaunchedAppStartsListening() throws {
        let server = makeServer()
        let launches = Counter()
        let c = client(launch: {
            launches.increment()
            DispatchQueue.global().asyncAfter(deadline: .now() + 0.1) { _ = try? server.start() }
        })
        let result = run(c, input: #"{"version":1,"op":"get"}"#)
        XCTAssertEqual(result.status, 0, result.err.joined())
        XCTAssertEqual(launches.count, 1)
    }

    func testRunningServerNeverTriggersTheLauncher() throws {
        XCTAssertEqual(try makeServer().start(), .listening)
        let launches = Counter()
        XCTAssertEqual(run(client(launch: { launches.increment() }), input: #"{"version":1,"op":"get"}"#).status, 0)
        XCTAssertEqual(launches.count, 0)
    }

    func testBadArgumentsAndInput() {
        let c = client()
        XCTAssertEqual(run(c, args: [], input: "{}").status, 2)
        XCTAssertEqual(run(c, args: ["--profile"], input: "{}").status, 2)
        XCTAssertEqual(run(c, args: ["--profile", "p1", "extra"], input: "{}").status, 2)
        XCTAssertEqual(run(c, input: "not json").status, 1)
        XCTAssertEqual(run(c, input: "[1]").status, 1)
        var errors: [String] = []
        let status = ReceiverStoreCommand.run(args: ["--profile", "p1"], input: Data(), inputOversized: true, client: c, stdout: { _ in }, stderr: { errors.append($0) })
        XCTAssertEqual(status, 1)
        XCTAssertEqual(errors.count, 1)
    }

    func testAppLauncherOnlyActsInsideABundle() {
        XCTAssertEqual(RunningExecutable.enclosingApp(of: URL(fileURLWithPath: "/Applications/BaoBuddyHelper.app/Contents/MacOS/BaoBuddyHelper"))?.path, "/Applications/BaoBuddyHelper.app")
        XCTAssertNil(RunningExecutable.enclosingApp(of: URL(fileURLWithPath: "/usr/local/bin/bao-buddy")))
        XCTAssertNil(RunningExecutable.enclosingApp(of: URL(fileURLWithPath: "/x/.build/debug/BaoBuddyHelper")))
    }
}

// MARK: - The forced command

final class ReceiveCommandTests: XCTestCase {
    private var directory = URL(fileURLWithPath: "/")

    override func setUpWithError() throws {
        directory = try temporaryDirectory()
    }

    override func tearDown() {
        try? FileManager.default.removeItem(at: directory)
    }

    private func makeBundle(withReceiver: Bool) throws -> URL {
        let app = directory.appendingPathComponent("BaoBuddyHelper.app/Contents", isDirectory: true)
        try FileManager.default.createDirectory(at: app.appendingPathComponent("MacOS"), withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: app.appendingPathComponent("Helpers"), withIntermediateDirectories: true)
        let executable = app.appendingPathComponent("MacOS/BaoBuddyHelper")
        try "#!/bin/sh\n".write(to: executable, atomically: true, encoding: .utf8)
        if withReceiver {
            let receiver = app.appendingPathComponent("Helpers/baobuddy-receiver")
            try "#!/bin/sh\n".write(to: receiver, atomically: true, encoding: .utf8)
            try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: receiver.path)
        }
        return executable
    }

    func testParse() throws {
        XCTAssertEqual(try ReceiveCommand.parse([]), .init())
        XCTAssertEqual(try ReceiveCommand.parse(["--profile", "abc"]), .init(profile: "abc"))
        XCTAssertEqual(try ReceiveCommand.parse(["--profile=abc", "status"]), .init(profile: "abc", word: "status"))
        XCTAssertEqual(try ReceiveCommand.parse(["doctor", "--profile", "Build"]), .init(profile: "Build", word: "doctor"))
        for bad in [["install"], ["status", "doctor"], ["--config", "x"], ["--profile"], ["--profile", "a", "--profile", "b"], ["status", "extra"]] {
            XCTAssertThrowsError(try ReceiveCommand.parse(bad), bad.joined(separator: " "))
        }
    }

    func testFindsTheReceiverInTheBundleOrNextToTheExecutable() throws {
        let executable = try makeBundle(withReceiver: true)
        XCTAssertEqual(ReceiveCommand.bundledReceiver(executable: executable)?.lastPathComponent, "baobuddy-receiver")
        XCTAssertTrue(ReceiveCommand.bundledReceiver(executable: executable)?.path.hasSuffix("Contents/Helpers/baobuddy-receiver") == true)

        let loose = directory.appendingPathComponent("bin", isDirectory: true)
        try FileManager.default.createDirectory(at: loose, withIntermediateDirectories: true)
        let tool = loose.appendingPathComponent("BaoBuddyHelper")
        XCTAssertNil(ReceiveCommand.bundledReceiver(executable: tool))
        let sibling = loose.appendingPathComponent("baobuddy-receiver")
        try "x".write(to: sibling, atomically: true, encoding: .utf8)
        XCTAssertNil(ReceiveCommand.bundledReceiver(executable: tool), "not executable yet")
        try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: sibling.path)
        XCTAssertEqual(ReceiveCommand.bundledReceiver(executable: tool)?.path, sibling.path)
    }

    func testPrepareWritesPrivateFilesOnlyWhenChanged() throws {
        let executable = try makeBundle(withReceiver: true)
        let base = directory.appendingPathComponent("config", isDirectory: true)
        let profile = makeProfile(id: "p1", caPEM: "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----")
        let (receiver, argv) = try ReceiveCommand.prepare(options: .init(profile: "p1", word: "status"), profile: profile, base: base, executable: executable)
        XCTAssertTrue(receiver.path.hasSuffix("Contents/Helpers/baobuddy-receiver"))
        let dir = base.appendingPathComponent("receiver/p1", isDirectory: true)
        XCTAssertEqual(argv, ["baobuddy-receiver", "--config", dir.appendingPathComponent("receiver.json").path, "status"])

        XCTAssertEqual(mode(of: dir.appendingPathComponent("receiver.json")), 0o600)
        XCTAssertEqual(mode(of: dir.appendingPathComponent("ca.pem")), 0o600)
        XCTAssertEqual(mode(of: dir.appendingPathComponent("state")), 0o700)
        XCTAssertEqual(mode(of: dir), 0o700)
        XCTAssertEqual(mode(of: base.appendingPathComponent("receiver")), 0o700)

        let config = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(contentsOf: dir.appendingPathComponent("receiver.json"))) as? [String: Any])
        XCTAssertEqual((config["credential_store_command"] as? [String])?.first, executable.path)

        // A second run rewrites nothing: the file keeps its inode.
        func inode(_ name: String) -> UInt64 {
            var info = stat()
            stat(dir.appendingPathComponent(name).path, &info)
            return UInt64(info.st_ino)
        }
        let before = (inode("receiver.json"), inode("ca.pem"))
        _ = try ReceiveCommand.prepare(options: .init(), profile: profile, base: base, executable: executable)
        XCTAssertEqual(before.0, inode("receiver.json"))
        XCTAssertEqual(before.1, inode("ca.pem"))

        // Dropping the pin removes the CA file and the key.
        _ = try ReceiveCommand.prepare(options: .init(), profile: makeProfile(id: "p1"), base: base, executable: executable)
        XCTAssertFalse(FileManager.default.fileExists(atPath: dir.appendingPathComponent("ca.pem").path))
    }

    func testMissingReceiverIsReportedWithoutWritingFiles() throws {
        let executable = try makeBundle(withReceiver: false)
        let base = directory.appendingPathComponent("config", isDirectory: true)
        XCTAssertThrowsError(try ReceiveCommand.prepare(options: .init(), profile: makeProfile(id: "p1"), base: base, executable: executable)) { error in
            XCTAssertEqual(error.localizedDescription, "This build of BaoBuddy doesn't include the receiver.")
        }
        XCTAssertFalse(FileManager.default.fileExists(atPath: base.path))
    }

    func testRefusedProfilesWriteNothing() throws {
        let executable = try makeBundle(withReceiver: true)
        let base = directory.appendingPathComponent("config", isDirectory: true)
        XCTAssertThrowsError(try ReceiveCommand.prepare(options: .init(), profile: makeProfile(id: "p1", mtls: "Id"), base: base, executable: executable))
        XCTAssertFalse(FileManager.default.fileExists(atPath: base.path))
    }
}
#endif
