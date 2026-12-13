@testable import BaoBuddyCore
import CryptoKit
import Foundation
import XCTest

private final class InMemoryMacGrantStore: AgentGrantStore, @unchecked Sendable {
    var token: String?
    var artifacts: [String: String] = [:]

    func readGrant() throws -> String? { token }

    func deleteRevokedGrant(matching expected: String) throws {
        guard token == expected else { throw CocoaError(.fileReadCorruptFile) }
        token = nil
    }

    func replaceGrant(_ newToken: String, artifacts list: [MintedExtensionArtifact]) throws -> String? {
        let previous = token
        artifacts = Dictionary(uniqueKeysWithValues: list.map { ($0.name, $0.content) })
        token = newToken
        return previous
    }
}

private final class AgentTestStores: @unchecked Sendable {
    private let lock = NSLock()
    private var entries: [UUID: InMemoryMacGrantStore] = [:]

    func slot(_ id: UUID) -> InMemoryMacGrantStore {
        lock.withLock {
            if let existing = entries[id] { return existing }
            let store = InMemoryMacGrantStore()
            entries[id] = store
            return store
        }
    }
}

/// Live end-to-end Swift integration test against a real OpenBao server (`bao server -dev`).
/// Skipped during normal unit tests; enabled automatically by `scripts/integration-test-openbao.sh`
/// when `BAO_E2E_ADDR` and `BAO_E2E_TOKEN` are set.
final class LiveOpenBaoE2ETests: XCTestCase {
    func testSwiftJWTSignInMintExtensionAndAccessorRevokeAgainstLiveOpenBao() async throws {
        let env = ProcessInfo.processInfo.environment
        guard let addr = env["BAO_E2E_ADDR"], !addr.isEmpty,
              let rootToken = env["BAO_E2E_TOKEN"], !rootToken.isEmpty else {
            throw XCTSkip("Set BAO_E2E_ADDR and BAO_E2E_TOKEN (or run scripts/integration-test-openbao.sh) to run live OpenBao E2E tests.")
        }

        let baseURL = try XCTUnwrap(URL(string: addr))
        let transport = try PinnedTLSClient(caPEM: "")
        let client = OpenBaoClient(baseURL: baseURL, transport: transport)
        let admin = BaoServerAdmin(client: client, adminToken: rootToken)

        // 1. Verify health against live OpenBao.
        let health = try await client.checkHealth()
        XCTAssertTrue(health.initialized)
        XCTAssertFalse(health.sealed)

        // 2. Write a demo KV secret + policy that our credential extension will read using the grant token.
        _ = try await client.postJSONObject(
            path: "v1/secret/data/e2e/demo",
            token: rootToken,
            body: ["data": ["api_key": "ephemeral-demo-value"]]
        )
        _ = try await client.putJSONObject(
            path: "v1/sys/policies/acl/e2e-ext-read",
            token: rootToken,
            body: ["policy": "path \"secret/data/e2e/demo\" {\n  capabilities = [\"read\"]\n}\n"]
        )

        // 3. Bootstrap a dedicated ES256 JWT mount + least-privilege granter policy + orphan token role
        //    using the new origin+mount-bound default audience.
        let key = P256.Signing.PrivateKey()
        let pubPEM = key.publicKey.pemRepresentation
        let mount = "jwt-swift-e2e"
        let expectedAudience = BaoServerAdmin.defaultAudience(address: addr, namespace: "", mount: mount)
        let steps = try await admin.bootstrap(ServerBootstrapOptions(
            mount: mount,
            role: "granter",
            issuer: "bao-granter",
            subject: "swift-e2e",
            allowedPolicies: ["app-read", "e2e-ext-read"],
            maxHours: 2,
            initialPubKeys: [pubPEM]
        ))
        XCTAssertFalse(steps.isEmpty)

        // 3b. Two-operator isolation against live OpenBao: a second operator gets isolated defaults
        //     and is refused if attempting to reuse the first operator's token role or granter policy.
        let keyTwo = P256.Signing.PrivateKey()
        do {
            _ = try await admin.bootstrap(ServerBootstrapOptions(
                mount: "jwt-swift-e2e-two",
                role: "granter",
                issuer: "bao-granter",
                subject: "swift-e2e-two",
                granterPolicyName: "granter-swift-e2e-two",
                tokenRole: "grant-swift-e2e", // collides with operator 1!
                allowedPolicies: ["app-read"],
                maxHours: 1,
                initialPubKeys: [keyTwo.publicKey.pemRepresentation]
            ))
            XCTFail("Expected live OpenBao bootstrap to refuse shared token role across two operators")
        } catch ServerAdminError.sharedTokenRole {
            // Expected.
        }
        let op2Steps = try await admin.bootstrap(ServerBootstrapOptions(
            mount: "jwt-swift-e2e-two",
            role: "granter",
            issuer: "bao-granter",
            subject: "swift-e2e-two",
            allowedPolicies: ["app-read"],
            maxHours: 1,
            initialPubKeys: [keyTwo.publicKey.pemRepresentation]
        ))
        XCTAssertFalse(op2Steps.isEmpty)

        // 4. Construct a BaoProfile with an enabled credential extension and run GrantOrchestrator end-to-end.
        let ext = BaoCredentialExtension(
            id: "demo-kv",
            label: "Demo Secret",
            endpoint: "secret/data/e2e/demo",
            method: .get,
            tokenField: "",
            deliverAs: "demo.json",
            policy: "e2e-ext-read",
            elevated: false,
            enabled: true
        )
        let profile = BaoProfile(
            id: "live-e2e",
            version: 1,
            name: "Live E2E",
            openbao: BaoOpenBaoConfig(
                address: addr,
                caPEM: "",
                jwtAuth: BaoJWTAuthConfig(
                    mount: mount,
                    role: "granter",
                    issuer: "bao-granter",
                    audience: expectedAudience,
                    subject: "swift-e2e"
                ),
                tokenRoles: BaoTokenRolesConfig(mac: "grant-swift-e2e", t3: "grant-swift-e2e"),
                grantPolicies: [
                    BaoBuddyPolicy(name: "app-read", label: "App Read", elevated: false, defaultSelected: true)
                ],
                extensions: [ext],
                maxHours: 2,
                keys: [],
                ssh: BaoSSHConfig(role: "", hosts: []),
                githubAppItem: ""
            )
        )
        try profile.validate()

        let store = InMemoryMacGrantStore()
        let signer = EphemeralP256Signer(deviceName: "swift-e2e", privateKey: key)
        let orchestrator = GrantOrchestrator(
            profile: profile,
            signer: signer,
            openbao: client,
            macStore: store,
            via: "e2e"
        )

        let req = GrantRequest(
            target: .mac,
            hours: 1,
            customPolicies: ["app-read"],
            why: "swift live e2e",
            extensions: ["demo-kv"]
        )
        let outcome = try await orchestrator.execute(req)
        let mintedToken = try XCTUnwrap(store.token)
        let accessor = try XCTUnwrap(outcome.accessor)
        XCTAssertFalse(accessor.isEmpty)
        XCTAssertTrue(store.artifacts["demo.json"]?.contains("ephemeral-demo-value") == true)

        // 5. Verify live token policies and TTL via OpenBao lookup-self.
        let info = try await client.lookupSelf(token: mintedToken)
        XCTAssertGreaterThan(info.ttlSeconds, 0)
        XCTAssertTrue(info.policies.contains("app-read"))
        XCTAssertTrue(info.policies.contains("e2e-ext-read"))
        XCTAssertEqual(info.why, "swift live e2e")

        // Two requests for identical policies get distinct grants. Ending one must leave
        // the other job and the original interactive grant usable.
        // Use the real MCP parser and provider. Only the UI, signing hardware and local disk are doubles.
        let slots = AgentTestStores()
        let access = OpenBaoAgentAccess(
            review: { _ in .proceed }, signer: { _ in signer },
            makeStore: { id, _ in slots.slot(id) }, record: { _ in }
        )
        let server = BaoMCPServer(backend: MockMCPBackend(profiles: [profile]), agentAccess: access)
        func call(_ tool: String, _ args: String) async throws -> [String: Any] {
            let line = #"{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"\#(tool)","arguments":\#(args)}}"#
            let response = await server.handleLine(line)
            let raw = try XCTUnwrap(response)
            let envelope = try XCTUnwrap(try JSONSerialization.jsonObject(with: Data(raw.utf8)) as? [String: Any])
            let result = try XCTUnwrap(envelope["result"] as? [String: Any])
            let content = try XCTUnwrap(result["content"] as? [[String: Any]])
            let json = try XCTUnwrap(content.first?["text"] as? String)
            return try XCTUnwrap(try JSONSerialization.jsonObject(with: Data(json.utf8)) as? [String: Any])
        }
        func issue(deliver: Bool = true) async throws -> (id: UUID, token: String) {
            let fields = try await call("baobuddy_request_access", #"{"policies":["app-read"],"why":"agent e2e"}"#)
            let id = try XCTUnwrap(UUID(uuidString: fields["grant_id"] as? String ?? ""))
            XCTAssertEqual(fields["approved"] as? Bool, true)
            XCTAssertEqual(fields["exec_prefix"] as? [String], ["bao-buddy", "agent-exec", id.uuidString, profile.id, "--"])
            let token = try XCTUnwrap(slots.slot(id).token)
            let payload = try JSONSerialization.data(withJSONObject: fields)
            XCTAssertFalse(String(decoding: payload, as: UTF8.self).contains(token))
            await access.finishReview(delivered: deliver)
            return (id, token)
        }

        func assertEnded(_ grant: (id: UUID, token: String)) async throws {
            XCTAssertTrue(slots.slot(grant.id).token == nil)
            do {
                _ = try await client.lookupSelf(token: grant.token)
                XCTFail("An ended agent grant still worked")
            } catch OpenBaoError.httpError(let code, _) {
                XCTAssertEqual(code, 403)
            }
        }

        let first = try await issue()
        let second = try await issue()
        XCTAssertNotEqual(first.id, second.id)
        XCTAssertFalse(first.token == second.token)
        let result = try await call("baobuddy_end_access", #"{"grant_id":"\#(first.id.uuidString)"}"#)
        XCTAssertEqual(result["state"] as? String, "revoked")
        try await assertEnded(first)
        let secondInfo = try await client.lookupSavedGrant(token: second.token)
        XCTAssertEqual(secondInfo?.why, "agent e2e")
        let lost = try await issue(deliver: false)
        try await assertEnded(lost)
        let unresolved = await access.close()
        XCTAssertTrue(unresolved.isEmpty)
        try await assertEnded(second)
        let originalInfo = try await client.lookupSelf(token: mintedToken)
        XCTAssertEqual(originalInfo.why, "swift live e2e")

        // 6. Revoke the grant by accessor using a fresh ES256 JWT sign-in, then confirm OpenBao rejects it.
        try await orchestrator.revokeRemoteGrant(accessor: accessor)
        do {
            _ = try await client.lookupSelf(token: mintedToken)
            XCTFail("Expected revoked token to be rejected by live OpenBao")
        } catch OpenBaoError.httpError(let code, _) {
            XCTAssertEqual(code, 403)
        }
        // Agency Ops may already have ended this grant. A retry by the
        // approving device should also confirm that the accessor is gone.
        try await orchestrator.revokeRemoteGrant(accessor: accessor)
    }

    /// Scoped grants against a real server: `scopes apply` writes per-item policies and the token
    /// role glob, a grant for one item reads that item and nothing else, and the SSH CA signs a
    /// certificate with `force-command` that BaoBuddy then checks.
    func testScopedGrantsAndFixedCommandAgainstLiveOpenBao() async throws {
        let env = ProcessInfo.processInfo.environment
        guard let addr = env["BAO_E2E_ADDR"], !addr.isEmpty,
              let rootToken = env["BAO_E2E_TOKEN"], !rootToken.isEmpty else {
            throw XCTSkip("Set BAO_E2E_ADDR and BAO_E2E_TOKEN (or run scripts/integration-test-openbao.sh) to run live OpenBao E2E tests.")
        }
        let client = OpenBaoClient(baseURL: try XCTUnwrap(URL(string: addr)), transport: try PinnedTLSClient(caPEM: ""))
        let admin = BaoServerAdmin(client: client, adminToken: rootToken)

        // Two stored items and one outside the generated scope. The generator lists names only.
        for item in ["router", "switch", "unrelated"] {
            _ = try await client.postJSONObject(
                path: "v1/secret/data/scopes/e2e/\(item)", token: rootToken, body: ["data": ["value": "live-\(item)"]]
            )
        }

        let mount = "jwt-scopes-e2e"
        let key = P256.Signing.PrivateKey()
        _ = try await admin.bootstrap(ServerBootstrapOptions(
            mount: mount, role: "granter", issuer: "bao-granter", subject: "scopes-e2e",
            allowedPolicies: ["app-read"], maxHours: 2, sshSignPath: "ssh/sign/ops",
            initialPubKeys: [key.publicKey.pemRepresentation]
        ))
        let tokenRole = BaoServerAdmin.defaultTokenRole(mount: mount, subject: "scopes-e2e")

        // 1. scopes plan changes nothing; apply writes; a second apply finds nothing to do.
        let options = ScopesOptions(kvMount: "secret", startPath: "scopes/e2e/", tokenRoles: [tokenRole])
        let plan = try await admin.planScopes(options)
        XCTAssertEqual(plan.items.map(\.readPolicy), ["item-scopes.e2e.router", "item-scopes.e2e.switch", "item-scopes.e2e.unrelated"])
        XCTAssertTrue(plan.hasChanges)
        let beforeApply = try? await client.get(path: "v1/sys/policies/acl/item-scopes.e2e.router", token: rootToken)
        XCTAssertNil(beforeApply, "plan must not write")
        try await admin.applyScopes(plan)
        let again = try await admin.planScopes(options)
        XCTAssertFalse(again.hasChanges, "apply is idempotent")
        let roleData = try await client.get(path: "v1/auth/token/roles/\(tokenRole)", token: rootToken)["data"] as? [String: Any]
        XCTAssertEqual(roleData?["allowed_policies_glob"] as? [String], ["item-*"])
        XCTAssertEqual(roleData?["allowed_policies"] as? [String], ["app-read"], "the role keeps its other settings")
        XCTAssertEqual(roleData?["orphan"] as? Bool, true)

        // 2. A grant for one item (matched by the pattern, not the catalog) reads that item only.
        let sshRole = "ops"
        let signingKey = Curve25519.Signing.PrivateKey()
        let profile = BaoProfile(
            id: "live-scopes", version: 1, name: "Live Scopes",
            openbao: BaoOpenBaoConfig(
                address: addr, caPEM: "",
                jwtAuth: BaoJWTAuthConfig(
                    mount: mount, role: "granter", issuer: "bao-granter",
                    audience: BaoServerAdmin.defaultAudience(address: addr, namespace: "", mount: mount), subject: "scopes-e2e"
                ),
                tokenRoles: BaoTokenRolesConfig(mac: tokenRole, t3: tokenRole),
                grantPolicies: [BaoBuddyPolicy(name: "app-read", label: "App Read", defaultSelected: true)],
                maxHours: 2, keys: [],
                ssh: BaoSSHConfig(role: sshRole, hosts: [.init(name: "web", user: "ops", principal: "ops")]),
                githubAppItem: "",
                grantPolicyPatterns: ["item-*"],
                noSecretsPolicy: "item-none-granted"
            ),
            t3Granter: BaoT3GranterConfig(name: "E2E VM", host: "10.0.0.5", port: 22, user: "granter", hostKey: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExample")
        )
        try profile.validate()
        let store = InMemoryMacGrantStore()
        let signer = EphemeralP256Signer(deviceName: "scopes-e2e", privateKey: key)
        let local = GrantOrchestrator(profile: profile, signer: signer, openbao: client, macStore: store, via: "e2e")
        let request = GrantRequest(target: .mac, hours: 1, customPolicies: ["item-scopes.e2e.router"], why: "scopes e2e")
        XCTAssertTrue(request.isElevated(profile: profile), "a policy outside the catalog is elevated")
        _ = try await local.execute(request)
        let grant = try XCTUnwrap(store.token)
        let granted = try await client.lookupSelf(token: grant)
        XCTAssertEqual(Set(granted.policies).subtracting(["default"]), ["item-scopes.e2e.router"])
        let read = try await client.get(path: "v1/secret/data/scopes/e2e/router", token: grant)
        XCTAssertEqual((read["data"] as? [String: Any]).flatMap { $0["data"] as? [String: Any] }?["value"] as? String, "live-router")
        await XCTAssertThrowsErrorAsync(try await client.get(path: "v1/secret/data/scopes/e2e/switch", token: grant))
        await XCTAssertThrowsErrorAsync(try await client.postJSONObject(
            path: "v1/secret/data/scopes/e2e/router", token: grant, body: ["data": ["value": "changed"]]
        ))

        // The write variant is a separate, explicit policy, and the server's glob accepts it too.
        let writeRequest = GrantRequest(target: .mac, hours: 1, customPolicies: ["item-scopes.e2e.router-write"], why: "scopes e2e")
        _ = try await local.execute(writeRequest)
        let writer = try XCTUnwrap(store.token)
        _ = try await client.postJSONObject(path: "v1/secret/data/scopes/e2e/router", token: writer, body: ["data": ["value": "written"]])

        // 3. The role refuses a name outside its glob, whatever the app allows.
        let outside = try await client.loginJWT(
            mount: mount, role: "granter",
            jwt: try await JWTSigner(signer: signer).makeLoginJWT(config: profile.openbao.jwtAuth, reason: "outside", scope: "HOURS=1")
        )
        await XCTAssertThrowsErrorAsync(try await client.createGrantToken(
            authToken: outside,
            parameters: GrantTokenParameters(role: tokenRole, policies: ["other-thing"], ttl: "300s", displayName: "x", metadata: [:])
        ))
        try? await client.revokeSelf(token: outside)

        // 4. SSH: the CA signs force-command, and BaoBuddy's checks accept it.
        _ = try? await client.postJSONObject(path: "v1/sys/mounts/ssh", token: rootToken, body: ["type": "ssh"])
        _ = try await client.postJSONObject(path: "v1/ssh/config/ca", token: rootToken, body: ["generate_signing_key": true])
        func writeRole(defaultExtensions: [String: String]) async throws {
            _ = try await client.postJSONObject(path: "v1/ssh/roles/\(sshRole)", token: rootToken, body: [
                "key_type": "ca", "allow_user_certificates": true, "allow_user_key_ids": true, "allowed_users": "*", "ttl": "1h", "max_ttl": "2h",
                "allowed_critical_options": "force-command", "default_extensions": defaultExtensions
            ])
        }
        try await writeRole(defaultExtensions: ["permit-pty": ""])

        let granter = MockT3Granter()
        var publicKeyBlob = Data()
        for chunk in [Data("ssh-ed25519".utf8), signingKey.publicKey.rawRepresentation] {
            var length = UInt32(chunk.count).bigEndian
            withUnsafeBytes(of: &length) { publicKeyBlob.append(contentsOf: $0) }
            publicKeyBlob.append(chunk)
        }
        granter.pubkey = "ssh-ed25519 \(publicKeyBlob.base64EncodedString()) e2e-host"
        let remote = GrantOrchestrator(
            profile: profile, signer: signer, openbao: client, t3Granter: granter, via: "e2e",
            onRemoteGrantMinted: { _, _ in }
        )
        let commandRequest = GrantRequest(
            target: .t3, hours: 1, sshHosts: ["web"], customPolicies: ["item-none-granted"],
            why: "scopes e2e", command: "uptime -p"
        )
        // The no-secrets policy doesn't exist on the server yet; `scopes apply` wrote it.
        _ = try await remote.execute(commandRequest)
        let installed = try XCTUnwrap(granter.installed)
        let certificate = try OpenSSHCertificate.parse(installed.cert)
        XCTAssertEqual(certificate.criticalOptions.map(\.name), ["force-command"])
        XCTAssertEqual(certificate.criticalOptions.first?.stringValue, Data("uptime -p".utf8))
        XCTAssertEqual(certificate.extensions, ["permit-pty"])
        XCTAssertEqual(certificate.validPrincipals, ["ops"])

        // A role whose default extensions allow forwarding is caught, and the grant is revoked.
        try await writeRole(defaultExtensions: ["permit-pty": "", "permit-port-forwarding": ""])
        let fresh = MockT3Granter()
        fresh.pubkey = granter.pubkey
        final class AccessorBox: @unchecked Sendable { var value = "" }
        let refused = AccessorBox()
        let strict = GrantOrchestrator(
            profile: profile, signer: signer, openbao: client, t3Granter: fresh, via: "e2e",
            onRemoteGrantMinted: { accessor, _ in refused.value = accessor }
        )
        do {
            _ = try await strict.execute(commandRequest)
            XCTFail("a certificate with a forwarding extension must be refused")
        } catch let OpenBaoError.grantMismatch(detail) {
            XCTAssertTrue(detail.contains("permit-port-forwarding"), detail)
        }
        XCTAssertNil(fresh.installed)
        XCTAssertFalse(refused.value.isEmpty)
        // The grant minted for the refused certificate is gone from the server.
        await XCTAssertThrowsErrorAsync(try await client.postJSONObject(
            path: "v1/auth/token/lookup-accessor", token: rootToken, body: ["accessor": refused.value]
        ))
    }
}
