import Foundation
import XCTest
@testable import BaoBuddyCore

/// A small in-memory OpenBao: KV v2 metadata, ACL policies and token roles.
private final class FakeBao: @unchecked Sendable {
    var items: [String: [String]]   // directory ("" = root) -> keys, directories end in "/"
    var policies: [String: String] = [:]
    var roles: [String: [String: Any]] = ["grant-alice": ["allowed_policies": ["app-read"], "orphan": true, "renewable": false]]
    private(set) var log: [(method: String, path: String)] = []
    private(set) var roleUpdates: [[String: Any]] = []

    init(items: [String: [String]]) { self.items = items }

    var transport: MockHTTPTransport {
        MockHTTPTransport { [unowned self] req in try self.handle(req) }
    }

    var writes: [(method: String, path: String)] { log.filter { ["PUT", "POST", "DELETE"].contains($0.method) } }

    private func json(_ object: Any) -> Data { (try? JSONSerialization.data(withJSONObject: object)) ?? Data() }

    private func handle(_ req: URLRequest) throws -> (Int, Data) {
        let method = req.httpMethod ?? "GET"
        let path = req.url?.path ?? ""
        log.append((method, path))
        if method == "LIST", path.hasPrefix("/v1/kv/metadata") {
            var dir = String(path.dropFirst("/v1/kv/metadata".count))
            if dir.hasPrefix("/") { dir.removeFirst() }
            guard let keys = items[dir] else { return (404, json(["errors": []])) }
            return (200, json(["data": ["keys": keys]]))
        }
        if method == "LIST", path == "/v1/sys/policies/acl" {
            return (200, json(["data": ["keys": policies.keys.sorted()]]))
        }
        if path.hasPrefix("/v1/sys/policies/acl/") {
            let name = String(path.dropFirst("/v1/sys/policies/acl/".count))
            switch method {
            case "GET":
                guard let text = policies[name] else { return (404, json(["errors": []])) }
                return (200, json(["data": ["name": name, "policy": text]]))
            case "PUT", "POST":
                let body = try JSONSerialization.jsonObject(with: req.httpBody ?? Data()) as? [String: Any]
                policies[name] = body?["policy"] as? String
                return (204, Data())
            case "DELETE":
                policies[name] = nil
                return (204, Data())
            default: break
            }
        }
        if path.hasPrefix("/v1/auth/token/roles/") {
            let role = String(path.dropFirst("/v1/auth/token/roles/".count))
            switch method {
            case "GET":
                guard let data = roles[role] else { return (404, json(["errors": []])) }
                return (200, json(["data": data]))
            case "POST":
                let body = try JSONSerialization.jsonObject(with: req.httpBody ?? Data()) as? [String: Any] ?? [:]
                roleUpdates.append(body)
                var data = roles[role] ?? [:]
                for (key, value) in body { data[key] = value }
                roles[role] = data
                return (204, Data())
            default: break
            }
        }
        return (404, json(["errors": ["unhandled \(method) \(path)"]]))
    }
}

final class ScopesAdminTests: XCTestCase {
    private func admin(_ bao: FakeBao) -> BaoServerAdmin {
        BaoServerAdmin(
            client: OpenBaoClient(baseURL: URL(string: "https://bao.example:8200")!, transport: bao.transport),
            adminToken: "s.admin-fake"
        )
    }

    private func labItems() -> FakeBao {
        FakeBao(items: [
            "": ["lab/", "standalone"],
            "lab": ["unifi-iac", "NAS Login"],
            "lab/nested": []
        ])
    }

    private let options = ScopesOptions(kvMount: "kv", tokenRoles: ["grant-alice"])

    func testSlugRule() {
        XCTAssertEqual(ScopesNaming.slug(for: "lab/UniFi-IaC"), "lab.unifi-iac")
        XCTAssertEqual(ScopesNaming.slug(for: "a b/c@d"), "a_b.c_d")
        XCTAssertEqual(ScopesNaming.slug(for: "x_y.z-1"), "x_y.z-1")
    }

    func testPlanListsNamesAndChangesNothing() async throws {
        let bao = labItems()
        let plan = try await admin(bao).planScopes(options)
        XCTAssertEqual(plan.items.map(\.path), ["lab/unifi-iac", "standalone"])
        XCTAssertEqual(plan.skippedItems.map(\.path), ["lab/NAS Login"], "a name with a space can't go in a policy path")
        XCTAssertEqual(plan.policies.map(\.name).sorted(), [
            "item-lab.unifi-iac", "item-lab.unifi-iac-write", "item-none-granted", "item-standalone", "item-standalone-write"
        ])
        XCTAssertTrue(plan.policies.allSatisfy { $0.action == .create })
        XCTAssertEqual(plan.roles, [PlannedRole(role: "grant-alice", existingGlobs: [], newGlobs: ["item-*"])])
        XCTAssertTrue(plan.hasChanges)
        XCTAssertTrue(bao.writes.isEmpty, "plan must not write: \(bao.writes)")
        XCTAssertTrue(plan.render().contains { $0.contains("create policy item-lab.unifi-iac-write") })
    }

    func testNeverReadsASecretValue() async throws {
        let bao = labItems()
        let admin = admin(bao)
        let plan = try await admin.planScopes(options)
        try await admin.applyScopes(plan)
        _ = try await admin.planScopes(options)
        for entry in bao.writes + [] {
            XCTAssertFalse(entry.path.contains("/data/"), entry.path)
        }
        // Only metadata LISTs reach the KV mount.
        let kvRequests = bao.log.filter { $0.path.hasPrefix("/v1/kv") }
        XCTAssertFalse(kvRequests.isEmpty)
        XCTAssertTrue(kvRequests.allSatisfy { $0.method == "LIST" && $0.path.hasPrefix("/v1/kv/metadata") }, "\(kvRequests)")
    }

    func testApplyWritesManagedPoliciesAndRoleGlobAndIsIdempotent() async throws {
        let bao = labItems()
        let admin = admin(bao)
        let steps = try await admin.applyScopes(try await admin.planScopes(options))
        XCTAssertEqual(steps.count, 6)

        XCTAssertEqual(bao.policies["item-lab.unifi-iac"], """
        # Managed by BaoBuddy scopes. Do not edit.
        path "kv/data/lab/unifi-iac" {
          capabilities = ["read"]
        }

        """)
        XCTAssertEqual(bao.policies["item-lab.unifi-iac-write"], """
        # Managed by BaoBuddy scopes. Do not edit.
        path "kv/data/lab/unifi-iac" {
          capabilities = ["create", "update", "patch", "read"]
        }

        """)
        let none = try XCTUnwrap(bao.policies["item-none-granted"])
        XCTAssertTrue(none.hasPrefix(ScopesNaming.marker))
        XCTAssertFalse(none.contains("path"), "the no-secrets policy has no paths")
        for hcl in bao.policies.values { XCTAssertTrue(hcl.hasPrefix(ScopesNaming.marker)) }

        // Only the glob is sent; the role keeps allowed_policies, orphan and renewable.
        XCTAssertEqual(bao.roleUpdates.count, 1)
        XCTAssertEqual(Set(bao.roleUpdates[0].keys), ["allowed_policies_glob"])
        XCTAssertEqual(bao.roles["grant-alice"]?["allowed_policies_glob"] as? [String], ["item-*"])
        XCTAssertEqual(bao.roles["grant-alice"]?["allowed_policies"] as? [String], ["app-read"])
        XCTAssertEqual(bao.roles["grant-alice"]?["orphan"] as? Bool, true)

        // A second run finds nothing to do and writes nothing.
        let writesBefore = bao.writes.count
        let again = try await admin.planScopes(options)
        XCTAssertFalse(again.hasChanges)
        XCTAssertTrue(again.policies.allSatisfy { $0.action == .unchanged })
        let secondSteps = try await admin.applyScopes(again)
        XCTAssertTrue(secondSteps.isEmpty)
        XCTAssertEqual(bao.writes.count, writesBefore)
        XCTAssertEqual(again.render().last, "Nothing to change.")
    }

    func testRoleGlobKeepsExistingGlobs() async throws {
        let bao = labItems()
        bao.roles["grant-alice"]?["allowed_policies_glob"] = ["team-*"]
        let admin = admin(bao)
        try await admin.applyScopes(try await admin.planScopes(options))
        XCTAssertEqual(bao.roles["grant-alice"]?["allowed_policies_glob"] as? [String], ["team-*", "item-*"])
    }

    func testChangedManagedPolicyIsUpdated() async throws {
        let bao = labItems()
        let admin = admin(bao)
        try await admin.applyScopes(try await admin.planScopes(options))
        bao.policies["item-standalone"] = ScopesNaming.marker + "\npath \"kv/data/something-else\" {\n  capabilities = [\"read\"]\n}\n"
        let plan = try await admin.planScopes(options)
        XCTAssertEqual(plan.policies.first { $0.name == "item-standalone" }?.action, .update)
        try await admin.applyScopes(plan)
        XCTAssertTrue(bao.policies["item-standalone"]?.contains("kv/data/standalone") == true)
    }

    func testAPolicyWithoutTheMarkerIsNeverOverwrittenOrDeleted() async throws {
        let bao = labItems()
        let handWritten = "path \"kv/data/*\" {\n  capabilities = [\"read\", \"list\"]\n}\n"
        bao.policies["item-standalone"] = handWritten
        bao.policies["item-old-hand"] = handWritten
        let admin = admin(bao)
        let plan = try await admin.planScopes(ScopesOptions(kvMount: "kv", tokenRoles: ["grant-alice"], prune: true))
        XCTAssertEqual(plan.policies.first { $0.name == "item-standalone" }?.action, .skipUnmanaged)
        XCTAssertNil(plan.policies.first { $0.name == "item-old-hand" }, "an unmarked policy is not even an orphan")
        try await admin.applyScopes(plan)
        XCTAssertEqual(bao.policies["item-standalone"], handWritten)
        XCTAssertEqual(bao.policies["item-old-hand"], handWritten)
        XCTAssertFalse(bao.writes.contains { $0.path.hasSuffix("/item-standalone") })
        XCTAssertFalse(bao.writes.contains { $0.path.hasSuffix("/item-old-hand") })
    }

    func testOrphanedGeneratedPoliciesAreDeletedOnlyWithPrune() async throws {
        let bao = labItems()
        let admin = admin(bao)
        try await admin.applyScopes(try await admin.planScopes(options))
        bao.items[""] = ["lab/"]    // "standalone" is gone

        let keep = try await admin.planScopes(options)
        XCTAssertEqual(keep.policies.filter { $0.action == .orphan }.map(\.name).sorted(), ["item-standalone", "item-standalone-write"])
        try await admin.applyScopes(keep)
        XCTAssertNotNil(bao.policies["item-standalone"])

        let prune = try await admin.planScopes(ScopesOptions(kvMount: "kv", tokenRoles: ["grant-alice"], prune: true))
        XCTAssertEqual(prune.policies.filter { $0.action == .delete }.count, 2)
        try await admin.applyScopes(prune)
        XCTAssertNil(bao.policies["item-standalone"])
        XCTAssertNil(bao.policies["item-standalone-write"])
        XCTAssertNotNil(bao.policies["item-lab.unifi-iac"])
    }

    func testCollisionsAndReservedNamesAreErrors() async throws {
        let sameSlug = FakeBao(items: ["": ["a/", "a.b"], "a": ["b"]])
        await XCTAssertThrowsErrorAsync(try await admin(sameSlug).planScopes(options))
        let caseOnly = FakeBao(items: ["": ["Foo", "foo"]])
        await XCTAssertThrowsErrorAsync(try await admin(caseOnly).planScopes(options))
        let writeCollision = FakeBao(items: ["": ["foo", "foo-write"]])
        await XCTAssertThrowsErrorAsync(try await admin(writeCollision).planScopes(options))
        let reserved = FakeBao(items: ["": ["none-granted"]])
        do {
            _ = try await admin(reserved).planScopes(options)
            XCTFail("an item named none-granted must be refused")
        } catch {
            XCTAssertEqual(error as? ScopesError, .reservedSlug("none-granted"))
        }
        let missingRole = labItems()
        do {
            _ = try await admin(missingRole).planScopes(ScopesOptions(kvMount: "kv", tokenRoles: ["nope"]))
            XCTFail("expected a missing role error")
        } catch {
            XCTAssertEqual(error as? ScopesError, .tokenRoleMissing("nope"))
        }
    }

    func testOptionsAreValidated() async throws {
        let bao = labItems()
        for bad in [
            ScopesOptions(kvMount: "", tokenRoles: ["r"]),
            ScopesOptions(kvMount: "kv/../sys", tokenRoles: ["r"]),
            ScopesOptions(kvMount: "kv", startPath: "a/*", tokenRoles: ["r"]),
            ScopesOptions(kvMount: "kv", policyPrefix: "it", tokenRoles: ["r"]),
            ScopesOptions(kvMount: "kv", policyPrefix: "item-*", tokenRoles: ["r"]),
            ScopesOptions(kvMount: "kv", tokenRoles: []),
            ScopesOptions(kvMount: "kv", tokenRoles: ["bad role"])
        ] {
            await XCTAssertThrowsErrorAsync(try await admin(bao).planScopes(bad))
        }
        XCTAssertTrue(bao.log.isEmpty, "bad options fail before any request")
    }

    func testStartPathListsOnlyThatDirectory() async throws {
        let bao = labItems()
        let plan = try await admin(bao).planScopes(ScopesOptions(kvMount: "kv", startPath: "lab", tokenRoles: ["grant-alice"]))
        XCTAssertEqual(plan.items.map(\.path), ["lab/unifi-iac"])
    }

    // MARK: Merging into the saved profile

    func testMergeKeepsWhatTheUserEditedAndAddsPatternAndNoSecrets() async throws {
        let bao = labItems()
        let plan = try await admin(bao).planScopes(options)
        var profile = scopedTestProfile(mutate: {
            $0.grantPolicyPatterns = []
            $0.noSecretsPolicy = ""
            $0.personalTokenPolicies = []
            $0.bundles = []
            $0.grantPolicies.append(BaoBuddyPolicy(
                name: "item-lab.unifi-iac", label: "My router", description: "edited", elevated: true,
                defaultSelected: true, group: "Mine"
            ))
        })
        profile.openbao.grantPolicies[0].defaultSelected = false
        let (merged, notes) = try profile.mergingScopes(plan, initCatalog: false)
        XCTAssertTrue(notes.isEmpty)

        let edited = try XCTUnwrap(merged.openbao.grantPolicies.first { $0.name == "item-lab.unifi-iac" })
        XCTAssertEqual(edited.label, "My router")
        XCTAssertEqual(edited.group, "Mine")
        XCTAssertTrue(edited.elevated)
        XCTAssertTrue(edited.defaultSelected)
        XCTAssertEqual(edited.write, "item-lab.unifi-iac-write", "an empty write is filled in")
        XCTAssertEqual(edited.path, "kv/lab/unifi-iac")

        let added = try XCTUnwrap(merged.openbao.grantPolicies.first { $0.name == "item-standalone" })
        XCTAssertEqual(added.label, "standalone")
        XCTAssertEqual(added.group, "kv")
        XCTAssertFalse(added.elevated)
        XCTAssertFalse(added.defaultSelected)
        XCTAssertEqual(added.write, "item-standalone-write")

        XCTAssertEqual(merged.openbao.grantPolicyPatterns, ["item-*"])
        XCTAssertEqual(merged.openbao.noSecretsPolicy, "item-none-granted")
        XCTAssertNoThrow(try merged.validate())

        // Merging again changes nothing.
        let (again, _) = try merged.mergingScopes(plan, initCatalog: false)
        XCTAssertEqual(again, merged)
    }

    func testMergeNeedsAnExplicitOkToStartACatalog() async throws {
        let bao = labItems()
        let plan = try await admin(bao).planScopes(options)
        var plain = scopedTestProfile()
        plain.openbao.grantPolicies = []
        plain.openbao.grantPolicyPatterns = []
        plain.openbao.noSecretsPolicy = ""
        plain.openbao.personalTokenPolicies = []
        plain.openbao.bundles = []
        XCTAssertThrowsError(try plain.mergingScopes(plan, initCatalog: false))
        let (started, _) = try plain.mergingScopes(plan, initCatalog: true)
        XCTAssertEqual(started.openbao.grantPolicies.count, 2)
        XCTAssertNoThrow(try started.validate())
    }

    func testMergeKeepsAnExistingNoSecretsPolicy() async throws {
        let bao = labItems()
        let plan = try await admin(bao).planScopes(options)
        let profile = scopedTestProfile(mutate: { $0.grantPolicyPatterns = ["item-*"] })
        let (merged, notes) = try profile.mergingScopes(plan, initCatalog: false)
        XCTAssertEqual(merged.openbao.noSecretsPolicy, "item-none-granted")
        XCTAssertTrue(notes.isEmpty)
        let other = scopedTestProfile(mutate: { $0.noSecretsPolicy = "custom-none" })
        let (kept, keptNotes) = try other.mergingScopes(plan, initCatalog: false)
        XCTAssertEqual(kept.openbao.noSecretsPolicy, "custom-none")
        XCTAssertEqual(keptNotes.count, 1)
    }
}
