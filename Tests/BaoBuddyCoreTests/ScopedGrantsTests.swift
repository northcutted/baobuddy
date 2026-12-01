import Foundation
import XCTest
@testable import BaoBuddyCore

/// A profile that uses every scoped-grant setting: groups, a write variant, patterns, a
/// no-secrets policy, personal-token policies, a bundle, and an SSH role that allows commands.
func scopedTestProfile(
    commands: BaoSSHCommandMode = .allowed,
    remote: Bool = true,
    mutate: (inout BaoOpenBaoConfig) -> Void = { _ in }
) -> BaoProfile {
    var config = BaoOpenBaoConfig(
        address: "https://bao.example:8200",
        caPEM: "",
        jwtAuth: .init(mount: "jwt-alice", role: "alice", issuer: "bao-granter", audience: "openbao-granter", subject: "alice"),
        tokenRoles: .init(mac: "grant", t3: "grant-remote"),
        policies: .init(read: "app-read", write: "app-write"),
        grantPolicies: [
            BaoBuddyPolicy(
                name: "unifi-iac", label: "UniFi IaC", description: "Network config",
                elevated: false, defaultSelected: true,
                group: "Lab", write: "unifi-iac-write", path: "lab/unifi-iac"
            ),
            BaoBuddyPolicy(name: "db-read", label: "Database", elevated: false, defaultSelected: false, group: "Databases"),
            BaoBuddyPolicy(name: "ops-admin", label: "Ops admin", elevated: true, defaultSelected: false)
        ],
        maxHours: 8,
        keys: [],
        ssh: BaoSSHConfig(
            role: "ops",
            hosts: [.init(name: "docker", user: "ops", principal: "ops-docker"), .init(name: "nas", user: "root", principal: "root-nas")],
            commands: commands
        ),
        githubAppItem: "",
        grantPolicyPatterns: ["item-*"],
        noSecretsPolicy: "item-none-granted",
        personalTokenPolicies: ["db-read"],
        bundles: [
            BaoBundle(id: "deploy", label: "Deploy", description: "Run the deploy script", request: "HOURS=1 POLICIES=db-read SSH=docker CMD=/usr/local/bin/deploy --prod"),
            BaoBundle(id: "read-db", label: "Read database", request: "HOURS=2 POLICIES=db-read")
        ]
    )
    mutate(&config)
    return BaoProfile(
        version: 1,
        name: "Scoped",
        openbao: config,
        t3Granter: remote
            ? .init(name: "Agent VM", host: "10.0.0.5", port: 22, user: "granter", hostKey: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExample")
            : .init(name: "", host: "")
    )
}

final class ScopedGrantsTests: XCTestCase {
    // MARK: Old profiles are untouched

    func testProfileWithoutScopedSettingsEncodesWithoutTheNewKeys() throws {
        let plain = BaoProfile(
            version: 1, name: "Plain",
            openbao: .init(
                address: "https://bao.example:8200", caPEM: "",
                jwtAuth: .init(mount: "jwt-a", role: "a", issuer: "i", audience: "x", subject: "a"),
                tokenRoles: .init(mac: "g", t3: "g"),
                grantPolicies: [BaoBuddyPolicy(name: "read", label: "Read")],
                maxHours: 4, keys: [], ssh: .init(role: "", hosts: []), githubAppItem: ""
            ),
            t3Granter: .init(name: "", host: "")
        )
        let json = try XCTUnwrap(JSONSerialization.jsonObject(with: JSONEncoder().encode(plain)) as? [String: Any])
        let openbao = try XCTUnwrap(json["openbao"] as? [String: Any])
        for key in ["grant_policy_patterns", "no_secrets_policy", "personal_token_policies", "bundles"] {
            XCTAssertNil(openbao[key], "\(key) should not be encoded when unset")
        }
        let entry = try XCTUnwrap((openbao["grant_policies"] as? [[String: Any]])?.first)
        XCTAssertEqual(Set(entry.keys), ["name", "label", "description", "elevated", "default_selected"])
        let ssh = try XCTUnwrap(openbao["ssh"] as? [String: Any])
        XCTAssertEqual(Set(ssh.keys), ["role", "hosts"])
        XCTAssertNoThrow(try plain.validate(requireHostKey: false))
    }

    func testOldProfileCanonicalTextAndPoliciesAreByteForByteUnchanged() throws {
        let legacy = BaoProfile(
            version: 1, name: "Legacy",
            openbao: .init(
                address: "https://bao.example:8200", caPEM: "",
                jwtAuth: .init(mount: "jwt-a", role: "a", issuer: "i", audience: "x", subject: "a"),
                tokenRoles: .init(mac: "g", t3: "g-remote"),
                policies: .init(read: "app-read", write: "app-write", keyPrefix: "key-", keyWriteSuffix: "-write"),
                maxHours: 8, keys: [.init(name: "talos", item: "talos")],
                ssh: .init(role: "ops", hosts: [.init(name: "docker", user: "ops", principal: "ops-docker")]), githubAppItem: ""
            ),
            t3Granter: .init(name: "VM", host: "10.0.0.5", port: 22, user: "granter", hostKey: "ssh-ed25519 AAAA")
        )
        let request = try GrantRequest.parse(
            requestString: "HOURS=3 WRITE=1 SSH=docker KEYS=talos PUSH=1 WHY=ship it",
            target: .t3, profile: legacy
        )
        XCTAssertEqual(request.canonicalText, "HOURS=3 WRITE=1 SSH=docker KEYS=talos PUSH=1 WHY=ship it")
        XCTAssertEqual(request.openBaoPolicies(profile: legacy), ["app-read", "app-write", "key-talos", "key-talos-write"])
        XCTAssertEqual(request.auditScope(profile: legacy), "HOURS=3 WRITE=1 SSH=docker KEYS=talos PUSH=1 WHY=ship it SSH_ROLE=ops SSH_PRINCIPALS=ops-docker")

        let catalog = scopedTestProfile()
        let catalogRequest = try GrantRequest.parse(requestString: "HOURS=2 POLICIES=db-read,ops-admin SSH=docker WHY=old style", target: .t3, profile: catalog)
        XCTAssertEqual(catalogRequest.canonicalText, "HOURS=2 POLICIES=db-read,ops-admin SSH=docker WHY=old style")
        XCTAssertEqual(catalogRequest.openBaoPolicies(profile: catalog), ["db-read", "ops-admin"])
        let defaults = try GrantRequest.parse(requestString: "HOURS=1", target: .mac, profile: catalog)
        XCTAssertEqual(defaults.openBaoPolicies(profile: catalog), ["unifi-iac"], "no POLICIES word still means the default-selected entries")
    }

    // MARK: Catalog rules

    func testCatalogRulesRejectCollisionsReservedNamesAndOverlongText() {
        func rejects(_ mutate: @escaping (inout BaoOpenBaoConfig) -> Void, _ note: String, line: UInt = #line) {
            XCTAssertThrowsError(try scopedTestProfile(mutate: mutate).validate(), note, line: line)
        }
        rejects({ $0.grantPolicies[0].write = "unifi-iac" }, "write equals its own name")
        rejects({ $0.grantPolicies[0].write = "UniFi-IAC" }, "write equals its own name, other case")
        rejects({ $0.grantPolicies[0].write = "db-read" }, "write collides with another name")
        rejects({ $0.grantPolicies[1].write = "unifi-iac-write" }, "two entries share a write policy")
        rejects({ $0.grantPolicies[1].name = "UNIFI-IAC-WRITE" }, "a name collides with a write, ignoring case")
        rejects({ $0.grantPolicies[0].write = "root" }, "write may not be root")
        rejects({ $0.grantPolicies[0].write = "default" }, "write may not be default")
        rejects({ $0.grantPolicies[1].name = "root" }, "name may not be root")
        rejects({ $0.grantPolicies[1].name = "Default" }, "name may not be default")
        rejects({ $0.grantPolicies[0].group = String(repeating: "g", count: 65) }, "group over 64")
        rejects({ $0.grantPolicies[0].path = String(repeating: "p", count: 257) }, "path over 256")
        rejects({ $0.grantPolicies[0].group = "Lab\u{202E}" }, "group with a bidi override")
        rejects({ $0.grantPolicies[0].write = "has space" }, "write is an identifier")
        XCTAssertNoThrow(try scopedTestProfile().validate())
    }

    func testPatternsAreRestrictedGlobs() {
        func rejects(_ patterns: [String], line: UInt = #line) {
            XCTAssertThrowsError(try scopedTestProfile(mutate: { $0.grantPolicyPatterns = patterns }).validate(), "\(patterns)", line: line)
        }
        rejects(["*"])
        rejects(["ab*"])
        rejects(["ab"])
        rejects(["*-read"])
        rejects(["item-?"])
        rejects(["item/*"])
        rejects(["item *"])
        rejects((0..<17).map { "item\($0)-*" })
        XCTAssertNoThrow(try scopedTestProfile(mutate: { $0.grantPolicyPatterns = ["abc*", "item-*", "exact-name", "a.b-*c*"] }).validate())
        XCTAssertNoThrow(try scopedTestProfile(mutate: { $0.grantPolicyPatterns = (0..<16).map { "item\($0)-*" } }).validate())
    }

    func testPatternsAndNoSecretsNeedACatalog() {
        func plain(_ mutate: (inout BaoOpenBaoConfig) -> Void) -> BaoProfile {
            scopedTestProfile(mutate: { config in
                config.grantPolicies = []
                config.bundles = []
                config.personalTokenPolicies = []
                config.grantPolicyPatterns = []
                config.noSecretsPolicy = ""
                mutate(&config)
            })
        }
        XCTAssertThrowsError(try plain { $0.grantPolicyPatterns = ["item-*"] }.validate())
        XCTAssertThrowsError(try plain { $0.noSecretsPolicy = "item-none-granted" }.validate())
        XCTAssertNoThrow(try plain { _ in }.validate())
    }

    func testNoSecretsPolicyRules() {
        func rejects(_ name: String, line: UInt = #line) {
            XCTAssertThrowsError(try scopedTestProfile(mutate: { $0.noSecretsPolicy = name }).validate(), name, line: line)
        }
        rejects("root")
        rejects("default")
        rejects("db-read")
        rejects("UNIFI-IAC-WRITE")
        rejects("has space")
        XCTAssertNoThrow(try scopedTestProfile(mutate: { $0.noSecretsPolicy = "nothing" }).validate())
    }

    func testPersonalTokenPoliciesAreCatalogNamesAtMost64() {
        XCTAssertNoThrow(try scopedTestProfile(mutate: { $0.personalTokenPolicies = ["db-read", "unifi-iac-write"] }).validate())
        XCTAssertThrowsError(try scopedTestProfile(mutate: { $0.personalTokenPolicies = ["item-foo"] }).validate())
        XCTAssertThrowsError(try scopedTestProfile(mutate: { $0.personalTokenPolicies = ["nope"] }).validate())
        let many = (0..<65).map { "p\($0)" }
        XCTAssertThrowsError(try scopedTestProfile(mutate: {
            $0.grantPolicies = many.map { BaoBuddyPolicy(name: $0) }
            $0.bundles = []
            $0.personalTokenPolicies = many
        }).validate())
        XCTAssertNoThrow(try scopedTestProfile(mutate: {
            let names = Array(many.prefix(64))
            $0.grantPolicies = names.map { BaoBuddyPolicy(name: $0) }
            $0.bundles = []
            $0.personalTokenPolicies = names
        }).validate())
    }

    func testPersonalTokenUsesExactlyThePersonalPolicies() throws {
        let profile = scopedTestProfile(mutate: { $0.personalTokenPolicies = ["db-read", "unifi-iac-write"] })
        let orchestrator = GrantOrchestrator(
            profile: profile, signer: EphemeralP256Signer(),
            openbao: OpenBaoClient(baseURL: URL(string: "https://bao.example:8200")!, transport: MockHTTPTransport { _ in (204, Data()) }),
            via: "test", organizationPolicy: .empty
        )
        let request = orchestrator.personalTokenRequest(why: "check")
        XCTAssertEqual(request.openBaoPolicies(profile: profile), ["db-read", "unifi-iac-write"])
        XCTAssertTrue(request.isElevated(profile: profile), "a write policy makes the personal token elevated")
        XCTAssertNoThrow(try request.validate(against: profile))

        let withoutList = scopedTestProfile(mutate: { $0.personalTokenPolicies = [] })
        let fallback = GrantOrchestrator(
            profile: withoutList, signer: EphemeralP256Signer(),
            openbao: OpenBaoClient(baseURL: URL(string: "https://bao.example:8200")!, transport: MockHTTPTransport { _ in (204, Data()) }),
            via: "test", organizationPolicy: .empty
        ).personalTokenRequest(why: "check")
        XCTAssertEqual(fallback.openBaoPolicies(profile: withoutList), ["unifi-iac"], "without the list, the default-selected entries")
    }

    // MARK: Bundles

    func testBundleRules() {
        func rejects(_ mutate: @escaping (inout BaoOpenBaoConfig) -> Void, line: UInt = #line) {
            XCTAssertThrowsError(try scopedTestProfile(mutate: mutate).validate(), line: line)
        }
        rejects({ $0.bundles[0].request = "HOURS=1 POLICIES=nope" })
        rejects({ $0.bundles[0].request = "HOURS=1 POLICIES=db-read WHY=because" })
        rejects({ $0.bundles[0].request = "BUNDLE=read-db" })
        rejects({ $0.bundles[0].request = "HOURS=99 POLICIES=db-read" })
        rejects({ $0.bundles[0].request = "HOURS=1 POLICIES=db-read SSH=missing" })
        rejects({ $0.ssh.commands = .off })
        rejects({ $0.bundles[1].id = "DEPLOY" })
        rejects({ $0.bundles[0].id = "has space" })
        rejects({ $0.bundles[0].label = String(repeating: "l", count: 65) })
        rejects({ $0.bundles[0].description = String(repeating: "d", count: 257) })
        rejects({ $0.bundles = (0..<33).map { BaoBundle(id: "b\($0)", request: "HOURS=1 POLICIES=db-read") } })
        XCTAssertNoThrow(try scopedTestProfile(mutate: { $0.bundles = (0..<32).map { BaoBundle(id: "b\($0)", request: "HOURS=1 POLICIES=db-read") } }).validate())
        // Reason rules apply when the bundle is requested, not when it is stored.
        XCTAssertNoThrow(try scopedTestProfile(mutate: { $0.auditPolicy = BaoAuditPolicy(requireReason: true) }).validate())
    }

    private func rejects(_ text: String, in profile: BaoProfile, target: GrantTarget = .t3, line: UInt = #line) {
        XCTAssertThrowsError(try GrantRequest.parse(requestString: text, target: target, profile: profile), text, line: line)
    }

    func testBundleExpandsToItsRequestAndKeepsTheIDForDisplay() throws {
        let profile = scopedTestProfile()
        let request = try GrantRequest.parse(requestString: "BUNDLE=deploy WHY=release 42", target: .t3, profile: profile)
        XCTAssertEqual(request.bundle, "deploy")
        XCTAssertEqual(request.hours, 1)
        XCTAssertEqual(request.sshHosts, ["docker"])
        XCTAssertEqual(request.command, "/usr/local/bin/deploy --prod")
        XCTAssertEqual(request.openBaoPolicies(profile: profile), ["db-read"])
        XCTAssertEqual(request.canonicalText, "HOURS=1 POLICIES=db-read SSH=docker CMD=/usr/local/bin/deploy --prod WHY=release 42")
        XCTAssertFalse(request.canonicalText.contains("BUNDLE"))
        XCTAssertEqual(request.bundleLabel(profile: profile), "Deploy")

        let longer = try GrantRequest.parse(requestString: "bundle=Deploy HOURS=3", target: .t3, profile: profile)
        XCTAssertEqual(longer.hours, 3, "a given HOURS replaces the bundle's")
        XCTAssertEqual(longer.bundle, "deploy", "the profile's spelling of the id")
        XCTAssertEqual(longer.command, "/usr/local/bin/deploy --prod")

        // Expanding is the same as typing the expanded request.
        let typed = try GrantRequest.parse(requestString: request.canonicalText, target: .t3, profile: profile)
        XCTAssertEqual(typed.canonicalText, request.canonicalText)
        XCTAssertEqual(typed.bundle, "")
    }

    func testBundleWithAnyExtraWordIsRejected() {
        let profile = scopedTestProfile()
        rejects("BUNDLE=read-db POLICIES=db-read", in: profile)
        rejects("BUNDLE=read-db WRITE=1", in: profile)
        rejects("BUNDLE=read-db SSH=docker", in: profile)
        rejects("BUNDLE=read-db KEYS=none", in: profile)
        rejects("BUNDLE=read-db PUSH=1", in: profile)
        rejects("BUNDLE=read-db EXT=none", in: profile)
        rejects("BUNDLE=read-db CMD=ls", in: profile)
        rejects("BUNDLE=read-db extra", in: profile)
        rejects("BUNDLE=read-db BUNDLE=deploy", in: profile)
        rejects("BUNDLE=read-db HOURS=1 HOURS=2", in: profile)
        rejects("BUNDLE=nope", in: profile)
        rejects("BUNDLE=read-db HOURS=9", in: profile)
        XCTAssertNoThrow(try GrantRequest.parse(requestString: "BUNDLE=read-db HOURS=3 WHY=ok", target: .t3, profile: profile))
    }

    func testBundleThatUsesSSHIsRemoteOnly() {
        let profile = scopedTestProfile()
        rejects("BUNDLE=deploy", in: profile, target: .mac)
        XCTAssertNoThrow(try GrantRequest.parse(requestString: "BUNDLE=read-db", target: .mac, profile: profile))
    }

    func testBundleStillMeetsTheAuditReasonRule() {
        let profile = scopedTestProfile(mutate: { $0.auditPolicy = BaoAuditPolicy(requireReason: true) })
        rejects("BUNDLE=read-db", in: profile)
        XCTAssertNoThrow(try GrantRequest.parse(requestString: "BUNDLE=read-db WHY=INC-1", target: .t3, profile: profile))
    }

    // MARK: Policies: write variants, patterns, none

    func testWritePolicyIsExplicitAndAlwaysElevated() throws {
        let profile = scopedTestProfile()
        let readOnly = try GrantRequest.parse(requestString: "POLICIES=unifi-iac", target: .mac, profile: profile)
        XCTAssertEqual(readOnly.openBaoPolicies(profile: profile), ["unifi-iac"])
        XCTAssertFalse(readOnly.isElevated(profile: profile))

        let writeAlone = try GrantRequest.parse(requestString: "POLICIES=unifi-iac-write", target: .mac, profile: profile)
        XCTAssertEqual(writeAlone.openBaoPolicies(profile: profile), ["unifi-iac-write"], "nothing is added implicitly")
        XCTAssertTrue(writeAlone.isElevated(profile: profile))

        let both = try GrantRequest.parse(requestString: "POLICIES=UNIFI-IAC-WRITE,Unifi-Iac,db-read", target: .mac, profile: profile)
        XCTAssertEqual(both.openBaoPolicies(profile: profile), ["unifi-iac", "unifi-iac-write", "db-read"], "catalog order, the profile's spelling")
        XCTAssertTrue(both.isElevated(profile: profile))
        let details = both.policyDetails(profile: profile)
        XCTAssertEqual(details.map(\.access), [.read, .write, .read])
        XCTAssertEqual(details[1].group, "Lab")
        XCTAssertEqual(details[1].path, "lab/unifi-iac")
    }

    func testUncataloguedPolicyNeedsAPatternAndMakesTheRequestElevated() throws {
        let profile = scopedTestProfile()
        let request = try GrantRequest.parse(requestString: "POLICIES=item-lab.router", target: .mac, profile: profile)
        XCTAssertEqual(request.openBaoPolicies(profile: profile), ["item-lab.router"])
        XCTAssertEqual(request.uncataloguedPolicies(profile: profile), ["item-lab.router"])
        XCTAssertTrue(request.isElevated(profile: profile))
        let detail = try XCTUnwrap(request.policyDetails(profile: profile).first)
        XCTAssertTrue(detail.isUncatalogued)
        XCTAssertEqual(detail.name, "item-lab.router")
        XCTAssertTrue(request.scopeDescription(profile: profile).contains("item-lab.router (not in the catalog)"))

        let mixed = try GrantRequest.parse(requestString: "POLICIES=db-read,item-a,item-b", target: .mac, profile: profile)
        XCTAssertEqual(mixed.openBaoPolicies(profile: profile), ["db-read", "item-a", "item-b"])

        rejects("POLICIES=other-thing", in: profile, target: .mac)
        rejects("POLICIES=item-x;rm", in: profile, target: .mac)
        rejects("POLICIES=item-*", in: profile, target: .mac)
        let noPatterns = scopedTestProfile(mutate: { $0.grantPolicyPatterns = [] })
        rejects("POLICIES=item-lab.router", in: noPatterns, target: .mac)
    }

    func testRootAndDefaultAreNeverAccepted() throws {
        let wide = scopedTestProfile(mutate: { $0.grantPolicyPatterns = ["roo*", "def*", "abc*"] })
        for name in ["root", "default", "ROOT", "Default"] {
            rejects("POLICIES=\(name)", in: wide, target: .mac)
            XCTAssertThrowsError(try GrantRequest(target: .mac, customPolicies: [name]).validate(against: wide), name)
            let plain = scopedTestProfile(mutate: { config in
                config.grantPolicies = []; config.bundles = []; config.personalTokenPolicies = []
                config.grantPolicyPatterns = []; config.noSecretsPolicy = ""
            })
            XCTAssertThrowsError(try GrantRequest(target: .mac, customPolicies: [name]).validate(against: plain), name)
        }
    }

    func testNoSecretsPolicyResolvesAndNeedsSomethingElse() throws {
        let profile = scopedTestProfile()
        let withSSH = try GrantRequest.parse(requestString: "POLICIES=none SSH=docker CMD=uptime", target: .t3, profile: profile)
        XCTAssertEqual(withSSH.openBaoPolicies(profile: profile), ["item-none-granted"])
        XCTAssertEqual(withSSH.noSecretsPolicy(profile: profile), "item-none-granted")
        XCTAssertFalse(withSSH.isElevated(profile: profile) && withSSH.sshHosts.isEmpty)
        XCTAssertEqual(withSSH.policyDetails(profile: profile).first?.access, .noSecrets)
        XCTAssertTrue(withSSH.scopeDescription(profile: profile).contains("No secrets"))
        XCTAssertEqual(withSSH.canonicalText, "HOURS=2 POLICIES=item-none-granted SSH=docker CMD=uptime", "links carry the policy's own name")
        // The canonical form parses back to the same request.
        let again = try GrantRequest.parse(requestString: withSSH.canonicalText, target: .t3, profile: profile)
        XCTAssertEqual(again, withSSH)

        XCTAssertNoThrow(try GrantRequest.parse(requestString: "POLICIES=none PUSH=1", target: .t3, profile: profile))
        rejects("POLICIES=none", in: profile)
        rejects("POLICIES=none", in: profile, target: .mac)
        rejects("POLICIES=item-none-granted", in: profile)
        rejects("POLICIES=none,db-read SSH=docker", in: profile)
        rejects("POLICIES=item-none-granted,db-read SSH=docker", in: profile)
        XCTAssertThrowsError(try GrantRequest(target: .t3, sshHosts: ["docker"], customPolicies: ["item-none-granted", "db-read"]).validate(against: profile))

        // Without a no_secrets_policy, `none` keeps meaning "no POLICIES word": the defaults.
        let without = scopedTestProfile(mutate: { $0.noSecretsPolicy = "" })
        let defaults = try GrantRequest.parse(requestString: "POLICIES=none", target: .mac, profile: without)
        XCTAssertEqual(defaults.openBaoPolicies(profile: without), ["unifi-iac"])
    }

    func testPoliciesAllIsStillCatalogNamesOnly() throws {
        let profile = scopedTestProfile()
        let all = try GrantRequest.parse(requestString: "POLICIES=all", target: .mac, profile: profile)
        XCTAssertEqual(all.openBaoPolicies(profile: profile), ["unifi-iac", "db-read", "ops-admin"], "write variants are never implied")
    }

    // MARK: Fixed commands

    func testCommandIsTheRestOfTheLineBeforeWhy() throws {
        let profile = scopedTestProfile()
        let request = try GrantRequest.parse(
            requestString: "HOURS=1 SSH=docker CMD=docker ps -a --format 'x=y z' WHY=INC-9",
            target: .t3, profile: profile
        )
        XCTAssertEqual(request.command, "docker ps -a --format 'x=y z'")
        XCTAssertEqual(request.why, "INC-9")
        XCTAssertEqual(request.canonicalText, "HOURS=1 SSH=docker CMD=docker ps -a --format 'x=y z' WHY=INC-9")

        // Words that look like CMD= but don't start the text or follow whitespace are not it.
        XCTAssertThrowsError(try GrantRequest.parse(requestString: "HOURS=1 xCMD=ls SSH=docker", target: .t3, profile: profile))
        // The first CMD= wins; a later one is part of the command.
        let nested = try GrantRequest.parse(requestString: "SSH=docker CMD=echo CMD=ls", target: .t3, profile: profile)
        XCTAssertEqual(nested.command, "echo CMD=ls")
        let lower = try GrantRequest.parse(requestString: "ssh=docker cmd=ls -l", target: .t3, profile: profile)
        XCTAssertEqual(lower.command, "ls -l")
        // CMD= may start the request. With no SSH host it is refused for that reason, not as an unknown word.
        XCTAssertThrowsError(try GrantRequest.parse(requestString: "CMD=uptime", target: .t3, profile: profile)) {
            XCTAssertEqual($0 as? GrantRequestError, .commandNeedsSSH)
        }
    }

    func testCommandRulesAreEnforced() {
        let profile = scopedTestProfile()
        func rejects(_ command: String, line: UInt = #line) {
            let request = GrantRequest(target: .t3, sshHosts: ["docker"], customPolicies: ["db-read"], command: command)
            XCTAssertThrowsError(try request.validate(against: profile), command, line: line)
        }
        rejects("echo why=1")
        rejects("echo WHY=1")
        rejects("echo wHy=1")
        rejects("echo \u{00E9}")
        rejects("echo\ttab")
        rejects("echo\nnewline")
        rejects("echo \u{7F}")
        rejects(String(repeating: "a", count: 257))
        XCTAssertNoThrow(try GrantRequest(target: .t3, sshHosts: ["docker"], customPolicies: ["db-read"], command: String(repeating: "a", count: 256)).validate(against: profile))
        XCTAssertNoThrow(try GrantRequest(target: .t3, sshHosts: ["docker"], customPolicies: ["db-read"], command: "  ls -l \n").validate(against: profile), "trimmed")
        XCTAssertEqual(GrantRequest(command: "  ls -l \n").command, "ls -l")

        // A command needs a remote target and an SSH host.
        XCTAssertThrowsError(try GrantRequest(target: .mac, customPolicies: ["db-read"], command: "ls").validate(against: profile))
        XCTAssertThrowsError(try GrantRequest(target: .t3, customPolicies: ["db-read"], command: "ls").validate(against: profile))
        XCTAssertThrowsError(try GrantRequest.parse(requestString: "POLICIES=db-read CMD=", target: .t3, profile: profile))
    }

    func testCommandModes() throws {
        let off = scopedTestProfile(commands: .off, mutate: { $0.bundles = [] })
        XCTAssertThrowsError(try GrantRequest.parse(requestString: "SSH=docker CMD=ls", target: .t3, profile: off))
        XCTAssertNoThrow(try GrantRequest.parse(requestString: "SSH=docker", target: .t3, profile: off))

        let required = scopedTestProfile(commands: .required)
        XCTAssertThrowsError(try GrantRequest.parse(requestString: "SSH=docker", target: .t3, profile: required))
        XCTAssertNoThrow(try GrantRequest.parse(requestString: "SSH=docker CMD=ls", target: .t3, profile: required))
        XCTAssertNoThrow(try GrantRequest.parse(requestString: "POLICIES=db-read", target: .t3, profile: required), "no SSH, no command needed")
        XCTAssertThrowsError(try scopedTestProfile(commands: .required, mutate: { $0.bundles[0].request = "HOURS=1 SSH=docker" }).validate())
    }

    func testCommandAppearsInTheBiometricPromptAndAuditScope() throws {
        let profile = scopedTestProfile()
        let request = try GrantRequest.parse(requestString: "POLICIES=db-read SSH=docker CMD=docker restart web WHY=fix", target: .t3, profile: profile)
        XCTAssertTrue(request.summary(profile: profile).contains("docker restart web"))
        XCTAssertTrue(request.auditScope(profile: profile).contains("CMD=docker restart web"))
        XCTAssertEqual(request.sshAccess, .command("docker restart web"))
        let shell = try GrantRequest.parse(requestString: "POLICIES=db-read SSH=docker", target: .t3, profile: profile)
        XCTAssertEqual(shell.sshAccess, .shell)
        XCTAssertFalse(shell.summary(profile: profile).contains("runs only"))
        XCTAssertNil(try GrantRequest.parse(requestString: "POLICIES=db-read", target: .t3, profile: profile).sshAccess)
    }

    func testSSHDetailsListEachHostWithItsLogin() throws {
        let profile = scopedTestProfile()
        let request = try GrantRequest.parse(requestString: "POLICIES=db-read SSH=docker,nas CMD=uptime", target: .t3, profile: profile)
        XCTAssertEqual(
            request.sshDetails(profile: profile).map { "\($0.user)@\($0.host)" },
            ["ops@docker", "root@nas"]
        )
    }

    // MARK: Agents

    func testDeepLinkRoundTripsACommandWithAwkwardCharacters() throws {
        let profile = scopedTestProfile()
        let command = #"sh -c 'echo "a&b=c%d+e;f"' # 100% done"#
        let request = GrantRequest(target: .t3, sshHosts: ["docker"], customPolicies: ["db-read"], why: "round trip", command: command)
        try request.validate(against: profile)
        let link = BaoAgentPrompts.buildGrantDeepLink(profile: profile, request: request)
        let url = try XCTUnwrap(URL(string: link))
        let parsed = try GrantRequest.parse(url: url, profile: profile)
        XCTAssertEqual(parsed.command, command)
        XCTAssertEqual(parsed.canonicalText, request.canonicalText)
        XCTAssertEqual(parsed.why, "round trip")
        XCTAssertEqual(parsed.sshHosts, ["docker"])
        // The command's `&`, `=`, `+`, `%` and `;` are escaped, so none of them splits a query item.
        let rawQuery = try XCTUnwrap(URLComponents(string: link)?.percentEncodedQuery)
        let rItem = try XCTUnwrap(rawQuery.split(separator: "&").first { $0.hasPrefix("r=") })
        for forbidden in ["&", ";", "+", "'", "\""] {
            XCTAssertFalse(rItem.dropFirst(2).contains(forbidden), "\(forbidden) should be escaped in r=")
        }
        XCTAssertEqual(rawQuery.split(separator: "&").filter { $0.hasPrefix("r=") }.count, 1)
    }

    func testDeepLinkRoundTripsEveryNewWord() throws {
        let profile = scopedTestProfile()
        let samples = [
            "BUNDLE=deploy HOURS=2 WHY=INC-1",
            "POLICIES=none PUSH=1 WHY=push only",
            "POLICIES=unifi-iac-write,item-lab.router HOURS=3",
            "POLICIES=db-read SSH=docker,nas CMD=ls -l /tmp WHY=look"
        ]
        for text in samples {
            let request = try GrantRequest.parse(requestString: text, target: .t3, profile: profile, allowUncataloguedPolicies: false)
            let link = try XCTUnwrap(URL(string: BaoAgentPrompts.buildGrantDeepLink(profile: profile, request: request)))
            let parsed = try GrantRequest.parse(url: link, profile: profile)
            XCTAssertEqual(parsed.canonicalText, request.canonicalText, text)
            XCTAssertEqual(parsed.openBaoPolicies(profile: profile), request.openBaoPolicies(profile: profile), text)
        }
    }

    func testAgentsMarkdownAndSummaryDescribeTheScopedSettings() {
        let profile = scopedTestProfile()
        let markdown = BaoAgentPrompts.renderAgentsMarkdown(profile: profile)
        for expected in ["narrowest", "unifi-iac-write", "lab/unifi-iac", "Lab", "item-*", "item-none-granted", "`deploy`", "`command`", "not what that program can do"] {
            XCTAssertTrue(markdown.contains(expected), "AGENTS.md text should mention \(expected)")
        }
        let off = BaoAgentPrompts.renderAgentsMarkdown(profile: scopedTestProfile(commands: .off))
        XCTAssertTrue(off.contains("turned off"))
        let required = BaoAgentPrompts.renderAgentsMarkdown(profile: scopedTestProfile(commands: .required))
        XCTAssertTrue(required.contains("never grants shells"))
    }

    // MARK: Matching

    func testPolicyPatternMatching() {
        XCTAssertTrue(ScopedGrantRules.policyPattern("item-*", matches: "item-foo"))
        XCTAssertTrue(ScopedGrantRules.policyPattern("item-*", matches: "item-"))
        XCTAssertFalse(ScopedGrantRules.policyPattern("item-*", matches: "item"))
        XCTAssertFalse(ScopedGrantRules.policyPattern("item-*", matches: "Item-foo"))
        XCTAssertTrue(ScopedGrantRules.policyPattern("a*b*c", matches: "aXXbYYc"))
        XCTAssertFalse(ScopedGrantRules.policyPattern("a*b*c", matches: "aXXbYY"))
        XCTAssertTrue(ScopedGrantRules.policyPattern("exact", matches: "exact"))
        XCTAssertFalse(ScopedGrantRules.policyPattern("exact", matches: "exactly"))
    }

    // MARK: Demo

    func testDemoProfileShowsTheScopedSettingsAndKeepsItsOldEntries() async throws {
        for remote in [true, false] {
            let profile = BaoDemo.makeProfile(remoteTarget: remote)
            XCTAssertNoThrow(try profile.validate(requireHostKey: false, allowDemo: true), "remote: \(remote)")
            XCTAssertEqual(profile.openbao.grantPolicies.map(\.name), ["db-readonly", "app-read", "k8s-deploy"])
            XCTAssertEqual(profile.openbao.grantPolicies.first?.write, "db-readwrite")
            XCTAssertFalse(profile.openbao.grantPolicies.map(\.group).contains(""))
            XCTAssertEqual(profile.openbao.noSecretsPolicy, "demo-no-secrets")
            XCTAssertEqual(profile.openbao.bundles.map(\.id), ["staging-check"])
            XCTAssertEqual(profile.openbao.enabledExtensions.map(\.id), ["db-demo"])
        }
        let profile = BaoDemo.makeProfile()
        let signer = EphemeralP256Signer(deviceName: "demo")
        let demo = try DemoOpenBaoTransport(trustedPublicKeyPEMs: [try signer.publicKeyPEM()])
        let orchestrator = GrantOrchestrator(
            profile: profile, signer: signer, openbao: try OpenBaoClient.forDemo(profile: profile, transport: demo),
            t3Granter: DemoGranterTransport(openbao: demo), via: "demo", organizationPolicy: .empty,
            onRemoteGrantMinted: { _, _ in }
        )
        for text in ["BUNDLE=staging-check", "POLICIES=db-readonly,db-readwrite", "POLICIES=none SSH=staging-web CMD=uptime"] {
            let request = try GrantRequest.parse(requestString: text, target: .t3, profile: profile)
            _ = try await orchestrator.execute(request)
        }
    }
}
