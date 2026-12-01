import Foundation
import XCTest
@testable import BaoBuddyCore

/// The composer state both apps draw their controls from: how choices become a request, and
/// the rules that decide whether it can be reviewed.
final class GrantComposerTests: XCTestCase {
    private func entry(_ profile: BaoProfile, _ name: String) -> BaoBuddyPolicy {
        profile.openbao.catalogEntry(named: name)!
    }

    private func fresh(_ profile: BaoProfile = scopedTestProfile(), target: GrantTarget = .t3) -> GrantComposerState {
        var state = GrantComposerState(target: target)
        state.reset(for: profile)
        return state
    }

    // MARK: Defaults and reset

    func testDefaultSelectedEntriesStartAsRead() {
        let profile = scopedTestProfile()
        let state = fresh(profile)
        XCTAssertEqual(state.level(of: entry(profile, "unifi-iac")), .read)
        XCTAssertEqual(state.level(of: entry(profile, "db-read")), .off)
        XCTAssertEqual(state.policyNames(profile: profile), ["unifi-iac"])
    }

    func testResetClearsEveryChoiceAndKeepsTheReason() throws {
        let profile = scopedTestProfile()
        var state = fresh(profile)
        state.setLevel(.readWrite, for: entry(profile, "unifi-iac"))
        state.sshHosts = ["docker"]
        state.command = "uptime"
        state.extensions = ["x"]
        state.why = "ticket 7"
        try state.apply(profile.openbao.bundle(withID: "deploy")!, profile: profile)
        state.hours = 99
        state.reset(for: profile)
        XCTAssertEqual(state.policyNames(profile: profile), ["unifi-iac"])
        XCTAssertTrue(state.sshHosts.isEmpty)
        XCTAssertEqual(state.command, "")
        XCTAssertTrue(state.extensions.isEmpty)
        XCTAssertNil(state.activeBundleID(profile: profile))
        XCTAssertEqual(state.hours, 8, "hours stay inside the profile's limit")
        XCTAssertEqual(state.why, "ticket 7")
    }

    func testSwitchingToALocalTargetDropsHostsCommandAndPush() {
        let profile = scopedTestProfile()
        var state = fresh(profile)
        state.sshHosts = ["docker"]
        state.command = "uptime"
        state.push = true
        state.target = .mac
        XCTAssertTrue(state.sshHosts.isEmpty)
        XCTAssertEqual(state.command, "")
        XCTAssertFalse(state.push)
    }

    // MARK: Read and write

    func testReadAndWritePutsBothPoliciesOnTheRequest() throws {
        let profile = scopedTestProfile()
        var state = fresh(profile)
        state.setLevel(.readWrite, for: entry(profile, "unifi-iac"))
        let request = try state.review(profile: profile)
        XCTAssertEqual(request.customPolicies, ["unifi-iac", "unifi-iac-write"])
        XCTAssertTrue(request.isElevated(profile: profile))
        XCTAssertTrue(state.isElevated(profile: profile))
    }

    func testAnEntryWithoutAWriteVariantOffersOnlyOffAndRead() {
        let profile = scopedTestProfile()
        let plain = entry(profile, "db-read")
        var state = fresh(profile)
        XCTAssertEqual(state.availableLevels(for: plain), [.off, .read])
        state.setLevel(.readWrite, for: plain)
        XCTAssertEqual(state.level(of: plain), .read, "Read & write can't be chosen without a write policy")
        XCTAssertEqual(state.availableLevels(for: entry(profile, "unifi-iac")), [.off, .read, .readWrite])
    }

    func testEntriesKeepCatalogOrderWhateverOrderTheyWereChosenIn() throws {
        let profile = scopedTestProfile()
        var state = fresh(profile)
        state.setLevel(.read, for: entry(profile, "ops-admin"))
        state.setLevel(.read, for: entry(profile, "db-read"))
        XCTAssertEqual(try state.review(profile: profile).customPolicies, ["unifi-iac", "db-read", "ops-admin"])
    }

    func testSettingOffRemovesTheEntry() {
        let profile = scopedTestProfile()
        var state = fresh(profile)
        state.setLevel(.off, for: entry(profile, "unifi-iac"))
        XCTAssertTrue(state.levels.isEmpty)
        XCTAssertEqual(state.policyNames(profile: profile), ["item-none-granted"])
    }

    // MARK: Nothing selected, and no secrets

    func testNothingSelectedCannotBeReviewedAndNeverFallsBackToTheDefaults() {
        let profile = scopedTestProfile { $0.noSecretsPolicy = "" }
        var state = fresh(profile)
        state.setLevel(.off, for: entry(profile, "unifi-iac"))
        XCTAssertEqual(state.problem(profile: profile), .nothingSelected)
        XCTAssertFalse(state.canReview(profile: profile))
        XCTAssertThrowsError(try state.review(profile: profile)) { error in
            XCTAssertEqual(error as? GrantRequestError, .emptyPolicies)
        }
        // Even SSH doesn't help a profile without a no-secrets policy: today's rule stays.
        state.sshHosts = ["docker"]
        XCTAssertEqual(state.problem(profile: profile), .nothingSelected)
    }

    func testNoSecretsNeedsSSHOrAnExtension() throws {
        let profile = scopedTestProfile()
        var state = fresh(profile)
        state.setLevel(.off, for: entry(profile, "unifi-iac"))
        XCTAssertEqual(state.problem(profile: profile), .nothingSelected, "nothing else chosen")
        XCTAssertTrue(state.carriesNoSecrets(profile: profile))

        state.sshHosts = ["docker"]
        XCTAssertNil(state.problem(profile: profile))
        let request = try state.review(profile: profile)
        XCTAssertEqual(request.customPolicies, ["item-none-granted"], "exactly the no-secrets policy")
        XCTAssertEqual(request.noSecretsPolicy(profile: profile), "item-none-granted")
    }

    func testNoSecretsWithAnExtensionOnALocalGrant() throws {
        let ext = BaoCredentialExtension(id: "dbcreds", label: "DB", endpoint: "database/creds/app", deliverAs: "db.json", policy: "db-creds")
        let profile = scopedTestProfile { $0.extensions = [ext] }
        var state = fresh(profile, target: .mac)
        state.setLevel(.off, for: entry(profile, "unifi-iac"))
        state.extensions = ["dbcreds"]
        let request = try state.review(profile: profile)
        XCTAssertEqual(request.customPolicies, ["item-none-granted"])
        XCTAssertEqual(request.target, .mac)
    }

    func testSecretsSelectedMeansNoNoSecretsPolicy() throws {
        let profile = scopedTestProfile()
        let state = fresh(profile)
        XCTAssertFalse(state.carriesNoSecrets(profile: profile))
        XCTAssertFalse(try state.review(profile: profile).customPolicies.contains("item-none-granted"))
    }

    // MARK: Fixed command

    func testCommandFieldFollowsHostsTargetAndProfileMode() {
        var state = fresh(scopedTestProfile())
        let allowed = scopedTestProfile()
        XCTAssertEqual(state.commandField(profile: allowed), .hidden, "no host selected")
        state.sshHosts = ["docker"]
        XCTAssertEqual(state.commandField(profile: allowed), .optional)
        XCTAssertEqual(state.commandField(profile: scopedTestProfile(commands: .required)), .required)
        XCTAssertEqual(state.commandField(profile: scopedTestProfile(commands: .off)), .hidden)
        state.target = .mac
        XCTAssertEqual(state.commandField(profile: allowed), .hidden, "a local grant has no SSH")
    }

    func testCommandGoesOnTheRequestAndShowsInThePolicyOrderOfTheCanonicalText() throws {
        let profile = scopedTestProfile()
        var state = fresh(profile)
        state.sshHosts = ["docker"]
        state.command = "  docker ps  "
        let request = try state.review(profile: profile)
        XCTAssertEqual(request.command, "docker ps")
        XCTAssertEqual(request.sshAccess, .command("docker ps"))
        XCTAssertEqual(request.canonicalText, "HOURS=2 POLICIES=unifi-iac SSH=docker CMD=docker ps")
    }

    func testNoCommandMeansAShell() throws {
        let profile = scopedTestProfile()
        var state = fresh(profile)
        state.sshHosts = ["docker"]
        XCTAssertEqual(try state.review(profile: profile).sshAccess, .shell)
    }

    func testRequiredCommandBlocksReviewUntilGivenAndNeverGrantsAShell() throws {
        let profile = scopedTestProfile(commands: .required)
        var state = fresh(profile)
        state.sshHosts = ["docker"]
        XCTAssertEqual(state.problem(profile: profile), .invalid(.commandRequired))
        XCTAssertThrowsError(try state.review(profile: profile))
        state.command = "uptime"
        XCTAssertEqual(try state.review(profile: profile).sshAccess, .command("uptime"))
        // Without a host the profile has no SSH to restrict.
        state.sshHosts = []
        state.command = ""
        XCTAssertNil(state.problem(profile: profile))
    }

    func testInvalidCommandShowsTheCoreMessageAndBlocksReview() {
        let profile = scopedTestProfile()
        var state = fresh(profile)
        state.sshHosts = ["docker"]
        state.command = "echo caf\u{00E9}"
        XCTAssertEqual(state.commandMessage(profile: profile), "Command may only use printable ASCII characters")
        XCTAssertFalse(state.canReview(profile: profile))
        state.command = "echo why=1"
        XCTAssertEqual(state.commandMessage(profile: profile), "Command can't contain WHY= in any letter case")
        state.command = String(repeating: "a", count: 257)
        XCTAssertEqual(state.commandMessage(profile: profile), "Command is longer than 256 bytes")
        XCTAssertFalse(state.canReview(profile: profile))
        state.command = "uptime"
        XCTAssertNil(state.commandMessage(profile: profile))
        XCTAssertTrue(state.canReview(profile: profile))
        state.command = "   "
        XCTAssertNil(state.commandMessage(profile: profile), "an empty command means a shell, not an error")
    }

    func testCommandsOffIgnoresAnyCommandText() {
        let profile = scopedTestProfile(commands: .off)
        var state = fresh(profile)
        state.sshHosts = ["docker"]
        state.command = "uptime"
        // The field is hidden, so a leftover command is a problem the core reports, not a silent shell.
        XCTAssertEqual(state.problem(profile: profile), .invalid(.commandsOff))
    }

    func testSmartPunctuationIsTurnedBackIntoASCII() {
        var state = GrantComposerState()
        state.command = "echo \u{201C}hi\u{201D} \u{2018}x\u{2019} \u{2014}force \u{2013}n"
        XCTAssertEqual(state.command, "echo \"hi\" 'x' --force -n")
        state.command = "a\nb\r\nc"
        XCTAssertEqual(state.command, "a b c")
        state.command = "uptime\n"
        XCTAssertEqual(state.command, "uptime", "Return is not part of the command")
    }

    // MARK: Bundles

    func testBundlesNeedingARemoteTargetAreHiddenForALocalGrant() {
        let profile = scopedTestProfile()
        let state = fresh(profile)
        XCTAssertEqual(state.availableBundles(profile: profile, target: .t3).map(\.id), ["deploy", "read-db"])
        XCTAssertEqual(state.availableBundles(profile: profile, target: .mac).map(\.id), ["read-db"])
        var local = fresh(profile, target: .mac)
        XCTAssertEqual(local.availableBundles(profile: profile).map(\.id), ["read-db"])
        XCTAssertThrowsError(try local.apply(profile.openbao.bundle(withID: "deploy")!, profile: profile))
    }

    func testChoosingABundleFillsThePolicyHostsCommandAndHours() throws {
        let profile = scopedTestProfile()
        var state = fresh(profile)
        state.why = "release 42"
        try state.apply(profile.openbao.bundle(withID: "deploy")!, profile: profile)
        XCTAssertEqual(state.policyNames(profile: profile), ["db-read"])
        XCTAssertEqual(state.sshHosts, ["docker"])
        XCTAssertEqual(state.command, "/usr/local/bin/deploy --prod")
        XCTAssertEqual(state.hours, 1)
        XCTAssertEqual(state.why, "release 42", "the reason is the person's, not the bundle's")
        XCTAssertEqual(state.activeBundleID(profile: profile), "deploy")

        let request = try state.review(profile: profile)
        XCTAssertEqual(request.bundle, "deploy")
        XCTAssertEqual(request.bundleLabel(profile: profile), "Deploy")
        // Same scope as the link `BUNDLE=deploy`.
        let link = try GrantRequest.parse(requestString: "BUNDLE=deploy WHY=release 42", target: .t3, profile: profile)
        XCTAssertEqual(request, link)
    }

    func testAdjustingAfterABundleKeepsTheChoicesButDropsTheBundleLabel() throws {
        let profile = scopedTestProfile()
        var state = fresh(profile)
        try state.apply(profile.openbao.bundle(withID: "deploy")!, profile: profile)
        state.command = "/usr/local/bin/deploy --staging"
        XCTAssertNil(state.activeBundleID(profile: profile))
        XCTAssertEqual(try state.review(profile: profile).bundle, "")
        state.command = "/usr/local/bin/deploy --prod"
        XCTAssertEqual(state.activeBundleID(profile: profile), "deploy", "back to the bundle's own scope")
        // Hours may differ, as a link's HOURS= may.
        state.hours = 4
        XCTAssertEqual(state.activeBundleID(profile: profile), "deploy")
    }

    func testBundleWithAWriteOnlyOrUncataloguedPolicyIsShownAsItIs() throws {
        var profile = scopedTestProfile()
        profile.openbao.bundles.append(contentsOf: [
            BaoBundle(id: "w", label: "Write only", request: "HOURS=1 POLICIES=unifi-iac-write"),
            BaoBundle(id: "both", label: "Both", request: "HOURS=1 POLICIES=unifi-iac,unifi-iac-write"),
            BaoBundle(id: "odd", label: "Odd", request: "HOURS=1 POLICIES=item-lab.thing,db-read")
        ])
        XCTAssertNoThrow(try profile.validate())
        let unifi = entry(profile, "unifi-iac")

        var state = fresh(profile)
        try state.apply(profile.openbao.bundle(withID: "w")!, profile: profile)
        XCTAssertEqual(state.level(of: unifi), .writeOnly)
        XCTAssertEqual(state.availableLevels(for: unifi), [.off, .read, .readWrite, .writeOnly])
        XCTAssertEqual(try state.review(profile: profile).customPolicies, ["unifi-iac-write"], "never widened to read")

        try state.apply(profile.openbao.bundle(withID: "both")!, profile: profile)
        XCTAssertEqual(state.level(of: unifi), .readWrite)

        try state.apply(profile.openbao.bundle(withID: "odd")!, profile: profile)
        XCTAssertEqual(state.extraPolicies, ["item-lab.thing"])
        let request = try state.review(profile: profile)
        XCTAssertEqual(request.customPolicies, ["db-read", "item-lab.thing"])
        XCTAssertTrue(request.isElevated(profile: profile), "an uncatalogued policy always elevates")
        state.removeExtraPolicy("item-lab.thing")
        XCTAssertEqual(try state.review(profile: profile).customPolicies, ["db-read"])
    }

    func testANoSecretsBundleLeavesTheCatalogEmpty() throws {
        var profile = scopedTestProfile()
        profile.openbao.bundles.append(BaoBundle(id: "shell", label: "Shell only", request: "HOURS=1 POLICIES=none SSH=docker"))
        var state = fresh(profile)
        try state.apply(profile.openbao.bundle(withID: "shell")!, profile: profile)
        XCTAssertTrue(state.levels.isEmpty)
        XCTAssertTrue(state.carriesNoSecrets(profile: profile))
        XCTAssertEqual(try state.review(profile: profile).customPolicies, ["item-none-granted"])
    }

    func testProfilesWithoutBundlesOrACatalogOfferNone() {
        XCTAssertTrue(fresh(scopedTestProfile { $0.bundles = [] }).availableBundles(profile: scopedTestProfile { $0.bundles = [] }).isEmpty)
    }

    // MARK: Review validates

    func testReviewValidatesTheAuditReason() throws {
        let profile = scopedTestProfile { $0.auditPolicy.requireReason = true }
        var state = fresh(profile)
        XCTAssertThrowsError(try state.review(profile: profile)) { error in
            XCTAssertEqual(error as? GrantRequestError, .reasonRequired(elevatedOnly: false))
        }
        XCTAssertNil(state.problem(profile: profile), "the reason is not a scope problem")
        state.why = "check config"
        XCTAssertNoThrow(try state.review(profile: profile))
    }

    func testReviewRequestMatchesTheDeepLinkRequest() throws {
        let profile = scopedTestProfile()
        var state = fresh(profile)
        state.setLevel(.readWrite, for: entry(profile, "unifi-iac"))
        state.setLevel(.read, for: entry(profile, "db-read"))
        state.sshHosts = ["nas", "docker"]
        state.command = "uptime"
        state.hours = 3
        state.why = "check things"
        let built = try state.review(profile: profile)
        let parsed = try GrantRequest.parse(requestString: built.canonicalText, target: .t3, profile: profile)
        XCTAssertEqual(built, parsed)
        XCTAssertEqual(built.sshHosts, ["docker", "nas"], "hosts follow the profile's order")
    }

    func testHoursAreHeldToTheProfileLimit() throws {
        let profile = scopedTestProfile()
        var state = fresh(profile)
        state.hours = 40
        XCTAssertEqual(try state.review(profile: profile).hours, 8)
    }

    func testProfileWithoutACatalogStillBuildsTheClassicRequest() throws {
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
        var state = fresh(legacy)
        state.write = true
        state.keys = ["talos"]
        state.sshHosts = ["docker"]
        state.push = true
        state.command = "uptime"
        let request = try state.review(profile: legacy)
        XCTAssertEqual(request.canonicalText, "HOURS=2 WRITE=1 SSH=docker KEYS=talos PUSH=1 CMD=uptime")
        XCTAssertTrue(state.availableBundles(profile: legacy).isEmpty)
    }

    // MARK: Catalog layout

    func testGroupsListUngroupedEntriesFirstThenGroupsInCatalogOrder() {
        let profile = scopedTestProfile()
        let sections = GrantCatalogLayout.sections(of: profile.openbao.grantPolicies)
        XCTAssertEqual(sections.map(\.group), ["", "Lab", "Databases"])
        XCTAssertEqual(sections.map { $0.entries.map(\.name) }, [["ops-admin"], ["unifi-iac"], ["db-read"]])
    }

    func testGroupNamesThatDifferOnlyInCaseShareOneHeading() {
        let catalog = [
            BaoBuddyPolicy(name: "aaa", group: "Lab"),
            BaoBuddyPolicy(name: "bbb", group: " lab "),
            BaoBuddyPolicy(name: "ccc", group: "Other")
        ]
        let sections = GrantCatalogLayout.sections(of: catalog)
        XCTAssertEqual(sections.map(\.group), ["Lab", "Other"])
        XCTAssertEqual(sections[0].entries.map(\.name), ["aaa", "bbb"])
    }

    func testFilterMatchesLabelNameDescriptionPathAndGroupIgnoringCaseAndAccents() {
        let catalog = [
            BaoBuddyPolicy(name: "item-lab.unifi-iac", label: "UniFi IaC", description: "Network config", group: "Lab", path: "lab/unifi-iac"),
            BaoBuddyPolicy(name: "item-db", label: "Café database", group: "Databases", path: "staging/db"),
            BaoBuddyPolicy(name: "item-k8s", label: "Kubernetes", group: "Clusters")
        ]
        func names(_ filter: String) -> [String] {
            GrantCatalogLayout.sections(of: catalog, filter: filter).flatMap(\.entries).map(\.name)
        }
        XCTAssertEqual(names("UNIFI"), ["item-lab.unifi-iac"])
        XCTAssertEqual(names("cafe"), ["item-db"], "accents are ignored")
        XCTAssertEqual(names("staging/db"), ["item-db"], "path")
        XCTAssertEqual(names("network"), ["item-lab.unifi-iac"], "description")
        XCTAssertEqual(names("clusters"), ["item-k8s"], "group")
        XCTAssertEqual(names("lab config"), ["item-lab.unifi-iac"], "every word must match")
        XCTAssertEqual(names("nothing"), [])
        XCTAssertEqual(names("  ").count, 3, "a blank filter keeps everything")
    }

    func testLargeCatalogThresholdIsMoreThanEightEntries() {
        let entries = (0..<9).map { BaoBuddyPolicy(name: "item-\($0)") }
        XCTAssertFalse(GrantCatalogLayout.isLarge(Array(entries.prefix(8))))
        XCTAssertTrue(GrantCatalogLayout.isLarge(entries))
    }

    func testSelectedCountCountsEntriesNotPolicies() {
        let profile = scopedTestProfile()
        var state = fresh(profile)
        state.setLevel(.readWrite, for: entry(profile, "unifi-iac"))
        XCTAssertEqual(state.selectedCount(in: profile.openbao.grantPolicies), 1)
    }

    // MARK: Demo profile

    func testDemoProfileComposesAReadAndWriteGrantAndItsBundle() throws {
        let profile = BaoDemo.makeProfile(remoteTarget: true)
        var state = fresh(profile)
        let db = try XCTUnwrap(profile.openbao.catalogEntry(named: "db-readonly"))
        XCTAssertEqual(state.level(of: db), .read, "default_selected starts as Read")
        state.setLevel(.readWrite, for: db)
        XCTAssertEqual(try state.review(profile: profile).customPolicies, ["db-readonly", "db-readwrite"])

        try state.apply(profile.openbao.bundle(withID: "staging-check")!, profile: profile)
        XCTAssertEqual(state.policyNames(profile: profile), ["app-read"])
        XCTAssertEqual(state.sshHosts, ["staging-web"])
        XCTAssertEqual(state.command, "uptime")
        XCTAssertEqual(try state.review(profile: profile).bundle, "staging-check")
    }
}
