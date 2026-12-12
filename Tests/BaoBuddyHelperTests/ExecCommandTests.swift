#if os(macOS)
import BaoBuddyCore
import Darwin
import XCTest
@testable import BaoBuddyHelper

/// `bao-buddy exec`: where the command starts, and the environment it gets. The Keychain read and
/// the exec itself aren't covered here.
final class ExecCommandTests: XCTestCase {
    func testSplitsAtFirstSeparatorAndKeepsLaterSeparatorInCommand() throws {
        let invocation = try XCTUnwrap(ExecCommand.split(["--", "bao", "kv", "get", "--", "-field=x"]))
        XCTAssertEqual(invocation.options, [])
        XCTAssertEqual(invocation.command, ["bao", "kv", "get", "--", "-field=x"])
    }

    func testCommandFlagsAreNotReadAsBaoBuddyFlags() throws {
        let invocation = try XCTUnwrap(ExecCommand.split(["--", "env", "--profile", "other"]))
        XCTAssertEqual(invocation.options, [])
        XCTAssertEqual(BaoBuddyHelperCLI.parseFlags(invocation.options)["profile"], nil)
        XCTAssertEqual(invocation.command, ["env", "--profile", "other"])
    }

    func testMissingSeparatorOrCommandIsRejected() {
        XCTAssertNil(ExecCommand.split([]))
        XCTAssertNil(ExecCommand.split(["bao", "kv", "get"]))
        XCTAssertNil(ExecCommand.split(["--"]))
        XCTAssertNil(ExecCommand.split(["--profile", "lab", "--"]))
    }

    func testProfileBeforeSeparatorIsParsed() throws {
        let invocation = try XCTUnwrap(ExecCommand.split(["--profile", "lab", "--", "bao", "token", "lookup"]))
        XCTAssertEqual(invocation.options, ["--profile", "lab"])
        XCTAssertEqual(invocation.command, ["bao", "token", "lookup"])
        let opts = BaoBuddyHelperCLI.parseFlags(invocation.options)
        XCTAssertEqual(opts["profile"], "lab")
        XCTAssertTrue(BaoBuddyHelperCLI.positionalArgs(invocation.options).isEmpty)

        let byID = try XCTUnwrap(ExecCommand.split(["--profile-id=abc", "--", "true"]))
        XCTAssertEqual(BaoBuddyHelperCLI.parseFlags(byID.options)["profile-id"], "abc")
    }

    func testStrayArgumentBeforeSeparatorIsPositional() throws {
        let invocation = try XCTUnwrap(ExecCommand.split(["bao", "--", "kv"]))
        XCTAssertEqual(BaoBuddyHelperCLI.positionalArgs(invocation.options), ["bao"])
    }

    func testEnvironmentOverwritesTokenAndAddress() {
        let base = [
            "BAO_ADDR": "https://elsewhere.example:8200",
            "VAULT_ADDR": "https://other.example:8200",
            "BAO_TOKEN": "old-bao",
            "VAULT_TOKEN": "old-vault"
        ]
        let env = ExecCommand.environment(base: base, token: "s.new", address: "https://bao.lab:8200", namespace: "")
        XCTAssertEqual(env["BAO_TOKEN"], "s.new")
        XCTAssertEqual(env["VAULT_TOKEN"], "s.new")
        XCTAssertEqual(env["BAO_ADDR"], "https://bao.lab:8200")
        XCTAssertEqual(env["VAULT_ADDR"], "https://bao.lab:8200")
    }

    func testNamespaceIsSetFromProfile() {
        let env = ExecCommand.environment(
            base: ["BAO_NAMESPACE": "stale", "VAULT_NAMESPACE": "stale"],
            token: "s.new",
            address: "https://bao.lab:8200",
            namespace: "team/a"
        )
        XCTAssertEqual(env["BAO_NAMESPACE"], "team/a")
        XCTAssertEqual(env["VAULT_NAMESPACE"], "team/a")
    }

    func testNamespaceIsRemovedWhenProfileHasNone() {
        let env = ExecCommand.environment(
            base: ["BAO_NAMESPACE": "stale", "VAULT_NAMESPACE": "stale"],
            token: "s.new",
            address: "https://bao.lab:8200",
            namespace: "  "
        )
        XCTAssertNil(env["BAO_NAMESPACE"])
        XCTAssertNil(env["VAULT_NAMESPACE"])
    }

    func testUnrelatedVariablesAreKept() {
        let base = ["PATH": "/usr/bin:/bin", "HOME": "/Users/me", "BAO_CACERT": "/etc/ca.pem", "VAULT_CACERT": "/etc/ca2.pem"]
        let env = ExecCommand.environment(base: base, token: "s.new", address: "https://bao.lab:8200", namespace: "")
        for (key, value) in base {
            XCTAssertEqual(env[key], value, key)
        }
        XCTAssertEqual(env.count, base.count + 4)
    }

    func testAgentsMarkdownRecommendsExecForTheLocalGrant() {
        let profile = BaoDemo.makeProfile(remoteTarget: true)
        let tailored = BaoAgentPrompts.renderAgentsMarkdown(profile: profile)
        XCTAssertTrue(tailored.contains("bao-buddy exec --profile-id"))
        XCTAssertFalse(tailored.contains("security find-generic-password -s openbao-grant.\(profile.openbao.issuerBindingKey)"))
        let generic = BaoAgentPrompts.renderAgentsMarkdown(profile: nil)
        XCTAssertTrue(generic.contains("`bao-buddy exec -- <command>`"))
        XCTAssertFalse(generic.contains("VAULT_TOKEN=\"$(security"))
    }

    func testAgentExecRequiresAnExactSlotAndProfile() throws {
        let id = UUID()
        XCTAssertNil(ExecCommand.agentArguments(["--", "report"]))
        XCTAssertNil(ExecCommand.agentArguments([id.uuidString, "--", "report"]))
        XCTAssertNil(ExecCommand.agentArguments(["not-an-id", "prod", "--", "report"]))
        let input = try XCTUnwrap(ExecCommand.agentArguments([id.uuidString, "prod", "--", "report", "--", "status"]))
        XCTAssertEqual(input.id, id)
        XCTAssertEqual(input.command, ["report", "--", "status"])
        var profile = BaoDemo.makeProfile()
        let first = AgentGrantSlot.store(id, profile: profile)
        XCTAssertNotEqual(first.service, MacKeychainGrantStore(profile: profile).service)
        XCTAssertNotEqual(first.service, AgentGrantSlot.store(UUID(), profile: profile).service)
        var sameIssuer = profile
        sameIssuer.id = "different-profile"
        XCTAssertNotEqual(first.service, AgentGrantSlot.store(id, profile: sameIssuer).service)
        profile.openbao.address = "https://other.example:8200"
        XCTAssertNotEqual(first.service, AgentGrantSlot.store(id, profile: profile).service)
    }

    func testStartFailureExitCodes() {
        XCTAssertEqual(ExecCommand.startFailureExitCode(errno: ENOENT), 127)
        XCTAssertEqual(ExecCommand.startFailureExitCode(errno: EACCES), 126)
    }
}
#endif
