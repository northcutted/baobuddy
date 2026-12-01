#if os(macOS)
import BaoBuddyCore
import Foundation
import XCTest
@testable import BaoBuddyHelper

/// The menu bar composer for scoped grants: what it builds, what it refuses before Touch ID, and
/// that the quick grant stays what it was. The demo profile has groups, a write variant, a
/// no-secrets policy and one bundle that runs a command over SSH.
@MainActor
final class MacComposerTests: XCTestCase {
    private final class Recorder {
        var requests: [GrantRequest] = []
    }

    private func makeState(profile: BaoProfile = BaoDemo.makeProfile(remoteTarget: true), recorder: Recorder) -> MenuBarState {
        let collection = ProfileCollection(activeProfileID: profile.id, profiles: [profile])
        let deps = MenuBarDependencies(
            loadManagedConfig: { .empty },
            loadProfileCollection: { collection },
            saveProfileCollection: { _ in },
            saveLegacyProfile: { _ in },
            readLocalGrant: { _ in nil },
            deleteRevokedLocalGrant: { _, _ in },
            lookupSelf: { _, _ in TokenLookupInfo(ttlSeconds: 3600, policies: [], displayName: "grant", why: "test") },
            revokeSelf: { _, _ in },
            remoteStatus: { _ in "Secrets: no grant\nSSH: no certificate\nPush: no token" },
            remoteRunningTasks: { _ in RunningTasksResult(tasks: [], brokerUnavailable: false) },
            remoteRevokeHost: { _ in "Revoked." },
            recordedRemoteAccessors: { _ in [] },
            revokeRemoteAccessor: { _, _, _ in },
            removeRecordedRemoteAccessor: { _, _ in },
            executeGrant: { _, request, _ in
                recorder.requests.append(request)
                return GrantOutcome(message: "Granted.")
            },
            recordActivity: { _ in },
            emitTelemetry: { _, _ in },
            scheduleExpiryNotification: { _, _, _, _ in },
            cancelExpiryNotification: { _ in },
            detectBiometry: { ("Touch ID", "touchid") }
        )
        return MenuBarState(dependencies: deps)
    }

    func testDefaultSelectedEntryStartsAsRead() throws {
        let state = makeState(recorder: Recorder())
        let profile = try XCTUnwrap(state.profile)
        let database = try XCTUnwrap(profile.openbao.catalogEntry(named: "db-readonly"))
        XCTAssertEqual(state.composer.level(of: database), .read)
        XCTAssertEqual(state.selectedPolicies, ["db-readonly"])
    }

    func testReadAndWriteSendsBothPoliciesAndIsElevated() async throws {
        let recorder = Recorder()
        let state = makeState(recorder: recorder)
        let profile = try XCTUnwrap(state.profile)
        let database = try XCTUnwrap(profile.openbao.catalogEntry(named: "db-readonly"))
        state.composer.setLevel(.readWrite, for: database)
        XCTAssertTrue(state.isComposerElevated)

        await state.submitComposerGrant()
        let request = try XCTUnwrap(recorder.requests.first)
        XCTAssertEqual(request.customPolicies, ["db-readonly", "db-readwrite"])
        XCTAssertEqual(request.target, .mac, "the popover starts with This Mac")
        XCTAssertNil(state.composerError)
    }

    func testABundleFillsTheComposerAndItsCommandReachesTheRequest() async throws {
        let recorder = Recorder()
        let state = makeState(recorder: recorder)
        let profile = try XCTUnwrap(state.profile)
        state.target = .t3
        let bundle = try XCTUnwrap(profile.openbao.bundle(withID: "staging-check"))
        XCTAssertTrue(state.composer.availableBundles(profile: profile).contains(bundle))
        try state.composer.apply(bundle, profile: profile)
        XCTAssertEqual(state.selectedPolicies, ["app-read"])
        XCTAssertEqual(state.selectedHosts, ["staging-web"])
        XCTAssertEqual(state.composer.command, "uptime")

        await state.submitComposerGrant()
        // The remote grant goes through the running-tasks check and then executes.
        let request = try XCTUnwrap(recorder.requests.first)
        XCTAssertEqual(request.target, .t3)
        XCTAssertEqual(request.command, "uptime")
        XCTAssertEqual(request.bundle, "staging-check")
        XCTAssertEqual(request.sshHosts, ["staging-web"])
        XCTAssertEqual(request.sshAccess, .command("uptime"))
    }

    func testBundlesNeedingARemoteTargetAreHiddenForThisMac() throws {
        let state = makeState(recorder: Recorder())
        let profile = try XCTUnwrap(state.profile)
        XCTAssertEqual(state.target, .mac)
        XCTAssertTrue(state.composer.availableBundles(profile: profile).isEmpty)
        state.target = .t3
        XCTAssertEqual(state.composer.availableBundles(profile: profile).map(\.id), ["staging-check"])
    }

    func testNothingSelectedIsRefusedBeforeAnythingIsAskedOfTouchID() async throws {
        let recorder = Recorder()
        let state = makeState(recorder: recorder)
        state.selectedPolicies = []
        XCTAssertFalse(state.composer.canReview(profile: try XCTUnwrap(state.profile)))
        await state.submitComposerGrant()
        XCTAssertTrue(recorder.requests.isEmpty, "the grant was never executed")
        XCTAssertNotNil(state.composerError)
        XCTAssertFalse(state.isMutating)
    }

    func testNoSecretsGrantWithAnSSHHost() async throws {
        let recorder = Recorder()
        let state = makeState(recorder: recorder)
        state.target = .t3
        state.selectedPolicies = []
        state.selectedHosts = ["staging-web"]
        await state.submitComposerGrant()
        let request = try XCTUnwrap(recorder.requests.first)
        XCTAssertEqual(request.customPolicies, ["demo-no-secrets"])
        XCTAssertEqual(request.sshAccess, .shell)
    }

    func testAnInvalidCommandIsRefusedWithTheCoresMessage() async throws {
        let recorder = Recorder()
        let state = makeState(recorder: recorder)
        state.target = .t3
        state.selectedHosts = ["staging-web"]
        state.composer.command = "echo why=1"
        await state.submitComposerGrant()
        XCTAssertTrue(recorder.requests.isEmpty)
        XCTAssertEqual(state.composerError, "Command can't contain WHY= in any letter case")
    }

    func testSwitchingToThisMacDropsHostsAndTheCommand() throws {
        let state = makeState(recorder: Recorder())
        state.target = .t3
        state.selectedHosts = ["staging-web"]
        state.composer.command = "uptime"
        state.target = .mac
        XCTAssertTrue(state.selectedHosts.isEmpty)
        XCTAssertEqual(state.composer.command, "")
    }

    func testSyncingDefaultsResetsTheNewChoices() throws {
        let state = makeState(recorder: Recorder())
        let profile = try XCTUnwrap(state.profile)
        state.target = .t3
        try state.composer.apply(try XCTUnwrap(profile.openbao.bundle(withID: "staging-check")), profile: profile)
        state.composerError = "stale"
        state.catalogFilter = "db"
        state.syncComposerDefaults(for: profile)
        XCTAssertEqual(state.selectedPolicies, ["db-readonly"])
        XCTAssertTrue(state.selectedHosts.isEmpty)
        XCTAssertEqual(state.composer.command, "")
        XCTAssertNil(state.composer.activeBundleID(profile: profile))
        XCTAssertNil(state.composerError)
        XCTAssertEqual(state.catalogFilter, "")
    }

    func testQuickGrantKeepsToday() async throws {
        let recorder = Recorder()
        let state = makeState(recorder: recorder)
        let profile = try XCTUnwrap(state.profile)
        // Whatever is half-built in the composer doesn't change the quick grant.
        state.composer.setLevel(.readWrite, for: try XCTUnwrap(profile.openbao.catalogEntry(named: "db-readonly")))
        await state.runQuickMacGrant()
        let request = try XCTUnwrap(recorder.requests.first)
        XCTAssertEqual(request.target, .mac)
        XCTAssertEqual(request.hours, 1)
        XCTAssertEqual(request.customPolicies, ["db-readonly"], "the default-selected entries, Read only")
        XCTAssertEqual(request.why, "menu bar grant")
        XCTAssertEqual(state.quickMacGrantLabel(for: profile), "1h Database Read-Only")
    }
}
#endif
