import UIKit
import XCTest

/// The Grants screen's composer for scoped grants, in Demo Mode: groups, an access level per entry,
/// bundles, no secrets, and a fixed SSH command. Controls are found by accessibility identifier.
/// The demo profile (BaoBuddyCore/DemoMode.swift) has a write variant `db-readwrite` for
/// `db-readonly`, a no-secrets policy, the bundle `staging-check`, and the host `staging-web`.
@MainActor
final class GrantComposerUITests: XCTestCase {
    override func setUpWithError() throws {
        continueAfterFailure = false
    }

    // MARK: - Tests

    func testRemoteGrantHasExplicitCancelAndRevokeActions() {
        let app = launchDemo()
        review(in: app)
        let approve = app.buttons["approveGrant"]
        approve.tap()
        XCTAssertTrue(approve.waitForNonExistence(timeout: 15))
        let revoke = app.buttons["Revoke Grant"]
        XCTAssertTrue(revoke.waitForExistence(timeout: 15))
        XCTAssertTrue(reveal(revoke, in: app))
        revoke.tap()
        let alert = app.alerts["Revoke Grant"]
        XCTAssertTrue(alert.waitForExistence(timeout: 5))
        XCTAssertTrue(alert.staticTexts["Revoke active grant on Demo Build Runner?"].exists)
        XCTAssertTrue(alert.buttons["Cancel"].isHittable)
        XCTAssertTrue(alert.buttons["Revoke"].isHittable)
        alert.buttons["Cancel"].tap()
        XCTAssertTrue(alert.waitForNonExistence(timeout: 5))
        XCTAssertTrue(revoke.isHittable, "Cancel must keep the grant available.")

        revoke.tap()
        XCTAssertTrue(alert.waitForExistence(timeout: 5))
        alert.buttons["Revoke"].tap()
        XCTAssertTrue(alert.waitForNonExistence(timeout: 5))
        XCTAssertTrue(revoke.waitForNonExistence(timeout: 15))
        XCTAssertTrue(app.staticTexts["No Active Grant"].waitForExistence(timeout: 5))
    }

    /// Read & write puts both the entry's policy and its write policy on the request.
    func testReadAndWriteListsBothPoliciesInTheApprovalSheet() throws {
        let app = launchDemo()
        let level = app.segmentedControls["policy-db-readonly"]
        XCTAssertTrue(reveal(level, in: app), "An entry with a write policy offers access levels.")
        XCTAssertEqual(level.value as? String, "Read", "A default-selected entry starts as Read.")
        level.buttons["Read & write"].tap()
        XCTAssertEqual(level.value as? String, "Read and write", "VoiceOver says Read and write.")

        review(in: app)
        XCTAssertTrue(app.descendants(matching: .any)["approvalPolicy-db-readonly"].waitForExistence(timeout: 5), "The read policy is listed.")
        XCTAssertTrue(app.descendants(matching: .any)["approvalPolicy-db-readwrite"].exists, "The write policy is listed too.")
        XCTAssertTrue(app.staticTexts["Elevated Grant"].exists, "A write policy makes the grant elevated.")
        cancelApproval(in: app)
    }

    /// An entry without a write policy keeps its switch and its identifier.
    func testAnEntryWithoutAWriteVariantKeepsItsSwitch() throws {
        let app = launchDemo()
        let toggle = app.switches["policy-app-read"].firstMatch
        XCTAssertTrue(reveal(toggle, in: app), "App Secrets Read is a switch.")
        XCTAssertFalse(app.segmentedControls["policy-app-read"].exists)
    }

    /// A bundle fills the composer: policies, host, command; the approval sheet names it.
    func testChoosingABundleFillsTheComposer() throws {
        let app = launchDemo()
        let bundle = app.buttons["bundle-staging-check"]
        XCTAssertTrue(reveal(bundle, in: app), "The demo bundle is offered at the top.")
        XCTAssertTrue(bundle.label.contains("Staging check"))
        bundle.tap()
        XCTAssertTrue(bundle.isSelected, "The bundle shows as chosen.")

        // Its scope, now in the composer: app settings on, the database off, the host and its command.
        let database = app.segmentedControls["policy-db-readonly"]
        XCTAssertTrue(reveal(database, in: app))
        XCTAssertEqual(database.value as? String, "Off", "The bundle replaced the default selection.")
        let appRead = app.switches["policy-app-read"].firstMatch
        XCTAssertTrue(reveal(appRead, in: app))
        XCTAssertEqual(appRead.value as? String, "1")
        let command = app.textFields["sshCommand"]
        XCTAssertTrue(reveal(command, in: app), "The command field shows with the host selected.")
        XCTAssertEqual(command.value as? String, "uptime")
        XCTAssertTrue(app.staticTexts["sshAccessCommand"].exists, "The composer says it is one command, not a shell.")

        review(in: app)
        XCTAssertTrue(app.descendants(matching: .any)["approvalBundle"].waitForExistence(timeout: 5), "The sheet names the bundle.")
        XCTAssertTrue(app.descendants(matching: .any)["approvalPolicy-app-read"].exists)
        XCTAssertTrue(commandText(in: app).contains("uptime"))
        cancelApproval(in: app)
    }

    /// Typing a command with a host selected shows the exact command in the approval sheet.
    func testACommandTypedWithAHostIsShownInTheApprovalSheet() throws {
        let app = launchDemo()
        let host = app.buttons.matching(NSPredicate(format: "label CONTAINS 'staging-web'")).firstMatch
        XCTAssertTrue(reveal(host, in: app), "The SSH host can be reached.")
        XCTAssertFalse(app.textFields["sshCommand"].exists, "No command field before a host is chosen.")
        host.tap()
        XCTAssertTrue(app.staticTexts["sshAccessShell"].waitForExistence(timeout: 3), "Without a command the composer says Shell.")

        let command = app.textFields["sshCommand"]
        XCTAssertTrue(reveal(command, in: app), "The command field shows once a host is chosen.")
        command.tap()
        command.typeText("systemctl status nginx\n")
        XCTAssertTrue(app.staticTexts["sshAccessCommand"].waitForExistence(timeout: 3), "The composer now says one command.")

        review(in: app)
        let shown = commandText(in: app)
        XCTAssertEqual(shown, "systemctl status nginx", "The sheet shows exactly the command that was typed.")
        XCTAssertFalse(app.staticTexts["approvalSSHShell"].exists)
        cancelApproval(in: app)
    }

    /// A command the core refuses is explained beside the field, and review stays off.
    func testAnInvalidCommandIsExplainedAndBlocksReview() throws {
        let app = launchDemo()
        let host = app.buttons.matching(NSPredicate(format: "label CONTAINS 'staging-web'")).firstMatch
        XCTAssertTrue(reveal(host, in: app))
        host.tap()
        let command = app.textFields["sshCommand"]
        XCTAssertTrue(reveal(command, in: app))
        command.tap()
        command.typeText("echo why=1\n")
        let error = app.staticTexts["sshCommandError"]
        XCTAssertTrue(error.waitForExistence(timeout: 3), "The core's message shows beside the field.")
        XCTAssertTrue(error.label.contains("WHY="))
        XCTAssertFalse(app.buttons["reviewAndApprove"].isEnabled, "An invalid command can't be reviewed.")
    }

    /// With nothing selected Review is off; the no-secrets policy needs SSH or an extension.
    func testNoSecretsNeedsSSHOrACredentialAndIsSaidPlainly() throws {
        let app = launchDemo()
        let level = app.segmentedControls["policy-db-readonly"]
        XCTAssertTrue(reveal(level, in: app))
        level.buttons["Off"].tap()
        let review = app.buttons["reviewAndApprove"]
        XCTAssertFalse(review.isEnabled, "Nothing selected, nothing to review.")

        let host = app.buttons.matching(NSPredicate(format: "label CONTAINS 'staging-web'")).firstMatch
        XCTAssertTrue(reveal(host, in: app))
        host.tap()
        XCTAssertTrue(review.isEnabled, "SSH alone is enough when the profile has a no-secrets policy.")
        let note = app.descendants(matching: .any).matching(identifier: "scopeNoSecrets").firstMatch
        XCTAssertTrue(reveal(note, in: app), "The composer says No secrets.")
        XCTAssertTrue(note.label.hasPrefix("No secrets"))
        review.tap()
        XCTAssertTrue(app.buttons["approveGrant"].waitForExistence(timeout: 5))
        XCTAssertTrue(app.descendants(matching: .any)["approvalPolicy-demo-no-secrets"].exists, "Exactly the no-secrets policy is listed.")
        XCTAssertFalse(app.descendants(matching: .any)["approvalPolicy-db-readonly"].exists)
        cancelApproval(in: app)
    }

    /// Switching the demo to a direct token drops what only a remote host can do.
    func testSwitchingToADirectTokenDropsSSHAndTheCommand() throws {
        let app = launchDemo()
        let bundle = app.buttons["bundle-staging-check"]
        XCTAssertTrue(reveal(bundle, in: app))
        bundle.tap()
        XCTAssertTrue(reveal(app.textFields["sshCommand"], in: app))

        scrollToTop(in: app)
        let delivery = app.segmentedControls["demoDeliveryPicker"]
        XCTAssertTrue(reveal(delivery, in: app))
        delivery.buttons["Direct Token"].tap()
        XCTAssertFalse(app.textFields["sshCommand"].exists, "A local grant has no SSH command.")
        XCTAssertFalse(app.buttons["bundle-staging-check"].exists, "A bundle that needs a remote host is hidden for a direct token.")
        delivery.buttons["Remote Host"].tap()
        scrollToTop(in: app)
        XCTAssertTrue(reveal(app.buttons["bundle-staging-check"], in: app), "It comes back with the remote host.")
        XCTAssertFalse(app.textFields["sshCommand"].exists, "…but its scope does not: the target switch reset it.")
    }

    // MARK: - Driving the app

    private func launchDemo() -> XCUIApplication {
        let app = XCUIApplication()
        app.launchArguments = ["-BaoBuddyDemo", "-BaoBuddyDemoSampleReason", "-AppleLanguages", "(en)", "-AppleLocale", "en_US"]
        XCUIDevice.shared.orientation = .portrait
        XCUIDevice.shared.appearance = .light
        app.launch()
        if !app.staticTexts["Demo OpenBao"].waitForExistence(timeout: 15) {
            // The first launch after installing can come up without its launch arguments.
            app.terminate()
            app.launch()
        }
        XCTAssertTrue(app.staticTexts["Demo OpenBao"].waitForExistence(timeout: 15), "Grants opens in Demo Mode.")
        return app
    }

    private func review(in app: XCUIApplication) {
        let review = app.buttons["reviewAndApprove"]
        XCTAssertTrue(review.waitForExistence(timeout: 5))
        XCTAssertTrue(review.isEnabled, "Review & Approve is on.")
        review.tap()
        XCTAssertTrue(app.buttons["approveGrant"].waitForExistence(timeout: 10), "The approval sheet opens.")
    }

    private func cancelApproval(in app: XCUIApplication) {
        let cancel = app.navigationBars.buttons["Cancel"]
        if cancel.waitForExistence(timeout: 3) { cancel.tap() }
    }

    /// The command block in the approval sheet (scrolled to if need be).
    private func commandText(in app: XCUIApplication) -> String {
        let block = app.staticTexts["approvalCommand"]
        if !block.exists { _ = revealInSheet(block, in: app) }
        return block.label
    }

    private func revealInSheet(_ element: XCUIElement, in app: XCUIApplication) -> Bool {
        let details = app.collectionViews["approvalDetails"]
        for _ in 0..<10 where !element.exists {
            details.swipeUp()
        }
        return element.exists
    }

    // MARK: - Scrolling

    private func scroller(in app: XCUIApplication) -> XCUIElement {
        let lists = app.collectionViews.allElementsBoundByIndex.filter { $0.exists && $0.isHittable }
        return lists.max { $0.frame.width * $0.frame.height < $1.frame.width * $1.frame.height } ?? app.collectionViews.firstMatch
    }

    /// Drags along the list's leading margin, above the pinned Review button.
    private func scroll(in app: XCUIApplication, down: Bool) {
        let list = scroller(in: app)
        let review = app.buttons["reviewAndApprove"]
        let bottom = review.exists ? review.frame.minY - 12 : list.frame.maxY - 40
        let top = list.frame.minY + 120
        let x = list.frame.minX + list.frame.width * 0.04
        let near = CGVector(dx: x, dy: top + (bottom - top) * 0.2)
        let far = CGVector(dx: x, dy: top + (bottom - top) * 0.85)
        let origin = app.coordinate(withNormalizedOffset: .zero)
        let (from, to) = down ? (far, near) : (near, far)
        origin.withOffset(from).press(forDuration: 0.05, thenDragTo: origin.withOffset(to), withVelocity: .slow, thenHoldForDuration: 0.2)
    }

    private func scrollToTop(in app: XCUIApplication) {
        for _ in 0..<8 { scroll(in: app, down: false) }
    }

    private func isRevealed(_ element: XCUIElement, in app: XCUIApplication) -> Bool {
        guard element.exists, element.isHittable else { return false }
        let window = app.windows.firstMatch.frame
        var bottom = window.maxY - 24
        let review = app.buttons["reviewAndApprove"]
        if review.exists, review.frame.minY > window.midY { bottom = min(bottom, review.frame.minY - 4) }
        let keyboard = app.keyboards.firstMatch
        if keyboard.exists, keyboard.frame.height > 0 { bottom = min(bottom, keyboard.frame.minY) }
        return element.frame.minY >= window.minY + 100 && element.frame.maxY <= bottom
    }

    @discardableResult
    private func reveal(_ element: XCUIElement, in app: XCUIApplication) -> Bool {
        for _ in 0..<40 {
            if isRevealed(element, in: app) { return true }
            let isAbove = element.exists && element.frame.maxY < scroller(in: app).frame.midY
            scroll(in: app, down: !isAbove)
        }
        return isRevealed(element, in: app)
    }
}
