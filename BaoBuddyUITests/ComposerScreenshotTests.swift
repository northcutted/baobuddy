import UIKit
import XCTest

/// Captures the scoped-grant composer for review, as attachments of the test run. It is skipped
/// unless `TEST_RUNNER_BAOBUDDY_COMPOSER_SHOTS=1` is in xcodebuild's environment, so it is not part of
/// a normal `make test-ios`. Demo Mode only: no real server name or address appears.
@MainActor
final class ComposerScreenshotTests: XCTestCase {
    override func setUpWithError() throws {
        continueAfterFailure = false
        try XCTSkipUnless(ProcessInfo.processInfo.environment["BAOBUDDY_COMPOSER_SHOTS"] == "1", "Set TEST_RUNNER_BAOBUDDY_COMPOSER_SHOTS=1 to capture.")
    }

    func testComposerAtDefaultTextSize() throws {
        try capture(largestText: false)
    }

    func testComposerAtLargestTextSize() throws {
        try capture(largestText: true)
    }

    private func capture(largestText: Bool) throws {
        let suffix = largestText ? "largest" : "default"
        let app = XCUIApplication()
        app.launchArguments = ["-BaoBuddyDemo", "-BaoBuddyDemoSampleReason", "-AppleLanguages", "(en)", "-AppleLocale", "en_US"]
        if largestText {
            app.launchArguments += ["-UIPreferredContentSizeCategoryName", UIContentSizeCategory.accessibilityExtraExtraExtraLarge.rawValue]
        }
        XCUIDevice.shared.orientation = .portrait
        XCUIDevice.shared.appearance = .light
        app.launch()
        if !app.staticTexts["Demo OpenBao"].waitForExistence(timeout: 15) {
            app.terminate()
            app.launch()
        }
        XCTAssertTrue(app.staticTexts["Demo OpenBao"].waitForExistence(timeout: 15))

        // 1: groups, and an entry set to Read & write.
        let level = largestText ? app.buttons["policy-db-readonly"] : app.segmentedControls["policy-db-readonly"]
        XCTAssertTrue(reveal(level, in: app), "The database entry can be reached.")
        if largestText {
            level.tap()
            app.buttons["Read & write"].firstMatch.tap()
        } else {
            level.buttons["Read & write"].tap()
        }
        shot("1-composer-groups-read-write-\(suffix)", app)

        // 2: a host and a command.
        let host = app.buttons.matching(NSPredicate(format: "label CONTAINS 'staging-web'")).firstMatch
        XCTAssertTrue(reveal(host, in: app))
        host.tap()
        let command = app.textFields["sshCommand"]
        XCTAssertTrue(reveal(command, in: app))
        command.tap()
        command.typeText("systemctl status nginx\n")
        scrollTo(host, in: app)
        shot("2-composer-host-and-command-\(suffix)", app)

        // 3: the approval sheet for that request.
        let review = app.buttons["reviewAndApprove"]
        XCTAssertTrue(review.isEnabled)
        review.tap()
        XCTAssertTrue(app.buttons["approveGrant"].waitForExistence(timeout: 10))
        let block = app.staticTexts["approvalCommand"]
        let details = app.collectionViews["approvalDetails"]
        for _ in 0..<8 where !(block.exists && block.isHittable) { details.swipeUp() }
        shot("3-approval-sheet-command-\(suffix)", app)
    }

    private func shot(_ name: String, _ app: XCUIApplication) {
        Thread.sleep(forTimeInterval: 1)
        let attachment = XCTAttachment(screenshot: app.screenshot())
        attachment.name = name
        attachment.lifetime = .keepAlways
        add(attachment)
    }

    // MARK: Scrolling

    private func scroller(in app: XCUIApplication) -> XCUIElement {
        let lists = app.collectionViews.allElementsBoundByIndex.filter { $0.exists && $0.isHittable }
        return lists.max { $0.frame.width * $0.frame.height < $1.frame.width * $1.frame.height } ?? app.collectionViews.firstMatch
    }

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

    /// Scrolls a little so `element` sits near the top of the list, with what follows it in view.
    private func scrollTo(_ element: XCUIElement, in app: XCUIApplication) {
        for _ in 0..<3 where element.exists && element.frame.minY > app.windows.firstMatch.frame.height * 0.3 {
            scroll(in: app, down: true)
        }
    }
}
