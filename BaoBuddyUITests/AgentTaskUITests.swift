import XCTest

final class AgentTaskUITests: XCTestCase {
    @MainActor
    func testAgencyReadAndWriteShowWorkspaceScopeAndCloseLocally() {
        continueAfterFailure = false
        for write in [false, true] {
            let app = XCUIApplication()
            app.launchArguments = ["-BaoBuddyEmptyOnboarding", "-BaoBuddyAgencyReview", "-AppleLanguages", "(en)", "-AppleLocale", "en_US"]
            if write { app.launchArguments.append("-BaoBuddyAgencyWrite") }
            app.launch()
            let close = app.buttons["Close"].firstMatch
            XCTAssertTrue(close.waitForExistence(timeout: 8))
            for label in [
                "Agency request", "Agency", write ? "2 hours" : "1 hour", write ? "Read and write" : "Read only",
                "lab-ops", "All workloads in this workspace can use this access.",
                "Check health", "gr-0123456789abcdef01234567"
            ] {
                XCTAssertTrue(app.staticTexts.matching(NSPredicate(format: "label == %@", label)).firstMatch.exists, label)
            }
            XCTAssertTrue(app.buttons["approveGrant"].exists)
            close.tap()
            XCTAssertTrue(close.waitForNonExistence(timeout: 5))
            app.terminate()
        }
    }

    @MainActor
    func testAgencyReviewDisplaysTheSitesSavedPolicyNames() {
        continueAfterFailure = false
        let app = XCUIApplication()
        app.launchArguments = ["-BaoBuddyEmptyOnboarding", "-BaoBuddyAgencyReview", "-BaoBuddyAgencyWrite",
                               "-BaoBuddyAgencySite", "-AppleLanguages", "(en)", "-AppleLocale", "en_US"]
        app.launch()
        let close = app.buttons["Close"].firstMatch
        XCTAssertTrue(close.waitForExistence(timeout: 8))
        XCTAssertTrue(app.staticTexts["Agency-staging"].firstMatch.exists)
        let policies = app.descendants(matching: .any)["agencyPolicies"].firstMatch
        if !policies.exists { app.swipeUp() }
        XCTAssertTrue(policies.waitForExistence(timeout: 5))
        XCTAssertTrue(policies.label.contains("stage-read, stage-write"), policies.label)
        XCTAssertFalse(policies.label.contains("lab-"))
        close.tap()
        XCTAssertTrue(close.waitForNonExistence(timeout: 5))
    }

    @MainActor
    func testAgencyOfflineApprovalEndDenialAndExitFromWelcome() {
        continueAfterFailure = false
        let app = XCUIApplication()
        app.launchArguments = ["-BaoBuddyEmptyOnboarding", "-AppleLanguages", "(en)", "-AppleLocale", "en_US"]
        app.launch()
        func tap(_ identifier: String) {
            let button = app.buttons[identifier].firstMatch
            XCTAssertTrue(button.waitForExistence(timeout: 8), identifier)
            button.tap()
        }
        func verify(_ label: String) {
            let item = app.staticTexts.matching(NSPredicate(format: "label == %@", label)).firstMatch
            XCTAssertTrue(item.waitForExistence(timeout: 5), label)
        }
        tap("Try Demo")
        tap("tryAgencyRequest")
        tap("agencySampleRead")
        verify("demo-staging")
        verify("Check staging backup health")
        verify("Read only")
        XCTAssertFalse(app.buttons["approveGrant"].exists)
        tap("agencySampleClose")
        tap("agencySampleRead")
        tap("agencySampleApprove")
        tap("agencySampleEnd")
        verify("Access ended")
        tap("agencySampleReset")
        tap("agencySampleWrite")
        verify("Read and write")
        verify("Update a staging backup schedule")
        verify("gr-123456789abcdef012345678")
        XCTAssertFalse(app.buttons["approveGrant"].exists)
        tap("agencySampleDeny")
        verify("Request denied")
        XCTAssertFalse(app.buttons["agencySampleEnd"].exists)
        tap("exitRequestsDemo")
        XCTAssertTrue(app.buttons["agencyOpenSettings"].firstMatch.waitForExistence(timeout: 5))
        XCTAssertFalse(app.buttons["agencySampleReset"].exists)
        tap("agencyOpenSettings")
        XCTAssertTrue(app.buttons["addServerMenu"].firstMatch.waitForExistence(timeout: 5))
    }

    @MainActor
    func testPracticeApprovalEndAndDenial() {
        continueAfterFailure = false
        let app = XCUIApplication()
        app.launchArguments = ["-BaoBuddyEmptyOnboarding", "-AppleLanguages", "(en)", "-AppleLocale", "en_US"]
        app.launch()
        func tap(_ identifier: String) {
            let button = app.buttons[identifier].firstMatch
            XCTAssertTrue(button.waitForExistence(timeout: 8), identifier)
            button.tap()
        }
        tap("Requests")
        tap("Set up a server")
        XCTAssertTrue(app.staticTexts["Connect OpenBao or Vault"].firstMatch.waitForExistence(timeout: 5))
        tap("Cancel")
        tap("sampleRequest")
        tap("reviewSampleRequest")
        XCTAssertTrue(app.staticTexts["staging-read"].firstMatch.waitForExistence(timeout: 5))
        tap("approveTask")
        tap("endSampleAccess")
        XCTAssertTrue(app.staticTexts["Access ended"].firstMatch.waitForExistence(timeout: 5))
        tap("Try again")
        tap("reviewSampleRequest")
        tap("denyTask")
        XCTAssertTrue(app.staticTexts["Request denied"].firstMatch.waitForExistence(timeout: 5))
        XCTAssertFalse(app.buttons["endSampleAccess"].exists)
        tap("Done")
        XCTAssertTrue(app.buttons["sampleRequest"].firstMatch.waitForExistence(timeout: 5))
    }
}
