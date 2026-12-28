import XCTest

/// Drives the example app, the system browser and the Keychain against the
/// real synthetic issuer on port 8081. The issuer signs east-alice in
/// without asking, so no step needs a credential.
@MainActor
final class FlowTests: XCTestCase {
    private let app = XCUIApplication()

    override func setUp() async throws {
        continueAfterFailure = false
        // Start without a session, whatever an earlier run left behind.
        launch()
        let signOut = app.buttons["authika.sign-out"]
        if signOut.waitForExistence(timeout: 5) { signOut.tap() }
        XCTAssertTrue(app.buttons["authika.sign-in"].waitForExistence(timeout: 10))
    }

    private func launch(port: Int = 8081) {
        app.terminate()
        app.launchEnvironment["AUTHIKA_PORT"] = String(port)
        app.launch()
    }

    private func signIn() {
        app.buttons["authika.sign-in"].tap()
        XCTAssertTrue(app.staticTexts["subject"].waitForExistence(timeout: 30))
        XCTAssertEqual(app.staticTexts["subject"].label, "east-alice")
    }

    func testSignInCallbackRefreshAndSignOut() {
        signIn()
        // A launch has only the stored refresh token, so it must rotate it.
        for _ in 0..<2 {
            launch()
            XCTAssertTrue(app.staticTexts["subject"].waitForExistence(timeout: 15))
        }
        XCUIDevice.shared.press(.home)
        app.activate()
        XCTAssertTrue(app.staticTexts["subject"].waitForExistence(timeout: 15))

        app.buttons["authika.sign-out"].tap()
        XCTAssertTrue(app.buttons["authika.sign-in"].waitForExistence(timeout: 10))
        XCTAssertFalse(app.descendants(matching: .any)["authika.problem"].exists)
        launch()
        XCTAssertTrue(app.buttons["authika.sign-in"].waitForExistence(timeout: 10))
    }

    func testCancelledSignInCanBeRepeated() {
        // Port 9 has no issuer, so the browser stays open until it is closed.
        launch(port: 9)
        app.buttons["authika.sign-in"].tap()
        let close = app.buttons.matching(NSPredicate(format: "label IN {'Cancel', 'Close', 'Done'}"))
            .matching(NSPredicate(format: "identifier != 'authika.cancel'")).firstMatch
        XCTAssertTrue(close.waitForExistence(timeout: 20))
        close.tap()
        XCTAssertTrue(app.buttons["authika.sign-in"].waitForExistence(timeout: 10))
        XCTAssertFalse(app.descendants(matching: .any)["authika.problem"].exists)
        launch()
        signIn()
    }

    func testSignInScreenPassesTheAccessibilityAudit() throws {
        var issues: [String] = []
        try app.performAccessibilityAudit { issue in
            issues.append("\(issue.compactDescription) [\(issue.element?.debugDescription.prefix(200) ?? "no element")]")
            return true
        }
        XCTAssertEqual(issues, [])
    }
}
