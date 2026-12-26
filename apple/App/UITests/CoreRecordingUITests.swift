import XCTest

/// Milestone 1 sign-off item 6 on iOS: the shared core called from the iOS app. Drives the
/// app in the iPhone Simulator while CI records the screen (`xcrun simctl io recordVideo`):
/// the same scam-library text used for the Android and desktop recordings
/// (scam-sms-imp-01) is blocked with the institution's real number, then the worked example
/// runs on the device. Every step is printed as a SENTINEL line for the transcript.
final class CoreRecordingUITests: XCTestCase {
    private let scamText = "Harbor Financial: unusual activity on your account. Call 555-0100 now to secure it."

    private func find(_ app: XCUIApplication, _ id: String) -> XCUIElement {
        let el = app.descendants(matching: .any)[id]
        var swipes = 0
        while !(el.exists && el.isHittable) && swipes < 12 {
            app.swipeUp()
            swipes += 1
        }
        XCTAssertTrue(el.waitForExistence(timeout: 5), "\(id) not on screen")
        return el
    }

    private func say(_ s: String) {
        print("SENTINEL core-recording \(ISO8601DateFormatter().string(from: Date())) \(s)")
    }

    private func pause(_ seconds: Double) {
        // keeps each step on screen long enough to read in the recording
        RunLoop.current.run(until: Date().addingTimeInterval(seconds))
    }

    func testSharedCoreBlocksTheLibraryScamTextAndPassesTheWorkedExample() throws {
        continueAfterFailure = false
        let app = XCUIApplication()
        app.launch()
        XCTAssertTrue(app.wait(for: .runningForeground, timeout: 20))
        say("first screen shown")
        pause(2)

        let field = find(app, "check-input")
        field.tap()
        field.typeText(scamText)
        say("typed: \(scamText)")
        pause(1)
        find(app, "check-button").tap()

        let result = app.descendants(matching: .any)["check-result"]
        XCTAssertTrue(result.waitForExistence(timeout: 15), "no check result")
        let headline = result.label
        say("after Check: \(headline)")
        XCTAssertTrue(headline.hasPrefix("Blocked: this is not Harbor Financial"), headline)
        XCTAssertTrue(headline.contains("+1 800 555 0142"), "the institution's real number: \(headline)")
        add(XCTAttachment(screenshot: app.screenshot()))
        pause(3)

        find(app, "demo-button").tap()
        let demo = app.descendants(matching: .any)["demo-result"]
        XCTAssertTrue(demo.waitForExistence(timeout: 60), "worked example did not finish")
        let line = demo.label
        say("worked example: \(line)")
        let n = line.split(separator: " ").compactMap { Int($0) }
        XCTAssertEqual(n.count, 2, line)
        XCTAssertEqual(n.first, n.last, "every worked-example check passes: \(line)")
        XCTAssertTrue(line.hasSuffix("checks passed on this device"), line)
        add(XCTAttachment(screenshot: app.screenshot()))
        pause(3)
    }
}
