import CoreGraphics
import CoreText
import Foundation
@testable import SentinelKit
import XCTest

/// Screenshot check: text drawn into a picture the size of a phone screenshot row is read
/// back on the device and checked; the verdict never quotes it.
final class ScreenshotTextTests: XCTestCase {
    /// White picture, black 44 pt text, one line per row, like a message bubble.
    private func picture(_ lines: [String]) -> CGImage {
        let w = 1170, row = 110, h = row * lines.count + 120
        let ctx = CGContext(data: nil, width: w, height: h, bitsPerComponent: 8, bytesPerRow: 0,
                            space: CGColorSpaceCreateDeviceRGB(),
                            bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue)!
        ctx.setFillColor(CGColor(red: 1, green: 1, blue: 1, alpha: 1))
        ctx.fill(CGRect(x: 0, y: 0, width: w, height: h))
        let font = CTFontCreateWithName("Helvetica" as CFString, 44, nil)
        for (i, line) in lines.enumerated() {
            let s = NSAttributedString(string: line, attributes: [
                NSAttributedString.Key(kCTFontAttributeName as String): font,
                NSAttributedString.Key(kCTForegroundColorAttributeName as String): CGColor(red: 0, green: 0, blue: 0, alpha: 1),
            ])
            ctx.textPosition = CGPoint(x: 48, y: h - 100 - i * row)
            CTLineDraw(CTLineCreateWithAttributedString(s), ctx)
        }
        return ctx.makeImage()!
    }

    func testTextInAScreenshotIsReadAndChecked() throws {
        let e = try SentinelEngine.sample(modeName: "balanced", now: Sentinel.now())
        let shot = picture(["Harbor Financial: unusual", "activity, call 555-0100"])
        let read = try XCTUnwrap(ScreenshotText.read(shot))
        XCTAssertTrue(read.contains("Harbor Financial"), read)
        XCTAssertTrue(read.contains("555-0100"), read)
        let v = ScreenshotText.verdict(engine: e, image: shot)
        XCTAssertEqual(v["found_text"] as? Bool, true)
        XCTAssertEqual(v["level"] as? String, "danger")
        XCTAssertEqual(v["institution"] as? String, "Harbor Financial")
        XCTAssertEqual(v["erased"] as? Bool, true)
        let shown = ([v["headline"] as? String ?? ""] + (v["why"] as? [String] ?? [])).joined(separator: " ")
        XCTAssertFalse(shown.contains("unusual") || shown.contains("555-0100"), shown)
        print("SENTINEL screenshot check: read \(read.split(separator: "\n").count) lines, level \(v["level"] ?? "")")
    }

    func testAFriendlyScreenshotAndABlankOne() throws {
        let e = try SentinelEngine.sample(modeName: "balanced", now: Sentinel.now())
        XCTAssertEqual(ScreenshotText.verdict(engine: e, image: picture(["Running late, see you at 6"]))["level"] as? String, "ok")
        let blank = ScreenshotText.verdict(engine: e, image: picture([]))
        XCTAssertEqual(blank["found_text"] as? Bool, false)
        XCTAssertEqual(blank["level"] as? String, "ok")
    }
}
