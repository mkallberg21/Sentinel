import CoreGraphics
import Foundation
import Vision

/// Screenshot check: a picture shared to Sentinel (a screenshot of a text, a chat or an
/// email) is read on the device with Apple's Vision framework, which runs offline, and
/// the text found is checked as a message. Nothing is sent anywhere and nothing is kept;
/// the result never quotes the text.
public enum ScreenshotText {
    /// The text in the picture, top to bottom, one line per row; nil if none was found.
    /// Language correction is off so links, codes and numbers stay as written.
    public static func read(_ image: CGImage) -> String? {
        let request = VNRecognizeTextRequest()
        request.recognitionLevel = .accurate
        request.usesLanguageCorrection = false
        let handler = VNImageRequestHandler(cgImage: image, options: [:])
        do {
            try handler.perform([request])
        } catch {
            return nil
        }
        let found = (request.results ?? []).compactMap { o -> (CGRect, String)? in
            guard let s = o.topCandidates(1).first?.string else { return nil }
            return (o.boundingBox, s)
        }
        // Vision's boxes have their origin at the bottom left: higher rows first, then left
        // to right within a row.
        let ordered = found.sorted { a, b in
            abs(a.0.midY - b.0.midY) > min(a.0.height, b.0.height) / 2 ? a.0.midY > b.0.midY : a.0.minX < b.0.minX
        }
        let text = ordered.map(\.1).joined(separator: "\n").trimmingCharacters(in: .whitespacesAndNewlines)
        return text.isEmpty ? nil : text
    }

    /// Same shape as `Sentinel.sharedTextVerdict`, plus `found_text`.
    public static func verdict(engine: SentinelEngine?, image: CGImage) -> [String: Any] {
        guard let text = read(image) else {
            return ["level": "ok", "headline": "No text found in this picture.", "why": [String](), "erased": true, "found_text": false]
        }
        var v = Sentinel.sharedTextVerdict(engine: engine, text: text)
        v["found_text"] = true
        return v
    }
}
