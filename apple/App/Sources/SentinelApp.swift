import SentinelKit
import SwiftUI

@main
struct SentinelApp: App {
    @StateObject private var model = Model()
    var body: some Scene {
        WindowGroup {
            ContentView(model: model)
                .onOpenURL { url in model.enroll(url.absoluteString) }
        }
    }
}

final class Model: ObservableObject {
    let engine: SentinelEngine? = try? SentinelEngine.sample(modeName: "balanced", now: Sentinel.now())
    @Published var result: String = ""
    @Published var demo: String = ""
    @Published var enrolled: [String] = []
    @Published var notice: String = ""

    var status: String {
        guard let d = erasureStatus().data(using: .utf8),
              let o = try? JSONSerialization.jsonObject(with: d) as? [String: Any],
              let lock = o["lock"] as? [String: Any] else { return "unknown" }
        let locked = (lock["locked_in_ram"] as? Bool) == true
        return locked ? "Protected memory: locked in RAM (\(o["arch"] ?? ""))" : "Protected memory: not locked (\(lock["detail"] ?? ""))"
    }

    func check(_ text: String) {
        guard let e = engine else { result = "Engine unavailable"; return }
        do {
            let link = !text.contains(" ") && (text.hasPrefix("http") || text.hasPrefix("www."))
            let out = link
                ? try e.checkAction(actionJson: Sentinel.action(kind: "open-link", target: text), now: Sentinel.now())
                : try e.receive(itemJson: Sentinel.message(channel: "sms", from: "", body: text), now: Sentinel.now())
            let v = try Sentinel.Verdict(json: out)
            result = Sentinel.headline(v)
        } catch {
            result = "Could not check: \(error)"
        }
    }

    func runDemo() {
        guard let d = demoChecks().data(using: .utf8),
              let a = try? JSONSerialization.jsonObject(with: d) as? [[String: Any]] else { return }
        let failed = a.filter { ($0["pass"] as? Bool) != true }
        demo = "\(a.count - failed.count) of \(a.count) checks passed on this device"
    }

    func enroll(_ uri: String) {
        guard let e = engine else { return }
        if let id = try? e.enrollFromUri(uri: uri) {
            if !enrolled.contains(id) { enrolled.append(id) }
            notice = "Enrolled with \(id)"
        } else {
            notice = "That enrollment link was not accepted"
        }
    }
}

struct ContentView: View {
    @ObservedObject var model: Model
    @State private var text = ""

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    Text("Checks calls, texts and links against the institutions they claim to be. Everything is checked on this phone and erased from memory before you are alerted.")
                    Text(model.status).font(.footnote)
                    Text("Enrolled with: \(model.enrolled.isEmpty ? "none" : model.enrolled.joined(separator: ", "))").font(.footnote)
                    if !model.notice.isEmpty { Text(model.notice).font(.footnote) }
                }
                Section("Turn on protection") {
                    Text("Texts: Settings > Apps > Messages > Unknown and Spam > Sentinel Filter")
                    Text("Calls: Settings > Apps > Phone > Call Blocking and Identification > Sentinel Caller ID")
                    Text("Links in Safari: Settings > Apps > Safari > Extensions > Sentinel Link Guard, allow on all websites")
                }
                Section("Check a message or link") {
                    TextField("Paste it here", text: $text, axis: .vertical).lineLimit(3...6)
                    Button("Check") { let t = text; text = ""; model.check(t) }.disabled(text.isEmpty)
                    if !model.result.isEmpty { Text(model.result).bold() }
                }
                Section {
                    Button("Run the worked example") { model.runDemo() }
                    if !model.demo.isEmpty { Text(model.demo) }
                }
                Section { Text("Sample registry (fictional institutions)").font(.footnote) }
            }
            .navigationTitle("Sentinel")
        }
    }
}
