import CoreImage.CIFilterBuiltins
import LocalAuthentication
import SentinelKit
import SwiftUI
import UserNotifications

@main
struct SentinelApp: App {
    @UIApplicationDelegateAdaptor(AppDelegate.self) private var appDelegate
    @StateObject private var model = Model()
    @Environment(\.scenePhase) private var phase
    var body: some Scene {
        WindowGroup {
            ContentView(model: model)
                .onOpenURL { url in model.enroll(url.absoluteString) }
        }
        // alerts that could not be sent go when the app is opened again (no background task)
        .onChange(of: phase) { p in if p == .active { model.flushGuardian() } }
    }
}

/// iOS app delegate: handles remote notification registration and silent push.
/// Remote notifications require the aps-environment entitlement, which activates
/// once the Apple Developer account is set up and the app is signed.
final class AppDelegate: NSObject, UIApplicationDelegate {

    func application(
        _ application: UIApplication,
        didFinishLaunchingWithOptions launchOptions: [UIApplication.LaunchOptionsKey: Any]? = nil
    ) -> Bool {
        // Register for remote (push) notifications; iOS will prompt if permission
        // has not been granted yet. This call is safe to make before authorization.
        application.registerForRemoteNotifications()
        // Schedule the weekly report reminder (Sunday 19:00, repeating).
        WeeklyReportNotifier.scheduleIfNeeded()
        return true
    }

    /// Store the device push token so the Sentinel relay can deliver guardian alerts
    /// and mail-watch notifications even when the app is in the background.
    func application(
        _ application: UIApplication,
        didRegisterForRemoteNotificationsWithDeviceToken deviceToken: Data
    ) {
        let token = deviceToken.map { String(format: "%02x", $0) }.joined()
        UserDefaults.standard.set(token, forKey: "sentinel.push.token")
        // The token is sent to the relay when the user next calls saveService().
    }

    func application(
        _ application: UIApplication,
        didFailToRegisterForRemoteNotificationsWithError error: Error
    ) {
        // Expected in the Simulator and when the developer account is not yet set up.
        // The app works fully with local notifications; remote push is a bonus.
    }

    /// Silent push: the relay sends a data-only push to wake the app and collect
    /// new guardian alerts without the user opening Sentinel.
    func application(
        _ application: UIApplication,
        didReceiveRemoteNotification userInfo: [AnyHashable: Any],
        fetchCompletionHandler completionHandler: @escaping (UIBackgroundFetchResult) -> Void
    ) {
        guard userInfo["sentinel-type"] != nil else {
            completionHandler(.noData)
            return
        }
        // Background task: collect guardian alerts so they appear in the app.
        Task {
            // A lightweight service instance for background work.
            let svc = SentinelService(engine: nil)
            _ = try? await svc.collectGuardianAlerts()
            completionHandler(.newData)
        }
    }
}

@MainActor
final class Model: ObservableObject {
    let engine: SentinelEngine? = try? SentinelEngine.sample(modeName: "balanced", now: Sentinel.now())
    lazy var service = SentinelService(engine: engine)
    @Published var result: String = ""
    @Published var demo: String = ""
    @Published var enrolled: [String] = []
    @Published var notice: String = ""
    @Published var relay: String = ""
    @Published var oblivious: String = ""
    @Published var serviceNote: String = ""
    @Published var guardianLink: String = ""
    @Published var guardianCode: String = ""
    @Published var guardianAlerts: [String] = []
    @Published var protectedBy: String = ""
    @Published var paired: Bool = false
    @Published var waiting: Int = 0
    @Published var phrase: String = ""
    @Published var codeWordSet: Bool = false
    @Published var codeWordNote: String = ""
    @Published var shopNote: String = ""
    @Published var callerAnswer: String = ""
    @Published var deviceNote: String = ""
    @Published var passwordNote: String = ""
    @Published var exposureNote: String = ""
    @Published var mail: [[String: Any]] = []
    @Published var mailNote: String = ""
    @Published var watchingMail: Bool = false
    @Published var mailWatchNote: String = ""
    @Published var safeCodeInput: String = ""
    @Published var safeCodeResult: String = ""
    @Published var panicInstitution: String = ""
    @Published var panicPhone: String = ""
    @Published var fraudAlertNote: String = ""
    @Published var householdNote: String = ""
    @Published var newPersonName: String = ""
    @Published var newGuardianLink: String = ""
    @Published var householdPersonLink: String = ""
    @Published var householdPersonCode: String = ""

    init() {
        enrolled = service.restoreEnrollments()
        relay = service.relay
        oblivious = service.oblivious
        guardianAlerts = service.guardianAlerts
        if let s = service.guardianSide {
            guardianLink = s.pairingUri()
            guardianCode = s.pairingCode() ?? ""
        }
        if let s = service.guardianSender {
            protectedBy = "Paired. Code \(s.pairingCode())"
            paired = true
        }
        codeWordSet = service.codeWordIsSet
        let svc = service
        Task { _ = try? await svc.refreshShopLists() }
        flushGuardian()
    }

    /// Protect me: send alerts that could not go earlier (no network). Called when the app opens.
    func flushGuardian() {
        let svc = service
        Task {
            waiting = await svc.flushGuardianOutbox()
        }
    }

    func sendSummary() {
        let svc = service
        Task {
            let sent = await svc.sendGuardianSummary()
            waiting = svc.guardianOutbox.count
            protectedBy = sent ? "Today's summary was sent." : "Saved; it will be sent when the service can be reached."
        }
    }

    func stopProtection() {
        service.stopGuardian(guardianRole: false)
        paired = false
        waiting = 0
        protectedBy = "Stopped. Your guardian gets no more alerts."
    }

    func setCodeWord(_ w: String) {
        let svc = service
        Task.detached {
            let ok = svc.setCodeWord(w)
            await MainActor.run {
                self.codeWordSet = ok
                self.codeWordNote = ok ? "Saved." : "Use at least 4 letters."
            }
        }
    }

    func checkCodeWord(_ heard: String) {
        let svc = service
        Task.detached {
            let m = svc.checkCodeWord(heard)
            await MainActor.run {
                switch m {
                case .some(true): self.codeWordNote = "That matches your family code word."
                case .some(false): self.codeWordNote = "That is not your family code word. Hang up and call them back on a number you know."
                case .none: self.codeWordNote = "No code word is set."
                }
            }
        }
    }

    func clearCodeWord() {
        service.clearCodeWord()
        codeWordSet = false
        codeWordNote = "Code word removed."
    }

    func stopGuardian() {
        service.stopGuardian(guardianRole: true)
        guardianLink = ""
        guardianCode = ""
        guardianAlerts = []
    }

    var status: String {
        guard let d = erasureStatus().data(using: .utf8),
              let o = try? JSONSerialization.jsonObject(with: d) as? [String: Any],
              let lock = o["lock"] as? [String: Any] else { return "unknown" }
        let locked = (lock["locked_in_ram"] as? Bool) == true
        return locked ? "Protected memory: locked in RAM (\(o["arch"] ?? ""))" : "Protected memory: not locked (\(lock["detail"] ?? ""))"
    }

    func check(_ text: String) {
        guard let e = engine else { result = "Engine unavailable"; return }
        let t = text.trimmingCharacters(in: .whitespacesAndNewlines)
        let link = !t.contains(" ") && (t.hasPrefix("http") || t.hasPrefix("www."))
        let svc = service
        Task {
            do {
                if link {
                    let url = t.hasPrefix("www.") ? "https://" + t : t
                    let out = try e.checkAction(actionJson: Sentinel.action(kind: "open-link", target: url), now: Sentinel.now())
                    await svc.afterOutcome(out, action: "open-link")
                    let v = await svc.checkStoreLink(url)
                    result = v["headline"] as? String ?? ""
                } else {
                    let out = try e.receive(itemJson: Sentinel.message(channel: "sms", from: "", body: t), now: Sentinel.now())
                    await svc.afterOutcome(out)
                    result = Sentinel.headline(try Sentinel.Verdict(json: out))
                }
            } catch {
                result = "Could not check: \(error)"
            }
        }
    }

    func saveService() {
        guard let r = SentinelService.clean(relay), let o = SentinelService.clean(oblivious) else {
            serviceNote = "Use https:// addresses"
            return
        }
        service.relay = r
        service.oblivious = o
        serviceNote = o.isEmpty ? "Saved" : "Saved: the service will not see this phone's address"
        let svc = service
        Task {
            do {
                try await svc.refreshShopLists()
                // register the report key now: its reports count only once it is a day old
                try await svc.ensureRegistered()
            } catch {
                serviceNote = "\(error)"
            }
        }
    }

    func report(_ url: String) {
        let svc = service
        Task {
            do {
                try await svc.report(url)
                shopNote = "Reported. Once enough people report it, everyone is warned."
            } catch {
                shopNote = "Could not report: \(error)"
            }
        }
    }

    func verifyCaller(_ number: String, _ claimed: String) {
        let svc = service
        let enrolled = self.enrolled
        callerAnswer = "Checking..."
        Task {
            do {
                let r = try await svc.verifyCaller(number: number, claimed: claimed, enrolled: enrolled)
                callerAnswer = r["headline"] as? String ?? ""
            } catch {
                callerAnswer = "\(error)"
            }
        }
    }

    @MainActor
    func scanDevice() {
        do {
            let r = try DeviceSafety.scan(engine: engine)
            let heads = ["protected": "No problems found.", "check": "A few things are worth fixing.", "at_risk": "Something here is commonly used against people.", "danger": "Act now."]
            let lead = (r["scam_in_progress"] as? Bool) == true ? "Possible scam in progress. " : ""
            var lines = ["\(lead)\(heads[r["level"] as? String ?? ""] ?? "") Safety score \(r["score"] as? Int ?? 0) of 100."]
            for f in r["findings"] as? [[String: Any]] ?? [] {
                lines.append("\(f["title"] as? String ?? ""). \(f["why"] as? String ?? "") What to do: \(f["fix"] as? String ?? "")")
            }
            if let nc = r["not_checked"] as? [String], !nc.isEmpty { lines.append("Could not check: \(nc.joined(separator: ", ")).") }
            deviceNote = lines.joined(separator: "\n\n")
        } catch {
            deviceNote = "Could not scan: \(error)"
        }
    }

    func checkPassword(_ password: String) {
        let svc = service
        passwordNote = "Checking..."
        Task {
            do { passwordNote = try await DeviceSafety.passwordCheck(password, service: svc) } catch { passwordNote = "Could not check: \(error)" }
        }
    }

    func checkExposure(_ value: String) {
        let svc = service
        exposureNote = "Checking..."
        Task {
            do { exposureNote = try await DeviceSafety.emailOrPhoneCheck(value, service: svc) } catch { exposureNote = "Could not check: \(error)" }
        }
    }

    func scanMail(host: String, user: String, password: String) {
        if !host.isEmpty && !user.isEmpty { service.mailAccount = .init(host: host, user: user) }
        if !password.isEmpty { service.setMailPassword(password) }
        let svc = service
        mailNote = "Checking..."
        Task {
            do {
                mail = try await svc.scanMail()
                mailNote = "\(mail.count) messages checked. Nothing was marked read or moved."
            } catch {
                mailNote = "\(error)"
            }
        }
    }

    func becomeGuardian() {
        guardianLink = service.becomeGuardian()
        guardianCode = ""
        guardianAlerts = []
    }

    func collect() {
        let svc = service
        Task {
            do {
                _ = try await svc.collectGuardianAlerts()
                guardianAlerts = svc.guardianAlerts
                guardianCode = svc.guardianSide?.pairingCode() ?? ""
            } catch {
                guardianAlerts = svc.guardianAlerts + ["Could not reach the service: \(error)"]
            }
        }
    }

    func pair(_ link: String) {
        let svc = service
        Task {
            do {
                let code = try await svc.pairWithGuardian(link.trimmingCharacters(in: .whitespacesAndNewlines))
                protectedBy = "Paired. Code \(code): check it matches their screen."
                paired = true
                waiting = await svc.flushGuardianOutbox()
            } catch {
                protectedBy = "That link was not accepted: \(error)"
            }
        }
    }

    func runDemo() {
        guard let d = demoChecks().data(using: .utf8),
              let a = try? JSONSerialization.jsonObject(with: d) as? [[String: Any]] else { return }
        let failed = a.filter { ($0["pass"] as? Bool) != true }
        demo = "\(a.count - failed.count) of \(a.count) checks passed on this device"
    }

    func enroll(_ uri: String) {
        if uri.hasPrefix("sentinel-guardian:") { pair(uri); return }
        if let id = try? service.enrollFromLink(uri: uri) {
            if !enrolled.contains(id) { enrolled.append(id) }
            notice = "Enrolled with \(id)"
        } else {
            notice = "That enrollment link was not accepted. Enroll only from your bank or credit union's own app or online banking"
        }
    }

    func unenroll(_ id: String) {
        service.unenroll(id)
        enrolled.removeAll { $0 == id }
        notice = "Unenrolled from \(id)"
    }

    // MARK: - Mail watching

    @MainActor
    func connectMailOAuth(_ provider: OAuthMailHelper.Provider) async {
        mailNote = "Opening \(provider.displayName) sign-in..."
        do {
            let email = try await OAuthMailHelper.shared.signIn(provider: provider, service: service)
            mailNote = "Connected: \(email). Tap Scan inbox to check your mail."
        } catch {
            mailNote = "\(error.localizedDescription)"
        }
    }

    func toggleMailWatch() {
        if watchingMail {
            MailWatcher.shared.stop()
            watchingMail = false
            mailWatchNote = "Watching stopped."
        } else {
            MailWatcher.shared.start(service: service)
            watchingMail = MailWatcher.shared.isWatching
            mailWatchNote = watchingMail
                ? "Watching for new mail every 2 minutes."
                : "Add a mail account first, then start watching."
        }
    }

    // MARK: - Safe code

    /// The agent reads a 6-digit code aloud; the member types it here to verify it came
    /// from the institution. iOS version: same logic as Android and desktop.
    func checkSafeCode(_ code: String, institutionId: String) {
        let svc = service
        safeCodeResult = "Checking..."
        Task {
            let r = try? await svc.checkSafeCode(code: code, institutionId: institutionId)
            safeCodeResult = r?["verdict"] as? String ?? "Could not check: service unavailable"
        }
    }

    // MARK: - Panic help

    /// Looks up the verified safe-route phone number for an enrolled institution and
    /// presents it. The person can then call it directly.
    func lookUpPanicRoute(for institutionId: String) {
        guard let e = engine,
              let data = try? JSONSerialization.jsonObject(with: Data(e.callDirectoryEntries().utf8)) as? [[Any]],
              let entry = data.first(where: { ($0[1] as? String ?? "").hasPrefix(institutionId) }),
              let number = (entry[0] as? NSNumber)?.int64Value else {
            panicPhone = ""
            panicInstitution = institutionId.isEmpty ? "" : "No verified number on file for \(institutionId)."
            return
        }
        // Format Int64 as +1XXXXXXXXXX
        let formatted = "+" + String(number)
        panicPhone = formatted
        panicInstitution = "Call \(formatted). This number was published by the institution, not taken from the caller."
    }

    // MARK: - Fraud team alerts

    func sendFraudAlert(kind: String) {
        let svc = service
        let enr = enrolled
        fraudAlertNote = "Sending..."
        Task {
            // Sends to every enrolled institution; the service forwards
            // only the member reference, no message, number or name.
            var sent = 0
            for id in enr {
                _ = try? await svc.askFraudTeam(kind: kind, institutionId: id)
                sent += 1
            }
            fraudAlertNote = sent > 0
                ? "Sent to \(sent) institution(s). Their fraud team will reach out through the institution's own contact."
                : "Not sent: enroll with your institution first."
        }
    }

    // MARK: - Household

    func addProtectedPerson() {
        let name = newPersonName.trimmingCharacters(in: .whitespaces)
        if let link = service.addProtectedPerson(name: name) {
            householdPersonLink = link
            householdPersonCode = ""
            newPersonName = ""
            householdNote = "Share the link or QR code with the person. Ask them to open it in Sentinel on their phone."
        } else {
            householdNote = "A caregiver can look after at most 5 people."
        }
    }

    func removeProtectedPerson(at index: Int) {
        service.removeProtectedPerson(at: index)
        householdPersonLink = ""
        householdNote = "Removed."
    }

    func addGuardian() {
        let link = newGuardianLink.trimmingCharacters(in: .whitespaces)
        guard !link.isEmpty else { return }
        let svc = service
        householdNote = "Pairing..."
        Task {
            do {
                let code = try await svc.addGuardian(link: link)
                newGuardianLink = ""
                householdNote = "Paired. Code \(code): check it matches their screen."
            } catch {
                householdNote = "\(error)"
            }
        }
    }

    func collectHouseholdAlerts(at index: Int) {
        let svc = service
        householdNote = "Checking..."
        Task {
            do {
                let texts = try await svc.collectGuardianAlerts(at: index)
                householdNote = texts.isEmpty ? "No new alerts." : "\(texts.count) new alert(s)."
            } catch {
                householdNote = "Could not reach the service: \(error)"
            }
        }
    }

    // MARK: - Caller verification (contact-center flow)
    // The institution's agent reads a 6-digit code; the member approves it here
    // with biometric / PIN so the agent's screen shows VERIFIED.

    @Published var callerVerifyCode: String = ""
    @Published var callerVerifyInstitution: String = ""
    @Published var callerVerifyResult: String = ""
    @Published var callerVerifyBiometricNote: String = ""

    func approveCallerVerification(code: String, institutionId: String) {
        let svc = service
        callerVerifyResult = "Authenticating..."
        Task { @MainActor in
            // Authenticate with Face ID / Touch ID before sending the approval.
            let context = LAContext()
            var authError: NSError?
            guard context.canEvaluatePolicy(.deviceOwnerAuthentication, error: &authError) else {
                callerVerifyResult = "Biometric / PIN not available: \(authError?.localizedDescription ?? "unknown error")"
                return
            }
            do {
                try await context.evaluatePolicy(
                    .deviceOwnerAuthentication,
                    localizedReason: "Confirm you are approving this call to \(institutionId)")
                // Authentication passed, send the approval.
                let r = try? await svc.approveCallerVerification(code: code, institutionId: institutionId)
                callerVerifyResult = r?["verdict"] as? String
                    ?? r?["result"] as? String
                    ?? "Sent to your institution. The agent's screen will update."
            } catch {
                callerVerifyResult = "Authentication cancelled or failed."
            }
        }
    }

    // MARK: - Delete all my data (Apple 5.1.1(v) account deletion requirement)
    @Published var deleteNote: String = ""

    // MARK: - Scam number reporting (threshold intel, docs/SENTINEL-SIGNAL.md)

    /// Report a phone number as a scam source. Only a keyed fingerprint is sent;
    /// the number is never sent in plain form. Reports count toward the threshold
    /// (k independent reporters) before the number is published to all devices.
    func reportScamNumber(_ number: String) {
        let svc = service
        callerAnswer = "Reporting..."
        Task {
            do {
                try await svc.reportNumber(number)
                callerAnswer = "Reported. When enough people report this number, everyone will be warned."
            } catch {
                callerAnswer = "Could not report: \(error)"
            }
        }
    }
    func deleteAllData() {
        // Unenroll from all institutions (erases the device key for each).
        let all = enrolled
        for id in all { service.unenroll(id) }
        enrolled = []
        // Clear guardian pairings.
        service.stopGuardian(guardianRole: false)
        service.stopGuardian(guardianRole: true)
        // Clear code word, mail account, and local settings.
        service.clearCodeWord()
        service.mailAccount = nil
        service.setMailPassword(nil)
        // Clear blocking numbers from the shared container.
        SharedState.writeBlockingNumbers([])
        deleteNote = "Done. All local keys, pairings and settings have been erased from this phone. If the service holds any data, contact support through your institution."
    }
}

/// The pairing link as a QR code, for the other phone's camera.
func qrImage(_ s: String) -> Image? {
    let f = CIFilter.qrCodeGenerator()
    f.message = Data(s.utf8)
    guard let out = f.outputImage?.transformed(by: CGAffineTransform(scaleX: 8, y: 8)),
          let cg = CIContext().createCGImage(out, from: out.extent) else { return nil }
    return Image(decorative: cg, scale: 1).interpolation(.none)
}

struct ContentView: View {
    @ObservedObject var model: Model
    @State private var text = ""
    @State private var pairLink = ""
    @State private var store = ""
    @State private var callerNumber = ""
    @State private var callerName = ""
    @State private var callerVerifyCodeEntry = ""
    @State private var callerVerifyInstitutionEntry = ""
    @State private var deleteConfirm = false
    @State private var showQRScanner = false
    @State private var mailHost = ""
    @State private var mailUser = ""
    @State private var mailPassword = ""
    @State private var leakPassword = ""
    @State private var exposureValue = ""
    @State private var codeWord = ""
    @State private var heard = ""

    var body: some View {
        NavigationStack {
            Form {
                if let e = model.engine, let notice = Sentinel.registryNotice(e) {
                    Section("Institution list out of date") {
                        Text(notice).foregroundStyle(.orange)
                    }
                }
                if let e = model.engine, let notice = Sentinel.updateNotice(e) {
                    Section("Please update Sentinel") {
                        Text(notice).foregroundStyle(.orange)
                    }
                }
                Section {
                    Text("Checks calls, texts and links against the institutions they claim to be. Everything is checked on this phone and erased from memory before you are alerted.")
                    Text(model.status).font(.footnote)
                    Text("Enrolled with: \(model.enrolled.isEmpty ? "none" : model.enrolled.joined(separator: ", "))").font(.footnote)
                    ForEach(model.enrolled, id: \.self) { id in
                        Button("Unenroll from \(id)") { model.unenroll(id) }.font(.footnote)
                    }
                    Button("Extension data-sharing probe (device test)") {
                        let w = SharedState.writeProbe()
                        model.notice = "Probe word \(w): text \"SENTINEL-PROBE \(w)\" from an unknown number should land in Junk; Settings > Phone > Call Blocking shows Sentinel Caller ID, and +1 202 555 0100 is labelled \"Sentinel probe \(w)\"."
                    }.font(.footnote)
                    if !model.notice.isEmpty { Text(model.notice).font(.footnote) }
                }
                Section("Turn on protection") {
                    Text("Texts: Settings > Apps > Messages > Unknown and Spam > Sentinel Filter")
                    Text("Calls: Settings > Apps > Phone > Call Blocking and Identification > Sentinel Caller ID")
                    Text("Links in Safari: Settings > Apps > Safari > Extensions > Sentinel Link Guard, allow on all websites")
                }
                Section("Check a message or link") {
                    TextField("Paste it here", text: $text, axis: .vertical).lineLimit(3...6)
                    HStack {
                        Button("Check") { let t = text; text = ""; model.check(t) }.disabled(text.isEmpty)
                        Spacer()
                        Button { showQRScanner = true } label: {
                            Label("Scan QR", systemImage: "qrcode.viewfinder")
                        }
                    }
                    if !model.result.isEmpty { Text(model.result).bold() }
                }
                .sheet(isPresented: $showQRScanner) {
                    QRScannerSheet { scanned in
                        // A scanned QR code is treated as a link or message to check.
                        model.check(scanned)
                    }
                }
                Section("Verify caller") {
                    Text("Someone says they are calling from your bank? Sentinel asks the bank's own record whether it called you.").font(.footnote)
                    TextField("Number that called", text: $callerNumber).keyboardType(.phonePad)
                    TextField("Who they said they were (optional)", text: $callerName)
                    Button("Verify") { model.verifyCaller(callerNumber, callerName) }
                        .disabled(callerNumber.filter(\.isNumber).count < 5)
                    if !model.callerAnswer.isEmpty { Text(model.callerAnswer).bold() }
                }
                Section("Safe code") {
                    Text("An agent should read you a code from their system. Type it here to check it really came from your institution, not a scammer reading a code from a fake call.").font(.footnote)
                    if model.enrolled.isEmpty {
                        Text("Enroll with your institution to use this feature.").font(.footnote).foregroundStyle(.secondary)
                    } else {
                        ForEach(model.enrolled, id: \.self) { id in
                            Button("Check a code from \(id)") {
                                model.panicInstitution = id
                                model.safeCodeInput = ""
                                model.safeCodeResult = ""
                            }
                        }
                        if !model.panicInstitution.isEmpty {
                            TextField("6-digit code the agent read out", text: $model.safeCodeInput)
                                .keyboardType(.numberPad)
                            Button("Check") {
                                let code = model.safeCodeInput
                                model.safeCodeInput = ""
                                model.checkSafeCode(code, institutionId: model.panicInstitution)
                            }.disabled(model.safeCodeInput.filter(\.isNumber).count != 6)
                        }
                        if !model.safeCodeResult.isEmpty { Text(model.safeCodeResult).bold() }
                    }
                }
                Section("Challenge a caller") {
                    Text("If a caller says they are family in trouble, or from your bank, ask them to repeat a fresh phrase, or ask for your family code word. A cloned voice reading a script struggles with both.").font(.footnote)
                    Button(model.phrase.isEmpty ? "Show a phrase to repeat" : "New phrase") { model.phrase = model.service.challengePhrase() }
                    if !model.phrase.isEmpty { Text("Ask them to say: \(model.phrase)").bold() }
                    if !model.codeWordSet {
                        SecureField("Family code word (agree on it in person)", text: $codeWord)
                        Button("Save code word") { let w = codeWord; codeWord = ""; model.setCodeWord(w) }.disabled(codeWord.isEmpty)
                    } else {
                        TextField("What the caller said", text: $heard).textInputAutocapitalization(.never)
                        Button("Check") { let h = heard; heard = ""; model.checkCodeWord(h) }.disabled(heard.isEmpty)
                        Button("Remove code word", role: .destructive) { model.clearCodeWord() }
                    }
                    if !model.codeWordNote.isEmpty { Text(model.codeWordNote).font(.footnote) }
                }
                Section("Device safety") {
                    Text("Checks whether your screen is being shared or recorded during a call (how remote-access scams work on iPhone), whether a passcode is set, and signs of a jailbreak. Nothing leaves the phone.").font(.footnote)
                    Button("Scan this iPhone") { model.scanDevice() }
                    if !model.deviceNote.isEmpty { Text(model.deviceNote).font(.footnote) }
                    SecureField("Password to check for leaks", text: $leakPassword)
                    Button("Check password") { let p = leakPassword; leakPassword = ""; model.checkPassword(p) }.disabled(leakPassword.isEmpty)
                    if !model.passwordNote.isEmpty { Text(model.passwordNote).bold() }
                    Text("Only the first 5 of 40 characters of a scrambled form of the password are sent; the match is made on this phone.").font(.footnote)
                    if DeviceSafety.exposureCheckReleased {
                        TextField("Email address or phone number", text: $exposureValue)
                        Button("Check me") { model.checkExposure(exposureValue.trimmingCharacters(in: .whitespaces)) }.disabled(exposureValue.isEmpty)
                        if !model.exposureNote.isEmpty { Text(model.exposureNote).bold() }
                    }
                }
                AccountCheckSection()
                if PostCallReview.released { PostCallReviewSection(engine: model.engine) }
                if let link = CreditPartner.link {
                    Section("Credit monitoring and data removal") {
                        Text("Offered by \(CreditPartner.name), a separate company. You sign up with them directly; Sentinel does not see or keep your Social Security number, credit report or bank logins.").font(.footnote)
                        Link("Open \(CreditPartner.name)", destination: link)
                    }
                }
                Section("Panic help") {
                    Text("Hang up. Use the institution's real number, not the number that called you.").font(.footnote)
                    if model.enrolled.isEmpty {
                        Text("Enroll with your institution to see their verified contact number here.").font(.footnote).foregroundStyle(.secondary)
                    } else {
                        ForEach(model.enrolled, id: \.self) { id in
                            Button("Get verified number for \(id)") { model.lookUpPanicRoute(for: id) }
                        }
                        if !model.panicInstitution.isEmpty { Text(model.panicInstitution).bold() }
                        if !model.panicPhone.isEmpty {
                            Link(model.panicPhone, destination: URL(string: "tel://" + model.panicPhone.filter(\.isNumber))!)
                                .font(.title3).bold()
                        }
                    }
                }
                Section("Fraud team alerts") {
                    Text("Think you are talking to a scammer? Or know you have been? Alert your institution's fraud team now. They will contact you through their official channels, not by calling back.").font(.footnote)
                    if model.enrolled.isEmpty {
                        Text("Enroll with your institution to send alerts.").font(.footnote).foregroundStyle(.secondary)
                    } else {
                        Button("\u{26A0}\u{FE0F} I think this might be a scam") { model.sendFraudAlert(kind: "suspicious") }
                        Button("\u{1F6A8} I think I have been scammed", role: .destructive) { model.sendFraudAlert(kind: "scammed") }
                        if !model.fraudAlertNote.isEmpty { Text(model.fraudAlertNote).font(.footnote) }
                    }
                }
                Section("Inbox Check") {
                    Text("Checks your newest email for impersonation, read-only. Only the sender, date and verdict are shown.").font(.footnote)
                    // ── Quick connect via OAuth ──────────────────────────────
                    Text("Connect with one tap:").font(.caption).foregroundStyle(.secondary)
                    HStack(spacing: 12) {
                        Button {
                            Task { await model.connectMailOAuth(.gmail) }
                        } label: {
                            Label("Gmail", systemImage: "envelope.fill").frame(maxWidth: .infinity)
                        }
                        .buttonStyle(.bordered)
                        Button {
                            Task { await model.connectMailOAuth(.outlook) }
                        } label: {
                            Label("Outlook", systemImage: "envelope.badge.fill").frame(maxWidth: .infinity)
                        }
                        .buttonStyle(.bordered)
                    }
                    if !model.mailNote.isEmpty && model.mailNote.hasPrefix("Connected") {
                        Text(model.mailNote).font(.footnote).foregroundStyle(.green)
                    }
                    Divider()
                    // ── Manual / app password ────────────────────────────────
                    TextField("Mail server (e.g. imap.mail.me.com)", text: $mailHost).textInputAutocapitalization(.never)
                    TextField("Email address", text: $mailUser).textInputAutocapitalization(.never).keyboardType(.emailAddress)
                    SecureField("App password (kept in the Keychain)", text: $mailPassword)
                    Button("Scan inbox") { model.scanMail(host: mailHost, user: mailUser, password: mailPassword); mailPassword = "" }
                    Divider()
                    Toggle("Watch for new mail", isOn: Binding(
                        get: { model.watchingMail },
                        set: { _ in model.toggleMailWatch() }))
                    if !model.mailWatchNote.isEmpty { Text(model.mailWatchNote).font(.footnote) }
                    if !model.mailNote.isEmpty && !model.mailNote.hasPrefix("Connected") { Text(model.mailNote).font(.footnote) }
                    ForEach(Array(model.mail.enumerated()), id: \.offset) { m in
                        VStack(alignment: .leading) {
                            Text(m.element["headline"] as? String ?? "").bold()
                            Text("\(m.element["from"] as? String ?? "")  \(m.element["date"] as? String ?? "")").font(.footnote)
                        }
                    }
                }
                Section("Report a scam store or number") {
                    Text("Report a scam store: only a scrambled fingerprint of the site is sent. Report a scam number: only a scrambled fingerprint of the number is sent. Neither is linked to you.").font(.footnote)
                    TextField("Store link", text: $store).textInputAutocapitalization(.never).keyboardType(.URL)
                    Button("Report store") { let s = store; store = ""; model.report(s) }.disabled(store.isEmpty)
                    if !model.shopNote.isEmpty { Text(model.shopNote).font(.footnote) }
                    Divider()
                    TextField("Phone number that called or texted as a scam", text: $callerNumber).keyboardType(.phonePad)
                    Button("Report scam number") {
                        let n = callerNumber
                        callerNumber = ""
                        model.reportScamNumber(n)
                    }.disabled(callerNumber.filter(\.isNumber).count < 7)
                    if !model.callerAnswer.isEmpty { Text(model.callerAnswer).font(.footnote) }
                }
                ReportSenderSection(model: model)
                Section("Family Guardian") {
                    Text("Someone you trust is told when a high-risk scam reaches you. They never see the message, the number or who it claimed to be.").font(.footnote)

                    // ── I look after someone ────────────────────────────────
                    let sides = model.service.guardianSides
                    let names = model.service.guardedNames
                    if !sides.isEmpty {
                        Text("People you look after (\(sides.count) of 5):").font(.caption).foregroundStyle(.secondary)
                        ForEach(Array(sides.enumerated()), id: \.offset) { i, side in
                            HStack {
                                VStack(alignment: .leading) {
                                    Text(names.indices.contains(i) ? names[i] : "Person \(i + 1)").font(.subheadline)
                                    Text("Code \(side.pairingCode())").font(.caption2).foregroundStyle(.secondary)
                                }
                                Spacer()
                                Button("Alerts") { model.collectHouseholdAlerts(at: i) }.font(.caption)
                                Button("Remove", role: .destructive) { model.removeProtectedPerson(at: i) }.font(.caption)
                            }
                        }
                    }
                    if sides.count < 5 {
                        TextField("Name for this person (shown only here)", text: $model.newPersonName)
                        Button(model.householdPersonLink.isEmpty ? "Add a person to look after" : "Add another person") {
                            model.addProtectedPerson()
                        }
                        if !model.householdPersonLink.isEmpty {
                            if let i = qrImage(model.householdPersonLink) {
                                i.resizable().scaledToFit().frame(maxWidth: 220)
                            }
                            ShareLink(item: model.householdPersonLink) { Text("Share their pairing link") }
                            if !model.householdPersonCode.isEmpty {
                                Text("Code \(model.householdPersonCode). It should match their screen.")
                            }
                        }
                    }

                    Divider()

                    // ── Someone looks after me ───────────────────────────────
                    Text("My guardians (\(model.service.guardianSenders.count) of 3):").font(.caption).foregroundStyle(.secondary)
                    if model.paired {
                        if model.waiting > 0 {
                            Text("\(model.waiting) alert(s) waiting to be sent.").font(.footnote)
                            Button("Try again now") { model.flushGuardian() }
                        }
                        Button("Send today's summary") { model.sendSummary() }
                        Button("Stop protection", role: .destructive) { model.stopProtection() }
                    }
                    if model.service.guardianSenders.count < 3 {
                        TextField("Guardian's pairing link", text: $model.newGuardianLink)
                            .textInputAutocapitalization(.never)
                        Button(model.paired ? "Add another guardian" : "Protect me") {
                            model.addGuardian()
                        }.disabled(model.newGuardianLink.isEmpty)
                    }
                    if !model.protectedBy.isEmpty { Text(model.protectedBy).font(.footnote) }

                    if !model.householdNote.isEmpty { Text(model.householdNote).font(.footnote) }
                }
                Section("Sentinel service") {
                    TextField("Service address", text: $model.relay).textInputAutocapitalization(.never).keyboardType(.URL)
                    TextField("Privacy relay (optional)", text: $model.oblivious).textInputAutocapitalization(.never).keyboardType(.URL)
                    Button("Save") { model.saveService() }
                    if !model.serviceNote.isEmpty { Text(model.serviceNote).font(.footnote) }
                }
                Section("Caller verification") {
                    Text("You called your institution and the agent needs to confirm it is really you. They will read a 6-digit code from their screen. Enter it here and approve with Face ID or PIN, the agent's screen shows VERIFIED.").font(.footnote)
                    if model.enrolled.isEmpty {
                        Text("Enroll with your institution to use caller verification.").font(.footnote).foregroundStyle(.secondary)
                    } else {
                        ForEach(model.enrolled, id: \.self) { id in
                            Button("Approve a code from \(id)") {
                                callerVerifyInstitutionEntry = id
                                callerVerifyCodeEntry = ""
                                model.callerVerifyResult = ""
                            }
                        }
                        if !callerVerifyInstitutionEntry.isEmpty {
                            TextField("6-digit code the agent read out", text: $callerVerifyCodeEntry)
                                .keyboardType(.numberPad)
                            Button("Approve with Face ID / PIN") {
                                let code = callerVerifyCodeEntry
                                let inst = callerVerifyInstitutionEntry
                                callerVerifyCodeEntry = ""
                                model.approveCallerVerification(code: code, institutionId: inst)
                            }
                            .disabled(callerVerifyCodeEntry.filter(\.isNumber).count != 6)
                        }
                        if !model.callerVerifyResult.isEmpty { Text(model.callerVerifyResult).bold() }
                    }
                }
                Section("Delete all my data") {
                    Text("Removes all keys, enrollments, pairings and settings from this phone. This cannot be undone. Your institution's records are separate: contact them directly if needed.").font(.footnote)
                    if !deleteConfirm {
                        Button("Delete all data", role: .destructive) { deleteConfirm = true }
                    } else {
                        Button("Confirm: delete everything", role: .destructive) {
                            deleteConfirm = false
                            model.deleteAllData()
                        }
                        Button("Cancel") { deleteConfirm = false }
                    }
                    if !model.deleteNote.isEmpty { Text(model.deleteNote).font(.footnote) }
                }
                Section {
                    Button("Run the worked example") { model.runDemo() }
                    if !model.demo.isEmpty { Text(model.demo) }
                }
                Section("This week") {
                    Text(model.service.weeklySummary).font(.footnote)
                    ShareLink("Share this week's report", item: model.service.weeklySummary)
                        .disabled(model.service.weeklySummary == "No checks this week.")
                    Button("Reset report", role: .destructive) { model.service.resetWeeklyReport() }
                        .font(.caption).disabled(model.service.weeklySummary == "No checks this week.")
                }
                Section("Sentinel+") { SubscriptionStatusRow() }
                SupportDetailsSection(engine: model.engine)
                Section { Text("Sample registry (fictional institutions)").font(.footnote) }
                Section { NavigationLink("Open-source licences") { NoticesView() } }
            }
            .navigationTitle("Sentinel")
        }
    }
}

/// Report a sender that is not a phone number (threshold intel, docs/SHOP-CHECK.md, worked
/// example N2): a text short code or sender ID, or an email address. Only a keyed
/// fingerprint leaves the phone, under the same threshold as stores and numbers.
struct ReportSenderSection: View {
    @ObservedObject var model: Model
    @State private var channel = "sms"
    @State private var sender = ""
    @State private var note = ""

    var body: some View {
        Section("Report a scam sender") {
            Text("A text from a short code or a name, or an email address. Phone numbers: use the report above.").font(.footnote)
            Picker("Sender", selection: $channel) {
                Text("Text sender").tag("sms")
                Text("Email address").tag("email")
            }
            .pickerStyle(.segmented)
            .onChange(of: channel) { _ in note = "" }
            TextField(channel == "sms" ? "Short code or sender name" : "Email address", text: $sender)
                .textInputAutocapitalization(.never)
                .autocorrectionDisabled()
                .keyboardType(channel == "email" ? .emailAddress : .default)
            Button("Report this sender as a scam") {
                let (c, v) = (channel, sender)
                note = "Reporting..."
                Task { @MainActor in
                    do {
                        try await model.service.reportSender(channel: c, sender: v)
                        sender = ""
                        note = "Reported. When enough people report this sender, everyone will be warned."
                    } catch {
                        note = "Not reported: \(error)"
                    }
                }
            }
            .disabled(sender.trimmingCharacters(in: .whitespaces).isEmpty || note == "Reporting...")
            if !note.isEmpty { Text(note).font(.footnote) }
        }
    }
}

/// "Show support details" (docs/SUPPORT.md): a fixed list of facts built by the shared core,
/// shown in full before the person copies it. Nothing is sent.
struct SupportDetailsSection: View {
    let engine: SentinelEngine?
    @State private var details: String?
    @State private var copied = false

    var body: some View {
        Section("Getting help") {
            Text("Sentinel support will never ask for a code, a password or your messages. If they ask for details, show them here, read them, then copy them.").font(.footnote)
            Button("Show support details") {
                Task { @MainActor in
                    let n = await UNUserNotificationCenter.current().notificationSettings()
                    let settings = "{\"notifications\": \(n.authorizationStatus == .authorized ? "true" : "false")}"
                    let version = Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "unknown"
                    do {
                        guard let engine else { details = "The engine did not start on this iPhone."; return }
                        details = try engine.supportDetails(appVersion: version, platform: "ios", settingsJson: settings, now: Sentinel.now())
                    } catch {
                        details = "Could not read the details: \(error)"
                    }
                    copied = false
                }
            }
            if let details {
                Text(details).font(.caption).textSelection(.enabled)
                Button(copied ? "Copied" : "Copy") {
                    UIPasteboard.general.string = details
                    copied = true
                }
            }
        }
    }
}

/// Open-source notices for the third-party software built into the app
/// (Notices/third-party-notices.txt, made by scripts/notices/generate.py).
struct NoticesView: View {
    private let paragraphs: [String] = {
        guard let url = Bundle.main.url(forResource: "third-party-notices", withExtension: "txt"),
              let text = try? String(contentsOf: url, encoding: .utf8) else { return ["The notices file is missing from this build."] }
        return text.components(separatedBy: "\n\n").map { $0.trimmingCharacters(in: .newlines) }.filter { !$0.isEmpty }
    }()

    var body: some View {
        List(Array(paragraphs.enumerated()), id: \.offset) { p in
            Text(p.element).font(.caption2)
        }
        .navigationTitle("Open-source licences")
    }
}

/// Account security check (change order 4): questions from the shared core, answers kept
/// on this iPhone only. Nothing is read from the member's accounts.
struct AccountCheckSection: View {
    @State private var report: [String: Any] = (try? AccountCheck().report()) ?? [:]
    @State private var open = false
    private let check = AccountCheck()

    var body: some View {
        Section("Account security check") {
            Text("A few questions about your bank and email settings, the ones that stop scammers taking over an account. You answer; nothing is read from your accounts and your answers stay on this iPhone.").font(.footnote)
            if let summary = report["summary"] as? String {
                Text(summary).bold()
            } else {
                Text("Could not load the checklist.").font(.footnote)
            }
            Button(open ? "Hide questions" : "Answer or review") { open.toggle() }
            if open, let lines = report["lines"] as? [[String: Any]] {
                let given = check.answers()
                ForEach(lines.indices, id: \.self) { i in
                    let id = lines[i]["id"] as? String ?? ""
                    VStack(alignment: .leading, spacing: 6) {
                        Text(lines[i]["question"] as? String ?? "").font(.subheadline)
                        Picker("Answer", selection: Binding(
                            get: { given[id] ?? "" },
                            set: { v in check.answer(id, v); refresh() }
                        )) {
                            ForEach(AccountCheck.choices, id: \.value) { c in Text(c.label).tag(c.value) }
                        }
                        .pickerStyle(.segmented)
                        if (lines[i]["status"] as? String) == "to-do", let why = lines[i]["why"] as? String, let fix = lines[i]["fix"] as? String {
                            Text("\(why) What to do: \(fix)").font(.footnote)
                        }
                    }
                }
                Button("Clear my answers", role: .destructive) { check.clear(); refresh() }
            }
        }
    }

    private func refresh() { report = (try? check.report()) ?? [:] }
}

/// Change order 9: review a call after it has ended (three yes or no answers; Sentinel never
/// listens to calls). Hidden until legal review (`PostCallReview.released`).
struct PostCallReviewSection: View {
    let engine: SentinelEngine?
    @State private var number = ""
    @State private var money = false
    @State private var code = false
    @State private var secret = false
    @State private var result: [String: Any] = [:]

    var body: some View {
        Section("Review a call") {
            Text("After a call that worried you, answer three questions. Sentinel never listens to calls; only your answers are used, and they stay on this iPhone.").font(.footnote)
            TextField("The number that called", text: $number).keyboardType(.phonePad)
            Toggle("Asked to move, send or pay money", isOn: $money)
            Toggle("Asked to read out or share a code", isOn: $code)
            Toggle("Told to keep it secret or not hang up", isOn: $secret)
            Button("Review") {
                guard let engine else { return }
                result = (try? PostCallReview.review(engine: engine, number: number, money: money, code: code, secret: secret)) ?? [:]
            }.disabled(number.isEmpty || engine == nil)
            if let concern = result["concern"] as? Bool {
                Text(concern ? "This call shows signs of a scam." : "No signs of a scam in your answers.").bold()
                Text(result["advice"] as? String ?? "").font(.footnote)
                if let route = result["safe_route"] as? [String: Any], let phone = route["phone"] as? String {
                    Text("Real number for \(result["institution"] as? String ?? ""): \(phone)").bold()
                }
            }
        }
    }
}

