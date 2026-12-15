import SentinelKit
import UIKit
import UniformTypeIdentifiers

/// Share sheet: "Check with Sentinel". A link shared from Facebook, Instagram or any app
/// is checked on the phone (scam store, brand lookalike, impostor) before the user buys;
/// shared text (a message selected in Mail, WhatsApp or any app) is checked as a message.
/// Facebook and Instagram open links in their own browser, which no other app can read,
/// so this is the way in for ads seen there. A shared picture (a screenshot of a text, a
/// chat or an email) is read on the phone with Apple's Vision framework and its text is
/// checked as a message; the picture and its text are not kept.
final class ShareViewController: UIViewController {
    static let engine: SentinelEngine? = try? SentinelEngine.sample(modeName: "balanced", now: Sentinel.now())
    private let stack = UIStackView()

    override func viewDidLoad() {
        super.viewDidLoad()
        view.backgroundColor = .systemBackground
        stack.axis = .vertical
        stack.spacing = 10
        stack.translatesAutoresizingMaskIntoConstraints = false
        view.addSubview(stack)
        NSLayoutConstraint.activate([
            stack.leadingAnchor.constraint(equalTo: view.layoutMarginsGuide.leadingAnchor),
            stack.trailingAnchor.constraint(equalTo: view.layoutMarginsGuide.trailingAnchor),
            stack.topAnchor.constraint(equalTo: view.safeAreaLayoutGuide.topAnchor, constant: 24),
        ])
        add(text: "Checking...", bold: true)
        loadShared { [weak self] shared in
            DispatchQueue.main.async {
                switch shared {
                case .link(let url): self?.show(url)
                case .text(let text): self?.showText(text)
                case .image(let image): self?.showImage(image)
                case .nothing: self?.show(nil)
                }
            }
        }
    }

    /// The shared link, or the shared text when it is more than a single link.
    private enum Shared { case link(String), text(String), image(CGImage), nothing }

    private func loadShared(_ done: @escaping (Shared) -> Void) {
        let providers = (extensionContext?.inputItems as? [NSExtensionItem] ?? []).flatMap { $0.attachments ?? [] }
        if let p = providers.first(where: { $0.hasItemConformingToTypeIdentifier(UTType.url.identifier) }) {
            p.loadItem(forTypeIdentifier: UTType.url.identifier) { item, _ in
                done((item as? URL).map { .link($0.absoluteString) } ?? .nothing)
            }
        } else if let p = providers.first(where: { $0.hasItemConformingToTypeIdentifier(UTType.plainText.identifier) }) {
            p.loadItem(forTypeIdentifier: UTType.plainText.identifier) { item, _ in
                let t = (item as? String ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
                if t.isEmpty {
                    done(.nothing)
                } else if Sentinel.isSingleLink(t) {
                    done(.link(t.hasPrefix("www.") ? "https://" + t : t))
                } else {
                    done(.text(t))
                }
            }
        } else if let p = providers.first(where: { $0.hasItemConformingToTypeIdentifier(UTType.image.identifier) }) {
            // Photos hands over a file URL, other apps the data or a UIImage.
            p.loadItem(forTypeIdentifier: UTType.image.identifier) { item, _ in
                var image: CGImage?
                if let url = item as? URL, let data = try? Data(contentsOf: url) {
                    image = UIImage(data: data)?.cgImage
                } else if let data = item as? Data {
                    image = UIImage(data: data)?.cgImage
                } else if let ui = item as? UIImage {
                    image = ui.cgImage
                }
                done(image.map { .image($0) } ?? .nothing)
            }
        } else {
            done(.nothing)
        }
    }

    private func show(_ url: String?) {
        stack.arrangedSubviews.forEach { $0.removeFromSuperview() }
        guard let url else {
            add(text: "No link to check.", bold: true)
            addButton("Done") { [weak self] in self?.close() }
            return
        }
        let v = Sentinel.linkOrShopVerdict(engine: Self.engine, url: url)
        add(text: v["headline"] as? String ?? "Could not check this link.", bold: true)
        for w in v["why"] as? [String] ?? [] { add(text: "• " + w, bold: false) }
        if let site = v["brand_site"] as? String { add(text: "The real store: " + site, bold: false) }
        if (v["level"] as? String) == "danger" {
            add(text: "Do not pay or enter card details there. If you paid, call your card issuer.", bold: false)
        }
        add(text: (v["erased"] as? Bool ?? false) ? "Checked on this phone and erased from memory." : "", bold: false)
        addButton("Done") { [weak self] in self?.close() }
    }

    /// A shared message (a text selected in Mail, WhatsApp or any app). The text is checked
    /// on the phone and dropped; nothing here shows or keeps it.
    private func showText(_ text: String) {
        stack.arrangedSubviews.forEach { $0.removeFromSuperview() }
        let v = Sentinel.sharedTextVerdict(engine: Self.engine, text: text)
        add(text: v["headline"] as? String ?? "Could not check this text.", bold: true)
        for w in v["why"] as? [String] ?? [] { add(text: "• " + w, bold: false) }
        if (v["level"] as? String) == "danger" || (v["level"] as? String) == "caution" {
            add(text: "Do not use links or numbers in it. Contact the company the way you normally do.", bold: false)
        }
        add(text: (v["erased"] as? Bool ?? false) ? "Checked on this phone and erased from memory." : "", bold: false)
        addButton("Done") { [weak self] in self?.close() }
    }

    /// A shared screenshot: its text is read and checked on the phone, then dropped.
    private func showImage(_ image: CGImage) {
        stack.arrangedSubviews.forEach { $0.removeFromSuperview() }
        add(text: "Reading the picture...", bold: true)
        DispatchQueue.global(qos: .userInitiated).async {
            let v = ScreenshotText.verdict(engine: Self.engine, image: image)
            DispatchQueue.main.async { [weak self] in
                guard let self else { return }
                self.stack.arrangedSubviews.forEach { $0.removeFromSuperview() }
                self.add(text: v["headline"] as? String ?? "Could not check this picture.", bold: true)
                for w in v["why"] as? [String] ?? [] { self.add(text: "• " + w, bold: false) }
                if (v["level"] as? String) == "danger" || (v["level"] as? String) == "caution" {
                    self.add(text: "Do not use links or numbers in it. Contact the company the way you normally do.", bold: false)
                }
                if (v["found_text"] as? Bool) == true {
                    self.add(text: (v["erased"] as? Bool ?? false) ? "Read and checked on this phone. The picture and its text were not kept." : "", bold: false)
                }
                self.addButton("Done") { [weak self] in self?.close() }
            }
        }
    }

    private func add(text: String, bold: Bool) {
        let l = UILabel()
        l.numberOfLines = 0
        l.text = text
        l.font = bold ? .preferredFont(forTextStyle: .headline) : .preferredFont(forTextStyle: .body)
        stack.addArrangedSubview(l)
    }

    private func addButton(_ title: String, _ action: @escaping () -> Void) {
        let b = UIButton(type: .system, primaryAction: UIAction { _ in action() })
        b.setTitle(title, for: .normal)
        stack.addArrangedSubview(b)
    }

    private func close() {
        extensionContext?.completeRequest(returningItems: nil)
    }
}
