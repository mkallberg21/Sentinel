import SentinelKit
import UIKit
import UniformTypeIdentifiers

/// Share sheet: "Check with Sentinel". A link shared from Facebook, Instagram or any app
/// is checked on the phone (scam store, brand lookalike, impostor) before the user buys;
/// shared text (a message selected in Mail, WhatsApp or any app) is checked as a message.
/// Facebook and Instagram open links in their own browser, which no other app can read,
/// so this is the way in for ads seen there.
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
                case .nothing: self?.show(nil)
                }
            }
        }
    }

    /// The shared link, or the shared text when it is more than a single link.
    private enum Shared { case link(String), text(String), nothing }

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
