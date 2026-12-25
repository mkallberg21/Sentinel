import StoreKit
import SwiftUI

/// StoreKit 2 billing manager for Sentinel subscriptions.
///
/// Product IDs must be registered in App Store Connect once the developer account
/// is in place. Until then, `loadProducts()` returns empty (no products configured).
///
/// Subscription gates:
/// - Free tier: message filter, call directory labels, Safari Link Guard, device scan.
/// - Sentinel+ (paid): inbox check, mail watching, verify caller, family guardian,
///   safe code, panic help, fraud alerts, caller verification, household.
/// These gates are not enforced in this build; pricing and feature-gating are
/// decisions for Project ROBZ before launch.
@MainActor
final class StoreKitManager: ObservableObject {

    static let shared = StoreKitManager()

    // MARK: - Product identifiers

    enum ProductID: String, CaseIterable {
        case monthly = "com.projectrobz.sentinel.monthly"
        case yearly  = "com.projectrobz.sentinel.yearly"

        var displayName: String {
            switch self {
            case .monthly: return "Monthly"
            case .yearly:  return "Yearly"
            }
        }
    }

    // MARK: - Published state

    @Published private(set) var products: [Product] = []
    @Published private(set) var purchasedProductIDs: Set<String> = []
    @Published private(set) var isLoading = false
    @Published private(set) var statusMessage = ""

    var isSubscribed: Bool { !purchasedProductIDs.isEmpty }

    // MARK: - Lifecycle

    private var transactionListenerTask: Task<Void, Error>?

    init() {
        transactionListenerTask = listenForTransactions()
        Task { await loadProducts() }
    }

    deinit { transactionListenerTask?.cancel() }

    // MARK: - Load products

    func loadProducts() async {
        isLoading = true
        defer { isLoading = false }
        do {
            let loaded = try await Product.products(for: ProductID.allCases.map(\.rawValue))
            products = loaded.sorted { $0.price < $1.price }
            await updatePurchasedProducts()
        } catch {
            // Expected when products are not yet configured in App Store Connect.
            statusMessage = products.isEmpty
                ? "Subscriptions are not yet available. Check back after launch."
                : "Could not refresh products: \(error.localizedDescription)"
        }
    }

    // MARK: - Purchase

    func purchase(_ product: Product) async {
        isLoading = true
        defer { isLoading = false }
        do {
            let result = try await product.purchase()
            switch result {
            case .success(let verification):
                let transaction = try checkVerified(verification)
                await updatePurchasedProducts()
                await transaction.finish()
                statusMessage = "Thank you! Your subscription is active."
            case .userCancelled:
                statusMessage = ""
            case .pending:
                statusMessage = "Purchase is pending approval."
            @unknown default:
                statusMessage = "Unexpected purchase state."
            }
        } catch {
            statusMessage = "Purchase failed: \(error.localizedDescription)"
        }
    }

    // MARK: - Restore

    func restore() async {
        isLoading = true
        defer { isLoading = false }
        do {
            try await AppStore.sync()
            await updatePurchasedProducts()
            statusMessage = isSubscribed ? "Subscription restored." : "No active subscription found."
        } catch {
            statusMessage = "Could not restore: \(error.localizedDescription)"
        }
    }

    // MARK: - Internals

    private func listenForTransactions() -> Task<Void, Error> {
        Task.detached {
            for await result in Transaction.updates {
                do {
                    let transaction = try await MainActor.run { try self.checkVerified(result) }
                    await self.updatePurchasedProducts()
                    await transaction.finish()
                } catch {
                    // Verification failed, ignore
                }
            }
        }
    }

    private func updatePurchasedProducts() async {
        var purchased: Set<String> = []
        for await result in Transaction.currentEntitlements {
            if case .verified(let transaction) = result,
               transaction.revocationDate == nil {
                purchased.insert(transaction.productID)
            }
        }
        purchasedProductIDs = purchased
    }

    private func checkVerified<T>(_ result: VerificationResult<T>) throws -> T {
        switch result {
        case .unverified(_, let error): throw error
        case .verified(let safe): return safe
        }
    }
}

// MARK: - Subscription UI

/// Sheet that shows available subscription plans and the current status.
struct SubscriptionSheet: View {
    @StateObject private var store = StoreKitManager.shared
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        NavigationStack {
            Group {
                if store.isLoading && store.products.isEmpty {
                    ProgressView("Loading plans…").frame(maxWidth: .infinity, maxHeight: .infinity)
                } else if store.products.isEmpty {
                    VStack(spacing: 16) {
                        Image(systemName: "creditcard.slash").font(.largeTitle).foregroundStyle(.secondary)
                        Text("Plans not yet available").font(.headline)
                        Text(store.statusMessage.isEmpty
                            ? "Subscriptions will be available at launch."
                            : store.statusMessage)
                            .font(.subheadline).foregroundStyle(.secondary).multilineTextAlignment(.center)
                    }
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
                    .padding()
                } else {
                    Form {
                        if store.isSubscribed {
                            Section {
                                Label("Sentinel+ is active", systemImage: "checkmark.seal.fill")
                                    .foregroundStyle(.green)
                            }
                        }
                        Section("Choose a plan") {
                            ForEach(store.products, id: \.id) { product in
                                HStack {
                                    VStack(alignment: .leading) {
                                        Text(product.displayName).font(.headline)
                                        Text(product.description).font(.caption).foregroundStyle(.secondary)
                                    }
                                    Spacer()
                                    Button(product.displayPrice) {
                                        Task { await store.purchase(product) }
                                    }
                                    .buttonStyle(.borderedProminent)
                                    .disabled(store.isLoading)
                                }
                                .padding(.vertical, 4)
                            }
                        }
                        Section {
                            Button("Restore purchases") {
                                Task { await store.restore() }
                            }
                            .disabled(store.isLoading)
                        }
                        if !store.statusMessage.isEmpty {
                            Section {
                                Text(store.statusMessage).font(.footnote).foregroundStyle(.secondary)
                            }
                        }
                    }
                }
            }
            .navigationTitle("Sentinel+")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Done") { dismiss() }
                }
            }
        }
    }
}

/// Compact subscribe/status button for embedding in a form section.
struct SubscriptionStatusRow: View {
    @StateObject private var store = StoreKitManager.shared
    @State private var showSheet = false

    var body: some View {
        Button {
            showSheet = true
        } label: {
            HStack {
                Label(store.isSubscribed ? "Sentinel+ is active" : "Subscribe to Sentinel+",
                      systemImage: store.isSubscribed ? "checkmark.seal.fill" : "star.fill")
                    .foregroundStyle(store.isSubscribed ? .green : .primary)
                Spacer()
                Image(systemName: "chevron.right").foregroundStyle(.secondary).font(.caption)
            }
        }
        .sheet(isPresented: $showSheet) { SubscriptionSheet() }
    }
}
