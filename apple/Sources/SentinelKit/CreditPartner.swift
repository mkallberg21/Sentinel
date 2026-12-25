import Foundation

/// Change order 5 on iPhone: credit monitoring and data broker removal by referral. The
/// member signs up with the partner directly; Sentinel opens the configured page and adds
/// nothing about the member. Hidden until a partner is signed (docs/CHANGE-ORDERS.md).
public enum CreditPartner {
    public static let name = ""
    public static let url = ""

    public static var link: URL? {
        guard !name.isEmpty, url.hasPrefix("https://"), let u = URL(string: url), u.query == nil else { return nil }
        return u
    }
}
