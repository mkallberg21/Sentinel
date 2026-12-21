import AuthenticationServices
import Foundation
import SentinelKit

/// OAuth 2.0 sign-in helper for Gmail and Outlook.
/// Presents `ASWebAuthenticationSession` with the provider's authorization URL,
/// exchanges the code for tokens, and stores the access token in the Keychain
/// (via SentinelService's secret store).
///
/// Status: scaffolding. The app needs:
///   - A Google Cloud project with the iOS client ID registered for `com.projectrobz.sentinel`
///     (console.cloud.google.com → APIs & Services → Credentials)
///   - A Microsoft Entra app registration with the redirect URI
///     `msauth.com.projectrobz.sentinel://auth`
///     (portal.azure.com → App registrations)
///
/// Both require the Apple Developer account to generate the app bundle's signing certificate
/// before the providers will accept redirect URIs for `com.projectrobz.sentinel`.
///
/// Once the credentials are in place, replace the placeholder client IDs below.
@MainActor
public final class OAuthMailHelper: NSObject, ASWebAuthenticationPresentationContextProviding {

    public static let shared = OAuthMailHelper()

    // MARK: - Provider definitions

    public enum Provider: String, CaseIterable {
        case gmail
        case outlook

        public var displayName: String {
            switch self {
            case .gmail: return "Gmail"
            case .outlook: return "Outlook / Microsoft 365"
            }
        }

        /// Placeholder client IDs — replace once the developer accounts are set up.
        var clientID: String {
            switch self {
            case .gmail:    return "PLACEHOLDER_GOOGLE_CLIENT_ID.apps.googleusercontent.com"
            case .outlook:  return "PLACEHOLDER_MICROSOFT_CLIENT_ID"
            }
        }

        var scopes: [String] {
            switch self {
            case .gmail:    return ["https://mail.google.com/"]
            case .outlook:  return ["https://graph.microsoft.com/Mail.Read", "offline_access"]
            }
        }

        /// IMAP/SMTP server for use as the mailbox host after sign-in.
        var imapHost: String {
            switch self {
            case .gmail:    return "imap.gmail.com"
            case .outlook:  return "outlook.office365.com"
            }
        }

        var authorizationURL: URL? {
            switch self {
            case .gmail:
                var c = URLComponents(string: "https://accounts.google.com/o/oauth2/v2/auth")!
                c.queryItems = [
                    URLQueryItem(name: "client_id",             value: clientID),
                    URLQueryItem(name: "redirect_uri",          value: redirectURI),
                    URLQueryItem(name: "response_type",         value: "code"),
                    URLQueryItem(name: "scope",                 value: scopes.joined(separator: " ")),
                    URLQueryItem(name: "access_type",           value: "offline"),
                    URLQueryItem(name: "prompt",                value: "consent"),
                ]
                return c.url
            case .outlook:
                var c = URLComponents(string: "https://login.microsoftonline.com/common/oauth2/v2.0/authorize")!
                c.queryItems = [
                    URLQueryItem(name: "client_id",             value: clientID),
                    URLQueryItem(name: "redirect_uri",          value: redirectURI),
                    URLQueryItem(name: "response_type",         value: "code"),
                    URLQueryItem(name: "scope",                 value: scopes.joined(separator: " ")),
                ]
                return c.url
            }
        }

        var redirectURI: String {
            switch self {
            case .gmail:    return "com.projectrobz.sentinel:/oauth2callback"
            case .outlook:  return "msauth.com.projectrobz.sentinel://auth"
            }
        }

        var callbackScheme: String {
            switch self {
            case .gmail:    return "com.projectrobz.sentinel"
            case .outlook:  return "msauth.com.projectrobz.sentinel"
            }
        }
    }

    // MARK: - Sign-in flow

    public enum OAuthError: Error, LocalizedError {
        case notConfigured(Provider)
        case authCancelled
        case noCode
        case exchangeFailed(String)

        public var errorDescription: String? {
            switch self {
            case .notConfigured(let p):
                return "\(p.displayName) sign-in is not yet configured. The app registration for com.projectrobz.sentinel needs to be set up with \(p.rawValue == "gmail" ? "Google" : "Microsoft") once the Apple Developer account is in place."
            case .authCancelled:
                return "Sign-in was cancelled."
            case .noCode:
                return "No authorization code returned."
            case .exchangeFailed(let m):
                return "Could not get a mail access token: \(m)"
            }
        }
    }

    /// Start the OAuth sign-in flow for a mail provider. On success, returns the email address.
    /// The access token is stored in `service.secrets` under `sentinel.mail.oauth.\(provider.rawValue)`.
    public func signIn(provider: Provider, service: SentinelService) async throws -> String {
        // Reject placeholder credentials immediately (developer account not set up yet).
        guard !provider.clientID.hasPrefix("PLACEHOLDER") else {
            throw OAuthError.notConfigured(provider)
        }
        guard let authURL = provider.authorizationURL else {
            throw OAuthError.notConfigured(provider)
        }

        // Open the browser-based sign-in sheet.
        let code = try await withCheckedThrowingContinuation { (cont: CheckedContinuation<String, Error>) in
            let session = ASWebAuthenticationSession(
                url: authURL,
                callbackURLScheme: provider.callbackScheme
            ) { callbackURL, error in
                if let error {
                    if (error as? ASWebAuthenticationSessionError)?.code == .canceledLogin {
                        cont.resume(throwing: OAuthError.authCancelled)
                    } else {
                        cont.resume(throwing: OAuthError.exchangeFailed(error.localizedDescription))
                    }
                    return
                }
                guard let url = callbackURL,
                      let code = URLComponents(url: url, resolvingAgainstBaseURL: false)?
                          .queryItems?.first(where: { $0.name == "code" })?.value else {
                    cont.resume(throwing: OAuthError.noCode)
                    return
                }
                cont.resume(returning: code)
            }
            session.presentationContextProvider = self
            session.prefersEphemeralWebBrowserSession = true
            session.start()
        }

        // Exchange the code for tokens.
        let (email, token) = try await exchangeCode(code, provider: provider)

        // Store the token and configure the mailbox.
        try? service.secrets.set("sentinel.mail.oauth.\(provider.rawValue)", token)
        service.mailAccount = SentinelService.MailAccount(host: provider.imapHost, user: email)
        // For XOAUTH2, we pass the token as the password in the IMAP connection.
        service.setMailPassword(token)
        return email
    }

    private func exchangeCode(_ code: String, provider: Provider) async throws -> (email: String, token: String) {
        let tokenURL: URL
        var params: [String: String]
        switch provider {
        case .gmail:
            tokenURL = URL(string: "https://oauth2.googleapis.com/token")!
            params = [
                "code": code, "client_id": provider.clientID,
                "redirect_uri": provider.redirectURI, "grant_type": "authorization_code",
            ]
        case .outlook:
            tokenURL = URL(string: "https://login.microsoftonline.com/common/oauth2/v2.0/token")!
            params = [
                "code": code, "client_id": provider.clientID,
                "redirect_uri": provider.redirectURI, "grant_type": "authorization_code",
                "scope": provider.scopes.joined(separator: " "),
            ]
        }
        var req = URLRequest(url: tokenURL)
        req.httpMethod = "POST"
        req.httpBody = params.map { "\($0.key)=\($0.value)" }.joined(separator: "&").data(using: .utf8)
        req.setValue("application/x-www-form-urlencoded", forHTTPHeaderField: "content-type")
        let (data, _) = try await URLSession.shared.data(for: req)
        guard let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              let accessToken = obj["access_token"] as? String else {
            throw OAuthError.exchangeFailed(String(decoding: data, as: UTF8.self))
        }
        // Fetch the email address from the user-info endpoint.
        let email = await fetchEmail(token: accessToken, provider: provider) ?? "unknown@\(provider.imapHost)"
        return (email, accessToken)
    }

    private func fetchEmail(token: String, provider: Provider) async -> String? {
        let url: URL
        switch provider {
        case .gmail:   url = URL(string: "https://www.googleapis.com/oauth2/v2/userinfo")!
        case .outlook: url = URL(string: "https://graph.microsoft.com/v1.0/me")!
        }
        var req = URLRequest(url: url)
        req.setValue("Bearer \(token)", forHTTPHeaderField: "authorization")
        guard let (data, _) = try? await URLSession.shared.data(for: req),
              let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else { return nil }
        return obj["email"] as? String ?? obj["mail"] as? String ?? obj["userPrincipalName"] as? String
    }

    // MARK: - ASWebAuthenticationPresentationContextProviding

    nonisolated public func presentationAnchor(for session: ASWebAuthenticationSession) -> ASPresentationAnchor {
        // Return the first available window (called on a non-main thread by the system).
        DispatchQueue.main.sync {
            UIApplication.shared.connectedScenes
                .compactMap { $0 as? UIWindowScene }
                .flatMap { $0.windows }
                .first { $0.isKeyWindow } ?? UIWindow()
        }
    }
}
