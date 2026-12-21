//! OAuth 2.0 sign-in helper for the desktop app (Gmail / Outlook).
//!
//! Opens the provider's authorization URL in the system browser. A tiny local HTTP
//! server listens on 127.0.0.1 for the redirect with the authorization code.
//! The code is exchanged for an access token, which is stored in the OS key store
//! via `crate::keystore::put` for use by mailwatch.
//!
//! Status: scaffolding. Replace the placeholder client IDs once the Google and
//! Microsoft app registrations are created for `com.projectrobz.sentinel-desktop`.
//!
//! Needs: the developer accounts and app registrations are the only remaining step.

use crate::keystore;
use serde_json::Value;
use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::time::Duration;

// MARK: - Provider definitions

#[derive(Debug, Clone, Copy)]
pub enum Provider {
    Gmail,
    Outlook,
}

impl Provider {
    pub fn name(&self) -> &'static str {
        match self {
            Self::Gmail => "Gmail",
            Self::Outlook => "Outlook",
        }
    }

    /// Placeholder client IDs, replace once app registrations exist.
    fn client_id(&self) -> &'static str {
        match self {
            Self::Gmail => "PLACEHOLDER_GOOGLE_DESKTOP_CLIENT_ID",
            Self::Outlook => "PLACEHOLDER_MICROSOFT_DESKTOP_CLIENT_ID",
        }
    }

    fn scopes(&self) -> &'static str {
        match self {
            Self::Gmail => "https://mail.google.com/ email profile",
            Self::Outlook => "https://graph.microsoft.com/Mail.Read offline_access email",
        }
    }

    // used by the IMAP connection, which waits for the OAuth client IDs (docs/MAIL.md)
    #[allow(dead_code)]
    pub fn imap_host(&self) -> &'static str {
        match self {
            Self::Gmail => "imap.gmail.com",
            Self::Outlook => "outlook.office365.com",
        }
    }

    fn token_url(&self) -> &'static str {
        match self {
            Self::Gmail => "https://oauth2.googleapis.com/token",
            Self::Outlook => "https://login.microsoftonline.com/common/oauth2/v2.0/token",
        }
    }

    fn auth_url(&self, redirect: &str, state: &str) -> String {
        match self {
            Self::Gmail => format!(
                "https://accounts.google.com/o/oauth2/v2/auth\
                 ?client_id={}&redirect_uri={}&response_type=code\
                 &scope={}&access_type=offline&prompt=consent&state={}",
                self.client_id(),
                urlenc(redirect),
                urlenc(self.scopes()),
                state
            ),
            Self::Outlook => format!(
                "https://login.microsoftonline.com/common/oauth2/v2.0/authorize\
                 ?client_id={}&redirect_uri={}&response_type=code\
                 &scope={}&state={}",
                self.client_id(),
                urlenc(redirect),
                urlenc(self.scopes()),
                state
            ),
        }
    }
}

fn urlenc(s: &str) -> String {
    s.chars()
        .map(|c| match c {
            'A'..='Z' | 'a'..='z' | '0'..='9' | '-' | '_' | '.' | '~' => c.to_string(),
            ' ' => "%20".to_string(),
            _ => format!("%{:02X}", c as u32),
        })
        .collect()
}

// MARK: - Sign-in flow

/// Errors from the OAuth sign-in.
#[derive(Debug)]
pub enum OAuthError {
    NotConfigured(&'static str),
    ListenFailed(String),
    Timeout,
    StateMismatch,
    NoCode,
    ExchangeFailed(String),
    KeyStoreFailed(String),
}

impl std::fmt::Display for OAuthError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotConfigured(p) =>
                write!(f, "{p} sign-in is not yet configured. The app registration for the desktop app needs to be set up once the Microsoft/Google developer accounts are in place."),
            Self::ListenFailed(e) => write!(f, "Could not start the local redirect server: {e}"),
            Self::Timeout => write!(f, "Sign-in timed out. Please try again."),
            Self::StateMismatch => write!(f, "OAuth state mismatch, possible CSRF. Try again."),
            Self::NoCode => write!(f, "No authorization code returned."),
            Self::ExchangeFailed(e) => write!(f, "Could not exchange the code for a token: {e}"),
            Self::KeyStoreFailed(e) => write!(f, "Could not save the token to the OS key store: {e}"),
        }
    }
}

/// Open a browser-based OAuth sign-in flow. Returns the email address on success.
/// The access token is stored in the OS key store under `mail.oauth.<provider>`.
pub fn sign_in(provider: Provider) -> Result<String, OAuthError> {
    // Reject placeholder credentials immediately.
    if provider.client_id().starts_with("PLACEHOLDER") {
        return Err(OAuthError::NotConfigured(provider.name()));
    }

    // Start a local HTTP server to receive the redirect.
    let listener = TcpListener::bind("127.0.0.1:0").map_err(|e| OAuthError::ListenFailed(e.to_string()))?;
    let port = listener.local_addr().map_err(|e| OAuthError::ListenFailed(e.to_string()))?.port();
    let redirect = format!("http://127.0.0.1:{port}/callback");

    // Generate a random state token for CSRF protection.
    let state: String = (0..16).map(|_| format!("{:02x}", rand_byte())).collect();

    let auth_url = provider.auth_url(&redirect, &state);

    // Open the URL in the system browser.
    crate::launch_browser(&auth_url).map_err(OAuthError::ListenFailed)?;

    // Wait up to 3 minutes for the callback using a background thread + channel.
    let (tx, rx) = std::sync::mpsc::channel();
    let listener2 = listener;
    std::thread::spawn(move || {
        if let Ok((stream, _)) = listener2.accept() {
            let _ = tx.send(stream);
        }
    });
    let mut stream = rx.recv_timeout(Duration::from_secs(180)).map_err(|_| OAuthError::Timeout)?;

    // Read the HTTP request to extract the query string.
    let mut reader = BufReader::new(&stream);
    let mut request_line = String::new();
    reader.read_line(&mut request_line).map_err(|_| OAuthError::NoCode)?;

    // Parse the query string from "GET /callback?code=...&state=... HTTP/1.1"
    let qs = request_line.split_whitespace().nth(1).unwrap_or("").split_once('?').map_or("", |x| x.1);
    let params: std::collections::HashMap<&str, &str> = qs.split('&').filter_map(|p| p.split_once('=')).collect();

    // Validate state before telling the browser anything: a forged callback must not see
    // "signed in successfully".
    let ok = params.get("state") == Some(&state.as_str());
    let body = if ok {
        "<html><body><h2>Sentinel: signed in successfully.</h2><p>You can close this tab.</p></body></html>"
    } else {
        "<html><body><h2>Sentinel: sign-in was not completed.</h2><p>Close this tab and try again from the app.</p></body></html>"
    };
    let _ = write!(
        stream,
        "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    if !ok {
        return Err(OAuthError::StateMismatch);
    }
    let code = params.get("code").ok_or(OAuthError::NoCode)?;

    // Exchange the code for an access token.
    let (token, email) = exchange_code(provider, code, &redirect)?;

    // Store in the OS key store.
    let key = format!("mail.oauth.{}", provider.name().to_lowercase());
    keystore::put(&key, &token).map_err(OAuthError::KeyStoreFailed)?;

    Ok(email)
}

fn exchange_code(provider: Provider, code: &str, redirect: &str) -> Result<(String, String), OAuthError> {
    let body = format!(
        "code={}&client_id={}&redirect_uri={}&grant_type=authorization_code",
        urlenc(code),
        provider.client_id(),
        urlenc(redirect)
    );
    let resp = ureq::post(provider.token_url())
        .set("content-type", "application/x-www-form-urlencoded")
        .send_string(&body)
        .map_err(|e| OAuthError::ExchangeFailed(e.to_string()))?;
    let mut buf = String::new();
    resp.into_reader().read_to_string(&mut buf).map_err(|e| OAuthError::ExchangeFailed(e.to_string()))?;
    let v: Value = serde_json::from_str(&buf).map_err(|e| OAuthError::ExchangeFailed(e.to_string()))?;
    let access_token = v["access_token"].as_str().ok_or_else(|| OAuthError::ExchangeFailed(buf.clone()))?.to_owned();

    // Fetch the email address.
    let email = fetch_email(provider, &access_token).unwrap_or_else(|_| "user@unknown".to_owned());
    Ok((access_token, email))
}

fn fetch_email(provider: Provider, token: &str) -> Result<String, String> {
    let url = match provider {
        Provider::Gmail => "https://www.googleapis.com/oauth2/v2/userinfo",
        Provider::Outlook => "https://graph.microsoft.com/v1.0/me",
    };
    let resp = ureq::get(url).set("authorization", &format!("Bearer {token}")).call().map_err(|e| e.to_string())?;
    let mut buf = String::new();
    resp.into_reader().read_to_string(&mut buf).map_err(|e| e.to_string())?;
    let v: Value = serde_json::from_str(&buf).map_err(|e| e.to_string())?;
    Ok(v["email"]
        .as_str()
        .or_else(|| v["mail"].as_str())
        .or_else(|| v["userPrincipalName"].as_str())
        .unwrap_or("unknown")
        .to_owned())
}

fn rand_byte() -> u8 {
    use std::time::{SystemTime, UNIX_EPOCH};
    static CTR: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let t = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0) as u64;
    let c = CTR.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    ((t.wrapping_add(c.wrapping_mul(6364136223846793005))) & 0xff) as u8
}

// Allow read_to_string
use std::io::Read;
