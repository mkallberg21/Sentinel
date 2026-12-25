//! Member-facing branding as configuration.
//!
//! Every name, colour, font, support link and piece of copy a member sees comes from a
//! [`Branding`], never from code. The default is Sentinel by K6 Labs ([`sentinel_default`]).
//! Each tenant (an institution) has a [`TenantBranding`] whose `white_label_enabled` flag is
//! off unless set: while it is off the member sees Sentinel's branding, optionally with
//! "Offered by <institution>"; when it is on, the tenant's own branding replaces Sentinel's
//! completely. [`effective`] is the one function every surface (SDK screens, emails, hosted
//! pages, receipt display metadata) calls, so switching is a configuration change: no code
//! change and no app release.
//!
//! [`TenantBranding::validate`] refuses incomplete or unreadable branding before it is
//! used: colours must be `#RRGGBB` with WCAG AA contrast (4.5:1) for text on the background
//! and on the primary colour, links must be https, and every locale must have every
//! required string.

#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Strings every locale must define. Screens and emails use these keys.
pub const REQUIRED_COPY: [&str; 4] = ["tagline", "alert_title", "safe_route_prompt", "verified_title"];

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Colors {
    pub primary: String,
    /// Text and icons drawn on the primary colour.
    pub on_primary: String,
    pub background: String,
    pub text: String,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Support {
    pub url: Option<String>,
    pub phone: Option<String>,
    pub email: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Branding {
    pub product_name: String,
    pub company: String,
    /// How the product is named in one phrase, e.g. "Sentinel by K6 Labs".
    pub display_name: String,
    pub logo_url: Option<String>,
    pub colors: Colors,
    /// CSS font stack, or a font family name the app bundles.
    pub font_family: String,
    pub support: Support,
    /// Domain of hosted pages (enrollment, help), when the tenant hosts them.
    pub hosted_domain: Option<String>,
    /// Sender name on emails to members.
    pub email_from_name: String,
    pub default_locale: String,
    /// Locale (BCP 47, e.g. "en", "es") to the strings for that locale.
    pub copy: BTreeMap<String, BTreeMap<String, String>>,
}

/// A tenant's branding settings, as stored in its configuration file.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TenantBranding {
    /// Off by default: the member sees Sentinel by K6 Labs.
    #[serde(default)]
    pub white_label_enabled: bool,
    /// Shown as "Offered by ..." under Sentinel's branding while white label is off.
    #[serde(default)]
    pub offered_by: Option<String>,
    /// The tenant's own branding, used only while white label is on.
    #[serde(default)]
    pub branding: Option<Branding>,
}

/// What a member-facing surface renders.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Effective {
    pub white_label: bool,
    #[serde(flatten)]
    pub branding: Branding,
    pub offered_by: Option<String>,
}

fn copy(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
    pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect()
}

/// Sentinel by K6 Labs. Colours are the desktop app's (`desktop/ui/style.css`). Support
/// contacts are not set yet: K6 fills them in before launch.
pub fn sentinel_default() -> Branding {
    let mut c = BTreeMap::new();
    c.insert(
        "en".to_string(),
        copy(&[
            ("tagline", "Know who is really contacting you."),
            ("alert_title", "This may be a scam"),
            ("safe_route_prompt", "Contact them through the number or site you already trust."),
            ("verified_title", "Verified"),
        ]),
    );
    c.insert(
        "es".to_string(),
        copy(&[
            ("tagline", "Sepa quién le contacta de verdad."),
            ("alert_title", "Esto puede ser una estafa"),
            ("safe_route_prompt", "Comuníquese por el número o el sitio en los que ya confía."),
            ("verified_title", "Verificado"),
        ]),
    );
    Branding {
        product_name: "Sentinel".into(),
        company: "K6 Labs".into(),
        display_name: "Sentinel by K6 Labs".into(),
        logo_url: None,
        colors: Colors {
            primary: "#164e8c".into(),
            on_primary: "#ffffff".into(),
            background: "#ffffff".into(),
            text: "#111827".into(),
        },
        font_family: "system-ui, -apple-system, \"Segoe UI\", sans-serif".into(),
        support: Support { url: None, phone: None, email: None },
        hosted_domain: None,
        email_from_name: "Sentinel".into(),
        default_locale: "en".into(),
        copy: c,
    }
}

/// The branding a member sees for this tenant.
pub fn effective(t: &TenantBranding) -> Effective {
    match (&t.branding, t.white_label_enabled) {
        (Some(b), true) => Effective { white_label: true, branding: b.clone(), offered_by: None },
        _ => Effective { white_label: false, branding: sentinel_default(), offered_by: t.offered_by.clone() },
    }
}

/// One string for `locale`, falling back to the default locale.
pub fn text<'a>(b: &'a Branding, locale: &str, key: &str) -> Option<&'a str> {
    b.copy
        .get(locale)
        .and_then(|m| m.get(key))
        .or_else(|| b.copy.get(&b.default_locale).and_then(|m| m.get(key)))
        .map(String::as_str)
}

fn rgb(hex: &str) -> Option<[f64; 3]> {
    let h = hex.strip_prefix('#')?;
    if h.len() != 6 || !h.bytes().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    let v = |i: usize| u8::from_str_radix(&h[i..i + 2], 16).map(|x| x as f64 / 255.0).ok();
    Some([v(0)?, v(2)?, v(4)?])
}

fn luminance(c: [f64; 3]) -> f64 {
    let lin = |x: f64| if x <= 0.03928 { x / 12.92 } else { ((x + 0.055) / 1.055).powf(2.4) };
    0.2126 * lin(c[0]) + 0.7152 * lin(c[1]) + 0.0722 * lin(c[2])
}

/// WCAG contrast ratio between two `#RRGGBB` colours.
pub fn contrast(a: &str, b: &str) -> Option<f64> {
    let (la, lb) = (luminance(rgb(a)?), luminance(rgb(b)?));
    let (hi, lo) = if la > lb { (la, lb) } else { (lb, la) };
    Some((hi + 0.05) / (lo + 0.05))
}

fn https(u: &str) -> bool {
    u.strip_prefix("https://").is_some_and(|r| !r.is_empty() && !r.contains(char::is_whitespace))
}

fn hostname(h: &str) -> bool {
    !h.is_empty()
        && h.len() <= 253
        && h.contains('.')
        && h.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && l.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')
                && !l.starts_with('-')
        })
}

impl Branding {
    /// Every problem with this branding, as plain sentences; empty when usable.
    pub fn problems(&self) -> Vec<String> {
        let mut p = Vec::new();
        for (what, v, max) in [
            ("product name", &self.product_name, 40),
            ("company", &self.company, 80),
            ("display name", &self.display_name, 80),
            ("email sender name", &self.email_from_name, 60),
            ("font family", &self.font_family, 200),
        ] {
            if v.trim().is_empty() || v.chars().count() > max {
                p.push(format!("{what} must be 1 to {max} characters"));
            }
        }
        let c = &self.colors;
        for (what, v) in
            [("primary", &c.primary), ("on_primary", &c.on_primary), ("background", &c.background), ("text", &c.text)]
        {
            if rgb(v).is_none() {
                p.push(format!("colour {what} must be #RRGGBB"));
            }
        }
        for (what, a, b) in
            [("text on background", &c.text, &c.background), ("on_primary on primary", &c.on_primary, &c.primary)]
        {
            if let Some(r) = contrast(a, b) {
                if r < 4.5 {
                    p.push(format!("{what} contrast is {r:.2}:1; at least 4.5:1 is needed"));
                }
            }
        }
        for (what, u) in [("logo", &self.logo_url), ("support link", &self.support.url)] {
            if let Some(u) = u {
                if !https(u) {
                    p.push(format!("{what} must be an https link"));
                }
            }
        }
        if let Some(h) = &self.hosted_domain {
            if !hostname(h) {
                p.push("hosted domain must be a host name such as help.example.com".into());
            }
        }
        if !self.copy.contains_key(&self.default_locale) {
            p.push(format!("no strings for the default locale {}", self.default_locale));
        }
        for (loc, m) in &self.copy {
            for k in REQUIRED_COPY {
                if m.get(k).is_none_or(|v| v.trim().is_empty()) {
                    p.push(format!("locale {loc} is missing \"{k}\""));
                }
            }
        }
        p
    }
}

impl TenantBranding {
    /// Problems that stop this configuration being used. A white-label tenant must give a
    /// complete branding with a support link, because Sentinel's would no longer be shown.
    pub fn validate(&self) -> Result<(), Vec<String>> {
        let mut p = Vec::new();
        if let Some(o) = &self.offered_by {
            if o.trim().is_empty() || o.chars().count() > 80 {
                p.push("offered_by must be 1 to 80 characters".into());
            }
        }
        match (&self.branding, self.white_label_enabled) {
            (None, true) => p.push("white label is on but no branding is given".into()),
            (Some(b), on) => {
                p.extend(b.problems());
                if on && b.support.url.is_none() {
                    p.push("a white-label tenant needs its own support link".into());
                }
            }
            (None, false) => {}
        }
        if p.is_empty() {
            Ok(())
        } else {
            Err(p)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lakeside() -> Branding {
        let mut b = sentinel_default();
        b.product_name = "Lakeside Shield".into();
        b.company = "Lakeside Credit Union".into();
        b.display_name = "Lakeside Shield".into();
        b.colors.primary = "#0b6e4f".into();
        b.support.url = Some("https://lakeside.example/help".into());
        b.email_from_name = "Lakeside Shield".into();
        for m in b.copy.values_mut() {
            m.insert("tagline".into(), "Lakeside Shield checks who is contacting you.".into());
        }
        b
    }

    #[test]
    fn the_default_is_sentinel_and_valid() {
        let d = sentinel_default();
        assert!(d.problems().is_empty(), "{:?}", d.problems());
        let e = effective(&TenantBranding::default());
        assert!(!e.white_label);
        assert_eq!(e.branding.display_name, "Sentinel by K6 Labs");
        assert_eq!(text(&e.branding, "es", "alert_title"), Some("Esto puede ser una estafa"));
        assert_eq!(
            text(&e.branding, "fr", "alert_title"),
            Some("This may be a scam"),
            "falls back to the default locale"
        );
    }

    #[test]
    fn white_label_replaces_sentinel_completely_only_when_on() {
        let off = TenantBranding {
            white_label_enabled: false,
            offered_by: Some("Lakeside Credit Union".into()),
            branding: Some(lakeside()),
        };
        assert!(off.validate().is_ok());
        let e = effective(&off);
        assert_eq!((e.white_label, e.branding.product_name.as_str()), (false, "Sentinel"));
        assert_eq!(e.offered_by.as_deref(), Some("Lakeside Credit Union"));

        let on = TenantBranding { white_label_enabled: true, ..off };
        let e = effective(&on);
        assert!(e.white_label && e.offered_by.is_none());
        let shown = serde_json::to_string(&e).unwrap();
        assert!(!shown.contains("Sentinel") && !shown.contains("K6"), "{shown}");
    }

    #[test]
    fn unusable_branding_is_refused() {
        let mut b = lakeside();
        b.colors.text = "#bbbbbb".into(); // pale grey on white
        b.colors.primary = "green".into();
        b.logo_url = Some("http://lakeside.example/logo.png".into());
        b.copy.get_mut("es").unwrap().remove("alert_title");
        b.support.url = None;
        let t = TenantBranding { white_label_enabled: true, offered_by: None, branding: Some(b) };
        let p = t.validate().unwrap_err().join("; ");
        for want in [
            "contrast",
            "colour primary",
            "logo must be an https",
            "locale es is missing \"alert_title\"",
            "own support link",
        ] {
            assert!(p.contains(want), "{want}: {p}");
        }
        let empty = TenantBranding { white_label_enabled: true, offered_by: None, branding: None };
        assert!(empty.validate().is_err());
    }

    #[test]
    fn contrast_matches_wcag() {
        assert!((contrast("#000000", "#ffffff").unwrap() - 21.0).abs() < 1e-9);
        assert!((contrast("#ffffff", "#ffffff").unwrap() - 1.0).abs() < 1e-9);
        assert!(contrast("#ffffff", "#164e8c").unwrap() > 4.5, "the default button text is readable");
    }

    #[test]
    fn unknown_fields_are_refused() {
        assert!(serde_json::from_str::<TenantBranding>(r#"{"white_label_enabled":true,"colour":"red"}"#).is_err());
        let t: TenantBranding = serde_json::from_str("{}").unwrap();
        assert!(!t.white_label_enabled, "off unless set");
    }
}
