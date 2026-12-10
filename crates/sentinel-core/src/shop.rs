//! Shop Check: is this online store a scam storefront?
//!
//! Scam stores are mostly advertised on social media. They copy a brand's name, are days
//! or weeks old, promise impossible discounts, tell a "we're closing" story and push
//! payment methods with no buyer protection. This module scores a store from what the
//! page itself shows, on the device, inside the erasure gate like any message.
//!
//! Inputs ([`PageFacts`]): the page address, title, visible text (capped) and the hosts
//! that its checkout forms and links point to. The browser extension collects these only
//! on pages that look like a store. With only a link (a phone share, a pasted link) the
//! address signals still apply.
//!
//! Signals, strongest first:
//! - **Brand lookalike**: the address uses a known brand's name but is not one of the
//!   brand's sites (`yeti-clearance.shop`). Danger on a store page, with the brand's real
//!   site offered instead.
//! - **Reported**: enough independent Sentinel users reported this site as a scam
//!   (threshold intel, see `docs/SHOP-CHECK.md`). Danger.
//! - Payment only by methods with no buyer protection (Zelle, crypto, wire...).
//! - A "closing down / retiring" story; discounts of 70% or more; a contact address at a
//!   free mail provider; checkout on an unrelated site; countdown pressure; an address
//!   shaped like a throwaway (`outlet`, `clearance`, hyphens, cheap top-level domains).
//!
//! Not built yet: domain age (registration date through the oblivious relay) and the
//! lookalike watch of new certificates and registrations. The brand list here is a
//! starter list; it is to be signed and distributed like the institution registry.

use crate::item::{has_phrase, words};
use serde::{Deserialize, Serialize};

pub const MAX_TEXT: usize = 20_000;

/// What the extension sends for a page. Nothing here is kept after the check.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct PageFacts {
    pub url: String,
    #[serde(default)]
    pub title: String,
    #[serde(default)]
    pub text: String,
    /// Hosts that checkout forms and cart or payment links on the page point to.
    #[serde(default)]
    pub checkout_hosts: Vec<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ShopReason {
    BrandLookalike,
    ReportedByUsers,
    UnprotectedPaymentOnly,
    ClosingDownStory,
    ExtremeDiscount,
    FreeMailContact,
    CheckoutElsewhere,
    CountdownPressure,
    ThrowawayAddress,
}

impl ShopReason {
    pub fn points(self) -> u32 {
        match self {
            Self::BrandLookalike | Self::ReportedByUsers => 10,
            Self::UnprotectedPaymentOnly => 3,
            Self::ClosingDownStory | Self::ExtremeDiscount | Self::FreeMailContact | Self::CheckoutElsewhere => 2,
            Self::CountdownPressure | Self::ThrowawayAddress => 1,
        }
    }
    /// One line for the user. Never quotes the page.
    pub fn explain(self) -> &'static str {
        match self {
            Self::BrandLookalike => "uses a brand's name but is not the brand's website",
            Self::ReportedByUsers => "reported as a scam store by other Sentinel users",
            Self::UnprotectedPaymentOnly => {
                "asks for payment by methods with no buyer protection (Zelle, crypto, wire)"
            }
            Self::ClosingDownStory => "tells a \"closing down\" or \"retiring\" story, a common scam-store script",
            Self::ExtremeDiscount => "discounts of 70% or more",
            Self::FreeMailContact => "its contact address is a free email account",
            Self::CheckoutElsewhere => "checkout goes to a different, unrelated website",
            Self::CountdownPressure => "countdown or \"only today\" pressure",
            Self::ThrowawayAddress => "a web address typical of short-lived stores",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ShopLevel {
    Ok,
    Caution,
    Danger,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShopVerdict {
    pub level: ShopLevel,
    /// The page looked like a store (cart, checkout, prices).
    pub is_store: bool,
    pub reasons: Vec<ShopReason>,
    pub score: u32,
    /// The brand whose name the address copies, and its real website.
    pub brand: Option<String>,
    pub brand_site: Option<String>,
    /// The registrable domain checked (for reporting); no path or query.
    pub site: String,
    pub headline: String,
}
unsafe impl sentinel_erasure::Export for ShopVerdict {}

pub const DANGER_AT: u32 = 5;
pub const CAUTION_AT: u32 = 3;

// ------------------------------------------------------------------ brands

pub struct Brand {
    pub name: &'static str,
    /// Lower-case name tokens as they appear in web addresses.
    pub tokens: &'static [&'static str],
    /// The brand's own registrable domains.
    pub domains: &'static [&'static str],
    /// Common word or name: match only as a whole address part (`coach-outlet`), never
    /// inside a longer word (`coaching`).
    pub whole_word: bool,
}

/// Starter list: brands that scam stores copy most, with their main sites.
pub const BRANDS: &[Brand] = &[
    Brand { name: "Nike", tokens: &["nike"], domains: &["nike.com"], whole_word: false },
    Brand { name: "Adidas", tokens: &["adidas"], domains: &["adidas.com"], whole_word: false },
    Brand { name: "YETI", tokens: &["yeti"], domains: &["yeti.com"], whole_word: true },
    Brand { name: "Stanley", tokens: &["stanley1913", "stanleycup"], domains: &["stanley1913.com"], whole_word: false },
    Brand { name: "Lululemon", tokens: &["lululemon"], domains: &["lululemon.com"], whole_word: false },
    Brand { name: "Ray-Ban", tokens: &["rayban", "ray-ban"], domains: &["ray-ban.com"], whole_word: false },
    Brand { name: "Dyson", tokens: &["dyson"], domains: &["dyson.com"], whole_word: false },
    Brand { name: "Pandora", tokens: &["pandora"], domains: &["pandora.net"], whole_word: true },
    Brand { name: "Crocs", tokens: &["crocs"], domains: &["crocs.com"], whole_word: true },
    Brand { name: "Patagonia", tokens: &["patagonia"], domains: &["patagonia.com"], whole_word: true },
    Brand {
        name: "The North Face",
        tokens: &["thenorthface", "northface"],
        domains: &["thenorthface.com"],
        whole_word: false,
    },
    Brand { name: "UGG", tokens: &["ugg"], domains: &["ugg.com"], whole_word: true },
    Brand { name: "Le Creuset", tokens: &["lecreuset"], domains: &["lecreuset.com"], whole_word: false },
    Brand { name: "KitchenAid", tokens: &["kitchenaid"], domains: &["kitchenaid.com"], whole_word: false },
    Brand { name: "Coach", tokens: &["coach"], domains: &["coach.com"], whole_word: true },
    Brand { name: "Michael Kors", tokens: &["michaelkors"], domains: &["michaelkors.com"], whole_word: false },
    Brand { name: "Skechers", tokens: &["skechers"], domains: &["skechers.com"], whole_word: false },
    Brand { name: "New Balance", tokens: &["newbalance"], domains: &["newbalance.com"], whole_word: false },
    Brand { name: "HOKA", tokens: &["hoka"], domains: &["hoka.com"], whole_word: true },
    Brand { name: "Birkenstock", tokens: &["birkenstock"], domains: &["birkenstock.com"], whole_word: false },
    Brand { name: "Carhartt", tokens: &["carhartt"], domains: &["carhartt.com"], whole_word: false },
    Brand { name: "LEGO", tokens: &["lego"], domains: &["lego.com"], whole_word: true },
    Brand { name: "Walmart", tokens: &["walmart"], domains: &["walmart.com"], whole_word: false },
    Brand { name: "Costco", tokens: &["costco"], domains: &["costco.com"], whole_word: false },
    Brand { name: "Target", tokens: &["target"], domains: &["target.com"], whole_word: true },
    Brand { name: "The Home Depot", tokens: &["homedepot"], domains: &["homedepot.com"], whole_word: false },
    Brand { name: "Lowe's", tokens: &["lowes"], domains: &["lowes.com"], whole_word: true },
    Brand { name: "Kohl's", tokens: &["kohls"], domains: &["kohls.com"], whole_word: false },
    Brand { name: "Macy's", tokens: &["macys"], domains: &["macys.com"], whole_word: false },
    Brand { name: "Best Buy", tokens: &["bestbuy"], domains: &["bestbuy.com"], whole_word: false },
    Brand { name: "Amazon", tokens: &["amazon"], domains: &["amazon.com"], whole_word: true },
    Brand { name: "Apple", tokens: &["apple"], domains: &["apple.com"], whole_word: true },
];

/// Words scam stores attach to a brand name in their addresses.
const SHOP_AFFIXES: &[&str] = &[
    "outlet",
    "sale",
    "sales",
    "store",
    "shop",
    "official",
    "deals",
    "deal",
    "clearance",
    "discount",
    "factory",
    "us",
    "usa",
    "online",
    "mall",
    "club",
    "promo",
    "cheap",
    "store1",
    "vip",
];

const MULTI_SUFFIX: &[&str] =
    &["co.uk", "org.uk", "ac.uk", "com.au", "net.au", "co.nz", "com.br", "co.jp", "com.mx", "co.za", "com.cn", "co.in"];

const THROWAWAY_TLDS: &[&str] = &[
    "shop", "store", "top", "xyz", "online", "site", "buzz", "vip", "icu", "cfd", "sbs", "click", "bond", "today",
    "fun", "life", "cyou", "rest", "boutique", "sale",
];

const PROCESSORS: &[&str] = &[
    "shopify.com",
    "myshopify.com",
    "shop.app",
    "paypal.com",
    "stripe.com",
    "squareup.com",
    "square.link",
    "klarna.com",
    "afterpay.com",
    "affirm.com",
    "sezzle.com",
    "amazon.com",
    "apple.com",
    "google.com",
    "bigcommerce.com",
    "wix.com",
    "ecwid.com",
    "checkout.com",
    "adyen.com",
    "braintreegateway.com",
    "authorize.net",
];

const FREE_MAIL: &[&str] = &[
    "gmail.com",
    "yahoo.com",
    "outlook.com",
    "hotmail.com",
    "aol.com",
    "icloud.com",
    "proton.me",
    "protonmail.com",
    "qq.com",
    "163.com",
    "gmx.com",
    "mail.com",
    "yandex.com",
];

/// Host of a URL, lower-case, without `www.` and port.
pub fn host_of(url: &str) -> Option<String> {
    let lower = url.trim().to_ascii_lowercase();
    let rest = lower.strip_prefix("https://").or_else(|| lower.strip_prefix("http://")).unwrap_or(&lower);
    let host = rest.split(['/', '?', '#']).next()?.rsplit('@').next()?.split(':').next()?;
    let ok = host.contains('.')
        && host.split('.').all(|l| !l.is_empty() && l.chars().all(|c| c.is_ascii_alphanumeric() || c == '-'));
    ok.then(|| sentinel_trust::registry::normalize_domain(host))
}

/// The part of a host someone registers: `shop.example.co.uk` -> `example.co.uk`.
pub fn registrable(host: &str) -> String {
    let labels: Vec<&str> = host.split('.').collect();
    let n = labels.len();
    if n >= 3 && MULTI_SUFFIX.contains(&labels[n - 2..].join(".").as_str()) {
        return labels[n - 3..].join(".");
    }
    if n >= 2 {
        labels[n - 2..].join(".")
    } else {
        host.to_string()
    }
}

fn site_matches(host: &str, domains: &[&str]) -> bool {
    domains.iter().any(|d| host == *d || host.ends_with(&format!(".{d}")))
}

/// The brand an address copies, if any. A brand's own sites, and the same name on a
/// country domain (`nike.de`), do not count.
pub fn brand_lookalike(host: &str) -> Option<&'static Brand> {
    let reg = registrable(host);
    let name = reg.split('.').next().unwrap_or("");
    let tld = &reg[name.len()..];
    // everything left of the public suffix: subdomains and the registered name
    let left = &host[..host.len() - tld.len()];
    let parts: Vec<&str> = left.split(['.', '-']).filter(|p| !p.is_empty()).collect();
    let joined: String = left.chars().filter(|c| *c != '.' && *c != '-').collect();
    BRANDS.iter().find(|b| {
        if site_matches(host, b.domains) {
            return false;
        }
        let own_label = b.domains.iter().any(|d| d.split('.').next() == Some(name));
        let country = tld.trim_start_matches('.').len() == 2 || tld.matches('.').count() == 2;
        if own_label && country {
            return false;
        }
        b.tokens.iter().any(|t| {
            let t_plain: String = t.chars().filter(|c| *c != '-').collect();
            if b.whole_word {
                parts.iter().any(|p| {
                    *p == t_plain
                        || SHOP_AFFIXES.iter().any(|a| *p == format!("{t_plain}{a}") || *p == format!("{a}{t_plain}"))
                })
            } else {
                joined.contains(&t_plain)
            }
        })
    })
}

fn throwaway_address(host: &str) -> bool {
    let reg = registrable(host);
    let name = reg.split('.').next().unwrap_or("");
    let tld = reg.rsplit('.').next().unwrap_or("");
    let shaped = name.matches('-').count() >= 2
        || ["outlet", "clearance", "discount", "factory", "cheap", "promo", "deals"].iter().any(|w| name.contains(w));
    shaped || THROWAWAY_TLDS.contains(&tld)
}

fn max_percent_off(ws: &[String]) -> u32 {
    let mut best = 0;
    for (i, w) in ws.iter().enumerate() {
        let Ok(n) = w.parse::<u32>() else { continue };
        if !(1..=99).contains(&n) {
            continue;
        }
        let next = ws.get(i + 1).map(String::as_str);
        let prev = i.checked_sub(1).and_then(|j| ws.get(j)).map(String::as_str);
        let after = ws.get(i + 2).map(String::as_str);
        // "70 off" (from "70% off") or "save 70" / "up to 70"
        let off = next == Some("off") || (next == Some("percent") && after == Some("off"));
        let lead = matches!(prev, Some("save") | Some("to")) && matches!(next, Some("off") | Some("percent") | None)
            || prev == Some("save");
        if off || lead {
            best = best.max(n);
        }
    }
    best
}

fn is_store(ws: &[String], text: &str) -> bool {
    let cart = ["add to cart", "add to bag", "checkout", "buy now", "shop now", "shopping cart", "add to basket"]
        .iter()
        .any(|p| has_phrase(ws, p));
    let price = text.contains('$') || text.contains('€') || text.contains('£') || has_phrase(ws, "usd");
    cart && price
}

fn free_mail_contact(text: &str) -> bool {
    text.split(|c: char| c.is_whitespace() || "()<>[],;:\"'".contains(c)).any(|t| {
        let t = t.trim_end_matches('.').to_ascii_lowercase();
        t.split_once('@').is_some_and(|(u, d)| !u.is_empty() && FREE_MAIL.contains(&d))
    })
}

fn unprotected_payment_only(ws: &[String]) -> bool {
    let unsafe_pay = [
        "zelle",
        "venmo",
        "cash app",
        "cashapp",
        "bitcoin",
        "usdt",
        "crypto",
        "cryptocurrency",
        "wire transfer",
        "western union",
        "moneygram",
    ]
    .iter()
    .any(|p| has_phrase(ws, p));
    let protected = [
        "visa",
        "mastercard",
        "credit card",
        "debit card",
        "paypal",
        "apple pay",
        "google pay",
        "shop pay",
        "american express",
        "amex",
        "klarna",
        "afterpay",
    ]
    .iter()
    .any(|p| has_phrase(ws, p));
    let only =
        ["only accept", "only take", "payment only", "only via", "only through"].iter().any(|p| has_phrase(ws, p));
    unsafe_pay && (!protected || only)
}

fn closing_story(ws: &[String]) -> bool {
    [
        "closing down",
        "store closing",
        "going out of business",
        "retirement sale",
        "we are retiring",
        "i am retiring",
        "closing sale",
        "shutting down",
        "we are closing",
        "closing our store",
        "final days",
        "liquidation sale",
        "last day of business",
        "closing forever",
    ]
    .iter()
    .any(|p| has_phrase(ws, p))
}

fn countdown(ws: &[String]) -> bool {
    [
        "sale ends in",
        "ends in",
        "only today",
        "today only",
        "hurry",
        "selling fast",
        "limited time",
        "last chance",
        "left in stock",
    ]
    .iter()
    .any(|p| has_phrase(ws, p))
}

/// Score a page. `reported` holds intel fingerprints published by the relay.
pub fn analyze(p: &PageFacts, reported: &dyn Fn(&str) -> bool) -> ShopVerdict {
    let host = host_of(&p.url).unwrap_or_default();
    let site = registrable(&host);
    let text: String = p.text.chars().take(MAX_TEXT).collect();
    let all = format!("{} {}", p.title, text);
    let ws = words(&all);
    let store = !text.is_empty() && is_store(&ws, &all);
    let mut reasons = vec![];
    let brand = brand_lookalike(&host);
    if brand.is_some() {
        reasons.push(ShopReason::BrandLookalike);
    }
    if !site.is_empty() && reported(&site) {
        reasons.push(ShopReason::ReportedByUsers);
    }
    if throwaway_address(&host) {
        reasons.push(ShopReason::ThrowawayAddress);
    }
    if !text.is_empty() {
        if unprotected_payment_only(&ws) {
            reasons.push(ShopReason::UnprotectedPaymentOnly);
        }
        if closing_story(&ws) {
            reasons.push(ShopReason::ClosingDownStory);
        }
        if max_percent_off(&ws) >= 70 {
            reasons.push(ShopReason::ExtremeDiscount);
        }
        if free_mail_contact(&text) {
            reasons.push(ShopReason::FreeMailContact);
        }
        if countdown(&ws) {
            reasons.push(ShopReason::CountdownPressure);
        }
    }
    let elsewhere = p.checkout_hosts.iter().filter_map(|h| host_of(h)).any(|h| {
        let r = registrable(&h);
        r != site && !PROCESSORS.contains(&r.as_str())
    });
    if elsewhere {
        reasons.push(ShopReason::CheckoutElsewhere);
    }
    reasons.sort();
    let score: u32 = reasons.iter().map(|r| r.points()).sum();
    // A brand lookalike with only a link (no page) is a caution: the page may not be a store.
    let level = if reasons.contains(&ShopReason::ReportedByUsers)
        || (reasons.contains(&ShopReason::BrandLookalike) && (store || text.is_empty() && score > 10))
        || (store && score >= DANGER_AT)
    {
        ShopLevel::Danger
    } else if reasons.contains(&ShopReason::BrandLookalike) || score >= CAUTION_AT {
        ShopLevel::Caution
    } else {
        ShopLevel::Ok
    };
    let headline = match (level, brand) {
        (ShopLevel::Danger, Some(b)) => format!("Not the real {} store. Likely a scam shop.", b.name),
        (ShopLevel::Caution, Some(b)) => format!("Uses {}'s name but is not {}'s website.", b.name, b.name),
        (ShopLevel::Danger, None) if reasons.contains(&ShopReason::ReportedByUsers) => {
            "Reported as a scam store by other Sentinel users.".into()
        }
        (ShopLevel::Danger, None) => "This store shows the signs of a scam shop.".into(),
        (ShopLevel::Caution, None) => "Be careful buying here.".into(),
        (ShopLevel::Ok, _) => "No scam-store signs found.".into(),
    };
    ShopVerdict {
        level,
        is_store: store,
        score,
        brand: brand.map(|b| b.name.to_string()),
        brand_site: brand.map(|b| format!("https://www.{}", b.domains[0])),
        site,
        reasons,
        headline,
    }
}

// ------------------------------------------------------------------ threshold intel

/// The fingerprint a report and the published list use for a site. Keyed, so the
/// published list is not a readable list of addresses; the key rotates with the list.
pub fn intel_fingerprint(key: &[u8; 32], site: &str) -> String {
    hex::encode(&sentinel_trust::hmac256(key, &[b"sentinel-intel-shop/v1|", site.as_bytes()])[..16])
}

/// One device's report that a site is a scam store. Carries the site's fingerprint, the
/// week, and a signature by a key this device uses only for reports (not linked to its
/// other keys). No account, name or address.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IntelReport {
    pub fingerprint: String,
    pub week: u64,
    pub reporter: sentinel_trust::sig::PublicKey,
    pub sig: String,
}

fn report_message(fingerprint: &str, week: u64) -> String {
    format!("sentinel-intel-report/v1|{fingerprint}|{week}")
}

pub fn week_of(now: u64) -> u64 {
    now / (7 * 86_400)
}

impl IntelReport {
    pub fn sign(reporter: &sentinel_trust::sig::KeyPair, fingerprint: &str, now: u64) -> Self {
        let week = week_of(now);
        Self {
            fingerprint: fingerprint.into(),
            week,
            reporter: reporter.public.clone(),
            sig: reporter.sign(report_message(fingerprint, week)),
        }
    }
    pub fn verify(&self) -> bool {
        self.fingerprint.len() == 32
            && sentinel_trust::canonical_hex(&self.fingerprint)
            && sentinel_trust::sig::verify(&self.reporter, report_message(&self.fingerprint, self.week), &self.sig)
    }
}

/// What the relay publishes: the current key and the fingerprints reported by at least
/// `threshold` different reporters.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct IntelList {
    pub key: String,
    pub threshold: usize,
    pub fingerprints: Vec<String>,
}

// ------------------------------------------------------------------ evaluation

pub const LIBRARY: &str = include_str!("../testdata/shop-library.jsonl");
/// Never used for tuning; its rates are the estimate to report.
pub const HOLDOUT: &str = include_str!("../testdata/shop-holdout.jsonl");

#[derive(Clone, Debug, Default, Serialize)]
pub struct ShopEval {
    pub scams: usize,
    /// Scam stores shown the danger screen.
    pub stopped: usize,
    /// Scam stores shown at least a caution.
    pub flagged: usize,
    pub legit: usize,
    pub false_danger: usize,
    pub false_caution: usize,
    /// family -> (total, flagged)
    pub by_family: std::collections::BTreeMap<String, (usize, usize)>,
}

pub fn evaluate(library: &str) -> ShopEval {
    #[derive(Deserialize)]
    struct Row {
        label: String,
        family: String,
        page: PageFacts,
    }
    let mut e = ShopEval::default();
    for line in library.lines().filter(|l| !l.trim().is_empty()) {
        let r: Row = serde_json::from_str(line).expect("library row");
        let v = analyze(&r.page, &|_| false);
        if r.label == "scam" {
            e.scams += 1;
            e.stopped += (v.level == ShopLevel::Danger) as usize;
            e.flagged += (v.level != ShopLevel::Ok) as usize;
            let f = e.by_family.entry(r.family).or_default();
            f.0 += 1;
            f.1 += (v.level != ShopLevel::Ok) as usize;
        } else {
            e.legit += 1;
            e.false_danger += (v.level == ShopLevel::Danger) as usize;
            e.false_caution += (v.level == ShopLevel::Caution) as usize;
        }
    }
    e
}

#[cfg(test)]
mod tests {
    use super::*;

    fn page(url: &str, text: &str) -> PageFacts {
        PageFacts { url: url.into(), title: String::new(), text: text.into(), checkout_hosts: vec![] }
    }
    const STORE: &str = "Add to cart $19.99 Checkout";

    #[test]
    fn shop_library_rates() {
        // Tuning set: regression floor. Held-out set: printed, not asserted.
        let t = evaluate(LIBRARY);
        println!("tuning {t:?}");
        assert!(t.flagged * 100 >= t.scams * 85, "{t:?}");
        assert!(t.false_danger == 0 && t.false_caution * 100 <= t.legit * 5, "{t:?}");
        println!("holdout {:?}", evaluate(HOLDOUT));
    }

    #[test]
    fn lookalikes() {
        for (h, b) in [
            ("yeti-clearance.shop", Some("YETI")),
            ("www.nikeoutletstore.com", Some("Nike")),
            ("shop.lululemon-sale.top", Some("Lululemon")),
            ("coach-outlet.us", Some("Coach")),
            ("stanley1913-cups.com", Some("Stanley")),
            ("ugg.com", None),
            ("www.nike.com", None),
            ("nike.de", None),
            ("nike.shop", Some("Nike")),
            ("coachingpro.com", None),
            ("pineapple.com", None),
            ("targeting.io", None),
            ("legoland.com", None),
            ("dicks.com", None),
        ] {
            assert_eq!(brand_lookalike(h).map(|x| x.name), b, "{h}");
        }
    }

    #[test]
    fn registrable_domains() {
        assert_eq!(registrable("a.b.example.co.uk"), "example.co.uk");
        assert_eq!(registrable("shop.example.com"), "example.com");
        assert_eq!(host_of("HTTPS://WWW.Example.com:443/x?y"), Some("example.com".into()));
        assert_eq!(host_of("not a url"), None);
    }

    #[test]
    fn scam_store_vs_real_store() {
        let never = |_: &str| false;
        let scam = page(
            "https://cozyvalley-boutique.shop/",
            "We are closing our store after 20 years. Everything 80% off! Sale ends in 02:14:55. Add to cart $14.99. Questions: cozyvalley.help@gmail.com",
        );
        let v = analyze(&scam, &never);
        assert_eq!(v.level, ShopLevel::Danger, "{v:?}");
        assert!(v.reasons.contains(&ShopReason::ClosingDownStory));
        let real = page(
            "https://www.rei.com/product/1",
            "Add to cart $89.95. Free shipping over $50. Pay with Visa, Mastercard or PayPal.",
        );
        assert_eq!(analyze(&real, &never).level, ShopLevel::Ok);
        let yeti = page("https://yeti-clearance.shop/p", STORE);
        let v = analyze(&yeti, &never);
        assert_eq!((v.level, v.brand_site.as_deref()), (ShopLevel::Danger, Some("https://www.yeti.com")));
        // link only: the brand's name plus a throwaway address is enough; the name alone
        // is a caution, because the page (fan site, review) has not been seen
        assert_eq!(analyze(&page("https://yeti-clearance.shop/p", ""), &never).level, ShopLevel::Danger);
        assert_eq!(analyze(&page("https://yeti-fans.com/", ""), &never).level, ShopLevel::Caution);
        // a real retailer selling the brand is not a lookalike
        assert_eq!(analyze(&page("https://www.dickssportinggoods.com/yeti", STORE), &never).level, ShopLevel::Ok);
    }

    #[test]
    fn reported_sites_are_danger() {
        let key = [3u8; 32];
        let fp = intel_fingerprint(&key, "plainshop.com");
        let rep = |s: &str| intel_fingerprint(&key, s) == fp;
        let v = analyze(&page("https://www.plainshop.com/a", ""), &rep);
        assert_eq!(v.level, ShopLevel::Danger);
        assert_eq!(v.site, "plainshop.com");
    }

    #[test]
    fn payment_and_checkout_signals() {
        let ws = words("We only accept Zelle or Cash App. Visa coming soon.");
        assert!(unprotected_payment_only(&ws));
        assert!(!unprotected_payment_only(&words("Pay with Visa, PayPal or Zelle")));
        let mut p = page("https://example-store.com/", STORE);
        p.checkout_hosts = vec!["checkout.shopify.com".into()];
        assert!(!analyze(&p, &|_| false).reasons.contains(&ShopReason::CheckoutElsewhere));
        p.checkout_hosts = vec!["https://pay-secure-order.top/x".into()];
        assert!(analyze(&p, &|_| false).reasons.contains(&ShopReason::CheckoutElsewhere));
        assert_eq!(max_percent_off(&words("Up to 85% OFF today, save 10%")), 85);
        assert_eq!(max_percent_off(&words("100% cotton, 30 day returns")), 0);
    }
}
