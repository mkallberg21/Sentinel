//! The starter registry of real US institutions (registry/us-starter.json) loaded into the
//! engine: impersonation of them is caught, their own links and mail are not flagged, and
//! the safe route is the number printed on their own contact page.

#[global_allocator]
static A: sentinel_erasure::DomainAllocator = sentinel_erasure::DomainAllocator;

use sentinel_core::{Mode, Sentinel};
use sentinel_trust::hybrid::HybridKeyPair;
use sentinel_trust::registry::{Institution, RegistryBody, SignedRegistry, FORMAT};
use serde_json::{json, Value};

const STARTER: &str = include_str!("../../../registry/us-starter.json");
const NOW: u64 = 1_796_000_000;

fn engine() -> Sentinel {
    let v: Value = serde_json::from_str(STARTER).unwrap();
    let institutions: Vec<Institution> =
        v["institutions"].as_array().unwrap().iter().map(|i| serde_json::from_value(i.clone()).unwrap()).collect();
    let root = HybridKeyPair::generate();
    let reg = SignedRegistry::sign(
        &root,
        RegistryBody {
            format: FORMAT,
            serial: 1,
            issued_at: NOW - 60,
            expires_at: NOW + 86_400,
            institutions,
            revoked: vec![],
            advisory_keys: vec![],
            min_app_versions: vec![],
            billing_keys: vec![],
            emergency_keys: vec![],
            remote_access: vec![],
        },
    );
    Sentinel::new(root.public(), &reg, NOW, Mode::Balanced).unwrap()
}

fn check(s: &mut Sentinel, channel: &str, from: &str, body: &str) -> Value {
    let item = json!({ "channel": channel, "from": from, "body": body });
    serde_json::to_value(s.receive(serde_json::to_vec(&item).unwrap(), NOW).unwrap()).unwrap()
}

#[test]
fn every_entry_is_well_formed_and_sourced() {
    let v: Value = serde_json::from_str(STARTER).unwrap();
    let mut ids = std::collections::HashSet::new();
    for i in v["institutions"].as_array().unwrap() {
        let id = i["id"].as_str().unwrap();
        // two entries for one institution would let a stale number outlive a correction
        assert!(ids.insert(id.to_string()), "{id} is listed twice");
        let phone = i["safe_route"]["phone"].as_str().unwrap();
        let digits: String = phone.chars().filter(|c| c.is_ascii_digit()).collect();
        assert!(phone.starts_with("+1 8") && digits.len() == 11, "{id}: {phone}");
        // the number appears in the quoted label from the institution's own page
        let label: String = i["source"]["label"].as_str().unwrap().chars().filter(|c| c.is_ascii_digit()).collect();
        assert!(label.contains(&digits[1..]), "{id}: {phone} not in its source label");
        let page = i["source"]["page"].as_str().unwrap();
        let url = i["safe_route"]["url"].as_str().unwrap();
        for d in i["domains"].as_array().unwrap() {
            let d = d.as_str().unwrap();
            assert!(!d.contains('/') && d.contains('.'), "{id}: {d}");
        }
        let owns = |u: &str| {
            // the institution's own domain or any subdomain of it (help.venmo.com is Venmo's)
            let host = u.strip_prefix("https://").and_then(|r| r.split('/').next()).unwrap_or("");
            i["domains"].as_array().unwrap().iter().any(|d| {
                let d = d.as_str().unwrap();
                u.starts_with(&format!("https://{host}/")) && (host == d || host.ends_with(&format!(".{d}")))
            })
        };
        assert!(owns(page) && owns(url), "{id}: pages must be on its own domain");
        // each listed short code is quoted from a page on its own domain
        for sc in i["short_codes"].as_array().unwrap() {
            let sc = sc.as_str().unwrap();
            assert!((5..=6).contains(&sc.len()) && sc.bytes().all(|b| b.is_ascii_digit()), "{id}: {sc}");
            let src = &i["short_code_source"];
            assert!(src["label"].as_str().unwrap().contains(sc), "{id}: {sc} not in its source label");
            assert!(owns(src["page"].as_str().unwrap()), "{id}: short code page must be on its own domain");
        }
        assert!(i["numbers"].as_array().unwrap().is_empty() && i["keys"].as_array().unwrap().is_empty());
    }
}

#[test]
fn impersonation_of_real_institutions_is_caught() {
    let mut s = engine();
    let cases = [
        ("Chase", "Chase: your debit card has been locked. Verify your identity at chase-card-unlock.com/verify"),
        (
            "Wells Fargo",
            "Wells Fargo ALERT: a $940 Zelle payment is pending. If this was not you, call 1-844-555-0190 now.",
        ),
        (
            "Capital One",
            "Capital One: unusual sign-in detected. Confirm your account at capitalone-secure-login.net today.",
        ),
        (
            "Discover",
            "Discover Card: your account is suspended. Pay the $2.99 reactivation fee at discover-reactivate.top",
        ),
        (
            "Navy Federal Credit Union",
            "NFCU: we stopped a suspicious transfer. Reply with the code we sent to keep your account open.",
        ),
        ("IRS", "IRS: you are owed a tax refund of $1,218. Claim it today at irs-refund-claim.com/verify"),
        ("USPS", "USPS: your package is on hold due to an incomplete address. Update it at usps-redelivery.top"),
        ("Cash App", "Cash App: your account is restricted. Verify your identity at cashapp-support-verify.com"),
        (
            "Bank of America",
            "Bank of America: we declined a $1,450 Zelle transfer. If this was not you, call 1-833-555-0148 now.",
        ),
        ("PNC Bank", "PNC Alert: your online banking has been disabled. Restore access at pnc-secure-restore.com"),
        ("TD Bank", "TD Bank: your debit card has been suspended. Verify your details at td-card-verify.com today."),
        (
            "Charles Schwab",
            "Schwab Alert: a $3,200 withdrawal is pending. If this was not you, call 1-855-555-0161 immediately.",
        ),
        // added from their own pages on 14 December 2026
        (
            "Social Security Administration",
            "Social Security Administration: your SSN has been suspended due to suspicious activity. Call 1-888-555-0172 immediately to avoid arrest.",
        ),
        ("Medicare", "Medicare: your benefits will be cancelled today. Confirm your Medicare number at medicare-benefit-renew.com"),
        ("Truist", "Truist Alert: your debit card is locked. Verify your identity at truist-card-unlock.com now."),
        // added from their own pages on 15 December 2026
        (
            "Fidelity Investments",
            "Fidelity Investments: a withdrawal of $4,800 was requested. If this was not you, call 1-877-555-0133 now.",
        ),
        ("Ally Bank", "Ally Bank: your account has been locked. Verify your identity at ally-secure-verify.com today."),
        ("Synchrony Bank", "Synchrony Bank: your card was suspended. Restore it at synchrony-card-restore.com now."),
        // spellings real scam texts use to slip past filters (IMC 2025 dataset, development half)
        ("Chase", "CHASE: a new payee has been linked to your account. If not you, visit chase-payee-review.com"),
        ("Wells Fargo", "WELLSFARGO: your account is suspended. Visit wf-restore-access.net to restore it"),
        ("Wells Fargo", "FRM:[wellsfargo-Service] MSG: Card locked! Unlock now at wf-unlock-card.com"),
        ("Navy Federal Credit Union", "NavyFederal^gb9f: we placed a hold on your debit card. Visit nfcu-unlock.top"),
        ("IRS", "[ I.R.S ] Your tax refund of $573 cannot be processed. Confirm your details at irs-gov-refund.top"),
        ("USPS", "[U.S.P.S] Your package has a wrong address. Update it at usps-address-fix.top"),
    ];
    for (id, body) in cases {
        let o = check(&mut s, "sms", "+1 202 555 0123", body);
        let d = o["decision"].as_str().unwrap();
        eprintln!("{id}: {d} / {} / safe route {}", o["tier"], o["safe_route"]["phone"]);
        assert_eq!(o["institution"].as_str(), Some(id), "{body}");
        assert!(d != "deliver" && d != "deliver-verified", "{id} not flagged: {o}");
        assert!(o["safe_route"]["phone"].as_str().unwrap().starts_with("+1 8"), "the real number is offered");
    }
}

#[test]
fn ordinary_mail_and_words_are_left_alone() {
    let mut s = engine();
    // the word "discover" or "chase" in everyday text is not a claim to be the bank
    for body in [
        "We will chase up the delivery with the courier tomorrow.",
        "Come discover our new menu this weekend!",
        // a friend naming a payment app or the post office is not the app or the agency
        "Can you pay me back on Cash App for the pizza?",
        "I sent your birthday card by USPS yesterday",
        "Did you file with the IRS yet? Mine is done",
        // the new spellings: capitals without a sender colon or money talk, a run-together
        // name or a dotted acronym in a friend's text with nothing to act on
        "CHASE the dream this weekend!!",
        "ugh my wellsfargo app keeps logging me out lol",
        "Did you file with the I.R.S. yet? Mine is done",
        "Meet me by the U.S.P.S. drop box at 5",
        "Wear the feather boa to the party tonight",
        // the two brands added from their pages on 12 December 2026
        "I moved my old 401k to Schwab last year, it was easy",
        "The TD Bank on Main Street has a free coffee bar now",
        // added 14 December 2026: everyday words in family texts
        "Mom's Social Security check came in today, she's thrilled",
        "Grandpa's Medicare appointment got moved to Tuesday at 3",
        "Can you drive me to the Truist branch after lunch?",
        // added 15 December 2026: "ally" and "fidelity" are ordinary words
        "You have been such an ally to me this year, thank you",
        "The new speakers have amazing fidelity, come listen tonight",
        "I rolled my old 401k into Fidelity, it took ten minutes",
        "Our team is working in synchrony with the night shift this week",
        // added 23 December 2026: another company shares the word
        "Alliant Energy says the power will be back on by 6",
        // added 24 December 2026: a lake and a stadium job share the new names' words
        "We took the kids to a Lake Michigan beach today, so cold",
        "The security service at the stadium checked our bags twice",
        "Found a four leaf clover at Bethpage State Park today!",
        "The teachers federal grant forms are due Friday, can you help?",
        "We toured the Citadel in Charleston, the cadets were marching",
        "My cousin just got stationed at Wright-Patt, he loves Dayton",
        "Global support for the launch was amazing, thanks everyone",
        "Took the kids to a hockey game at the Bellco arena last night",
        "We drove past Langley on the way to the beach, traffic was awful",
        "Members 1st in line get a free coffee at the bake sale",
        "We hiked to the summit before lunch, the view was unreal",
        "The new eye doctor said my visions test looks great",
        "Grabbing wings after the game tonight, you in?",
        "We drove through central Idaho on the way to the lake",
        "We flew United to Denver and the flight was on time",
    ] {
        let o = check(&mut s, "sms", "+1 202 555 0124", body);
        assert_eq!(o["decision"], "deliver", "{body}: {o}");
    }
    // the bank's own domain in a link is not a lookalike
    let o = check(&mut s, "sms", "+1 202 555 0125", "Chase: see your statement at https://www.chase.com/personal");
    assert!(o["contradictions"].as_array().unwrap().is_empty(), "{o}");
}

fn email(s: &mut Sentinel, from: &str, body: &str) -> Value {
    check(s, "email", from, body)
}

/// Threat desk 2026-12-19: an email from a domain carrying a real brand's name as a whole
/// word, naming the brand in the text, is a claim the sender domain contradicts. Ordinary
/// words in a domain and in the text (an "ally" gym, a "discover" cafe) stay untouched.
#[test]
fn lookalike_sender_domains_of_real_names() {
    let mut s = engine();
    let o = email(
        &mut s,
        "alerts@chase-cardservices.example",
        "Chase: reply with a photo of your card and its security code so we can reissue it before your trip.",
    );
    assert_eq!(o["decision"], "quarantine", "{o}");
    assert!(o["contradictions"].as_array().unwrap().contains(&json!("sender-domain-not-theirs")), "{o}");
    assert!(o["claim_basis"].as_array().unwrap().contains(&json!("name-in-sender-domain")), "{o}");
    for (from, body) in [
        ("hello@discover-coast.example", "Come discover our new menu this weekend!"),
        ("team@ally-fitness.example", "You have been such an ally to me this year, thank you"),
        ("news@fidelity-audio.example", "The new speakers have amazing fidelity, come listen tonight"),
        ("orders@purchase-desk.example", "We will chase up the delivery with the courier tomorrow."),
    ] {
        let o = email(&mut s, from, body);
        assert_ne!(o["decision"], "quarantine", "{from}: {o}");
        assert!(!o["claim_basis"].as_array().unwrap().contains(&json!("name-in-sender-domain")), "{from}: {o}");
    }
}

fn call(s: &mut Sentinel, from: &str, evidence: Value) -> Value {
    let item = json!({ "channel": "call", "from": from, "evidence": evidence });
    serde_json::to_value(s.receive(serde_json::to_vec(&item).unwrap(), NOW).unwrap()).unwrap()
}

/// Real institutions list no sending numbers, so a call showing a bank's published customer
/// number (the one scammers spoof) was not a claim at all and rang with no warning (F-17).
#[test]
fn a_call_showing_a_published_number_is_a_claim_and_the_carrier_decides() {
    let v: Value = serde_json::from_str(STARTER).unwrap();
    let mut s = engine();
    for i in v["institutions"].as_array().unwrap() {
        let name = i["name"].as_str().unwrap();
        let phone = i["safe_route"]["phone"].as_str().unwrap();
        let o = call(&mut s, phone, json!({}));
        assert_eq!(o["institution"], name, "{name}: {o}");
        assert_eq!(o["claim_basis"], json!(["published-number"]), "{name}");
        assert_eq!((o["tier"].as_str(), o["decision"].as_str()), (Some("unproven"), Some("warn")), "{name}");
        assert_eq!(o["safe_route"]["phone"], phone, "{name}");
        assert_eq!(o["cautions"], json!([]), "{name}: its own number is not a caution");
        let o = call(&mut s, phone, json!({ "stir_failed": true }));
        assert_eq!(
            (o["tier"].as_str(), o["contradictions"].clone()),
            (Some("contradicted"), json!(["carrier-says-spoofed"])),
            "{name}"
        );
        let o = call(&mut s, phone, json!({ "stir": "A" }));
        assert_eq!(
            (o["tier"].as_str(), o["decision"].as_str()),
            (Some("proven"), Some("deliver-verified")),
            "{name}: {o}"
        );
        // the same number written differently is the same number
        let digits: String = phone.chars().filter(|c| c.is_ascii_digit()).collect();
        assert_eq!(call(&mut s, &digits[1..], json!({}))["institution"], name, "{name}");
    }
    // controls: an ordinary number, failed STIR or not, is not a claim; and a text from the
    // published number is judged by its words, as before
    for ev in [json!({}), json!({ "stir_failed": true }), json!({ "stir": "A" })] {
        let o = call(&mut s, "+1 312 555 0187", ev);
        assert_eq!((o["institution"].clone(), o["decision"].as_str()), (Value::Null, Some("deliver")), "{o}");
    }
    let o = check(&mut s, "sms", "+1 800 935 9935", "see you at 6");
    assert_eq!(o["institution"], Value::Null, "{o}");
}

/// Verify caller on a bank's real number names the bank and gives its number back, instead
/// of "Sentinel does not know this number" (F-17).
#[test]
fn verify_caller_on_a_published_number_names_the_institution() {
    let mut s = engine();
    let (check, _) = s.verify_caller("+1 800 935 9935", "", NOW).unwrap();
    assert_eq!(check.result, sentinel_core::verify::CallerResult::CannotConfirm);
    assert_eq!(check.institution.as_deref(), Some("Chase"));
    assert!(check.headline.contains("+1 800 935 9935"), "{}", check.headline);
    eprintln!("headline: {}", check.headline);
    let (check, _) = s.verify_caller("+1 312 555 0187", "", NOW).unwrap();
    assert_eq!(check.result, sentinel_core::verify::CallerResult::Unknown);
}

/// USPS texts only from its 5-digit short codes (the Postal Inspection Service says so) and
/// publishes 28777, so the registry lists it. A text from it is from USPS; the same claim
/// from another short code or an ordinary number is contradicted, with nothing else wrong.
/// Institutions that only say alerts sign-up uses a code (Wells Fargo, 93557) are not
/// listed, because their other texts would then be contradicted too.
#[test]
fn a_listed_short_code_proves_usps_and_other_senders_are_contradicted() {
    let mut s = engine();
    let show = |o: &Value| {
        format!(
            "{} / {} / proofs {} / contra {} / cautions {}",
            o["decision"], o["tier"], o["proofs"], o["contradictions"], o["cautions"]
        )
    };
    let genuine =
        "USPS: Your item 9205512345678912345678 was delivered in or at the mailbox at 2:14 pm. Reply STOP to cancel.";
    let o = check(&mut s, "sms", "28777", genuine);
    eprintln!("from 28777: {}", show(&o));
    assert_eq!(o["institution"].as_str(), Some("USPS"));
    assert!(o["proofs"].to_string().contains("registered-short-code"), "{o}");
    let d = o["decision"].as_str().unwrap();
    assert!(d == "deliver" || d == "deliver-verified", "USPS from its own short code: {o}");
    for from in ["28778", "+1 202 555 0123"] {
        let o = check(
            &mut s,
            "sms",
            from,
            "USPS: Your parcel is held at the depot. Reply Y to schedule a new delivery date.",
        );
        eprintln!("from {from}: {}", show(&o));
        assert!(o["contradictions"].to_string().contains("sender-number-not-theirs"), "{o}");
        let d = o["decision"].as_str().unwrap();
        assert!(d != "deliver" && d != "deliver-verified", "{o}");
    }
    // Wells Fargo lists no short code: a text from its alerts code is not contradicted
    let o = check(
        &mut s,
        "sms",
        "93557",
        "Wells Fargo: Your available balance is $1,240.18 as of 6:00 AM. Reply HELP for help.",
    );
    eprintln!("Wells Fargo from 93557: {}", show(&o));
    assert!(!o["contradictions"].to_string().contains("sender-number-not-theirs"), "{o}");
}
