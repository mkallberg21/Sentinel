//! Sample registry and the worked example from the solution design, as runnable checks.
//! Used by the test suite and by `sentinel demo`. All institutions, numbers and domains
//! here are fictional (`.example` domains, 555 numbers).

use crate::beacon::BeaconPublisher;
use crate::chain::WINDOW_SECS;
use crate::engine::{Action, ActionKind, Decision, Intervention, Mode, Sentinel};
use crate::item::{Channel, Communication, Evidence, Stir};
use crate::origin::{Contradiction, ProofKind, Tier};
use crate::stage::Stage;
use sentinel_trust::hybrid::HybridKeyPair;
use sentinel_trust::pass::{RecipientBinding, SenderPass};
use sentinel_trust::registry::{Institution, InstitutionKind, RegistryBody, SafeRoute, SignedRegistry};
use sentinel_trust::sig::KeyPair;
use sentinel_trust::Reason;
use serde::Serialize;

pub struct Fixture {
    pub root: HybridKeyPair,
    pub harbor_key: KeyPair,
    /// Signs threat advisories; listed in the registry.
    pub advisory_key: KeyPair,
    pub registry: SignedRegistry,
}

pub fn institutions(harbor_key: &KeyPair) -> Vec<Institution> {
    vec![
        Institution {
            id: "harbor-financial".into(),
            name: "Harbor Financial".into(),
            aliases: vec!["Harbor".into(), "HFCU".into()],
            kind: InstitutionKind::CreditUnion,
            numbers: vec!["+1 800 555 0142".into()],
            short_codes: vec!["42742".into()],
            domains: vec!["harborfinancial.example".into()],
            safe_route: SafeRoute { phone: "+1 800 555 0142".into(), url: "https://harborfinancial.example".into() },
            keys: vec![harbor_key.public.clone()],
            beacon_url: Some("https://beacon.harborfinancial.example/v1".into()),
            emergency_keys: vec![],
            agents: vec![],
        },
        Institution {
            id: "summit-card".into(),
            name: "Summit Card Services".into(),
            aliases: vec!["Summit Card".into()],
            kind: InstitutionKind::CardIssuer,
            numbers: vec!["+1 888 555 0177".into()],
            short_codes: vec![],
            domains: vec!["summitcard.example".into()],
            safe_route: SafeRoute { phone: "+1 888 555 0177".into(), url: "https://summitcard.example".into() },
            keys: vec![KeyPair::generate().public],
            beacon_url: None,
            emergency_keys: vec![],
            agents: vec![],
        },
        Institution {
            id: "lakeside-pay".into(),
            name: "Lakeside Pay".into(),
            aliases: vec![],
            kind: InstitutionKind::PaymentApp,
            numbers: vec![],
            short_codes: vec!["52900".into()],
            domains: vec!["lakesidepay.example".into()],
            safe_route: SafeRoute { phone: "+1 877 555 0190".into(), url: "https://lakesidepay.example".into() },
            keys: vec![KeyPair::generate().public],
            beacon_url: None,
            emergency_keys: vec![],
            agents: vec![],
        },
    ]
}

pub fn fixture(now: u64) -> Fixture {
    let root = HybridKeyPair::generate();
    let harbor_key = KeyPair::generate();
    let advisory_key = KeyPair::generate();
    let body = RegistryBody {
        format: sentinel_trust::registry::FORMAT,
        serial: 1,
        issued_at: now.saturating_sub(86_400),
        expires_at: now + 30 * 86_400,
        institutions: institutions(&harbor_key),
        revoked: vec![],
        advisory_keys: vec![advisory_key.public.clone()],
        min_app_versions: vec![],
        billing_keys: vec![],
        emergency_keys: vec![],
        remote_access: vec![],
    };
    let registry = SignedRegistry::sign(&root, body);
    Fixture { root, harbor_key, advisory_key, registry }
}

#[derive(Clone, Debug, Serialize)]
pub struct Check {
    pub id: String,
    pub what: String,
    pub expected: String,
    pub actual: String,
    pub pass: bool,
}

fn check(out: &mut Vec<Check>, id: &str, what: &str, expected: impl std::fmt::Debug, actual: impl std::fmt::Debug) {
    let (e, a) = (format!("{expected:?}"), format!("{actual:?}"));
    out.push(Check { id: id.into(), what: what.into(), pass: e == a, expected: e, actual: a });
}

fn json(c: &Communication) -> Vec<u8> {
    serde_json::to_vec(c).unwrap()
}

fn comm(channel: Channel, from: &str, body: &str) -> Communication {
    Communication {
        channel,
        from: from.into(),
        to: "+1 555 0123".into(),
        display_name: String::new(),
        subject: String::new(),
        body: body.into(),
        evidence: Evidence::default(),
    }
}

/// 2:00 pm on a fixed day, inside one chain window.
pub const T0: u64 = 20_000 * WINDOW_SECS + 14 * 60;

/// S9 acceptance: the guardian receives the 2:14 alert, and nothing it receives or shows
/// carries content, numbers or names from the worked example.
fn guardian_checks(
    out: &mut Vec<Check>,
    g: &mut crate::guardian::GuardianInbox,
    link: &crate::guardian::GuardianLink,
    posted: &[crate::guardian::Envelope],
) {
    use crate::guardian::{describe, AlertKind};
    let opened: Vec<_> = posted.iter().map(|e| g.open(e)).collect();
    check(out, "W3", "guardian: every alert opens and verifies", true, opened.iter().all(|r| r.is_ok()));
    let alerts: Vec<_> = opened.into_iter().flatten().collect();
    check(out, "W3", "guardian: pairing codes match on both devices", g.pairing_code(), Some(link.pairing_code()));
    let held = alerts.iter().find(|a| a.kind == AlertKind::ActionHeld);
    check(
        out,
        "W3",
        "guardian: 2:14 alert says a link was paused at the ask stage",
        Some((Some(ActionKind::OpenLink), Some(Stage::Ask), T0 + 14 * 60)),
        held.map(|a| (a.action, a.stage, a.minute)),
    );
    // everything the guardian's device holds: what it decrypted, and the text it shows
    // (numbers in an alert are counts and a minute; the type has no field for anything else)
    fn strings(v: &serde_json::Value, out: &mut String) {
        match v {
            serde_json::Value::String(s) => out.push_str(s),
            serde_json::Value::Array(a) => a.iter().for_each(|x| strings(x, out)),
            serde_json::Value::Object(o) => o.iter().for_each(|(k, x)| {
                out.push_str(k);
                strings(x, out)
            }),
            _ => {}
        }
    }
    let mut seen = String::new();
    for a in &alerts {
        strings(&serde_json::to_value(a).unwrap(), &mut seen);
        seen.push_str(&describe(a));
    }
    let forbidden =
        ["Harbor", "harbor", "555", "0142", "0199", "0100", "0123", "unusual", "YES", "verify", "http", "example"];
    let leaked: Vec<&str> = forbidden.iter().copied().filter(|f| seen.contains(f)).collect();
    check(out, "W3", "guardian: no content, numbers or names reach the guardian", Vec::<&str>::new(), leaked);
    let sizes: std::collections::BTreeSet<usize> = posted.iter().map(|e| e.ct.len()).collect();
    check(out, "W3", "guardian: every sealed alert is the same size", 1usize, sizes.len());
}

/// Run the worked example and the control cases. Every check must pass.
pub fn run() -> Vec<Check> {
    let mut out = Vec::new();
    let f = fixture(T0);
    let mut s = Sentinel::new(f.root.public(), &f.registry, T0, Mode::Balanced).expect("engine");
    let my_secret = [0x5a; 32];
    s.enroll("harbor-financial", my_secret).unwrap();
    // S9: a family guardian paired in person before the day starts
    let mut guardian = crate::guardian::GuardianInbox::generate();
    let mut link = crate::guardian::GuardianLink::from_uri(&guardian.pairing_uri()).expect("pairing link");
    let mut posted = vec![link.paired(T0)];
    let mut harbor = BeaconPublisher::new(
        "harbor-financial",
        KeyPair::from_secret_hex(&f.harbor_key.secret_hex_dev_only()).unwrap(),
    );

    // 2:02 pm, text from a long code
    let t = T0 + 2 * 60;
    let o = s
        .receive(
            json(&comm(Channel::Sms, "+1 555 0199", "Harbor Financial: unusual activity, reply YES or call 555-0100.")),
            t,
        )
        .expect("settle");
    posted.extend(link.on_item(&o, t));
    check(&mut out, "W1", "2:02 text claims Harbor Financial", Some("Harbor Financial"), o.institution.as_deref());
    check(&mut out, "W1", "2:02 text: claim contradicted", Tier::Contradicted, o.tier);
    check(
        &mut out,
        "W1",
        "2:02 text: why",
        vec![Contradiction::SenderNumberNotTheirs, Contradiction::CallbackNotTheirs],
        o.contradictions.clone(),
    );
    check(&mut out, "W1", "2:02 text: stages", vec![Stage::Pretext, Stage::Contact], o.stages.clone());
    check(&mut out, "W1", "2:02 text: not delivered", Decision::Quarantine, o.decision);
    check(
        &mut out,
        "W1",
        "2:02 text: safe route offered",
        Some("+1 800 555 0142"),
        o.safe_route.as_ref().map(|r| r.phone.as_str()),
    );
    check(
        &mut out,
        "W1",
        "2:02 text: erasure verified before settling",
        true,
        o.receipt.report.verified && o.receipt.verify(),
    );

    // Harbor's beacon: other customers contacted, not this one
    for i in 0..500u32 {
        let mut k = [0u8; 32];
        k[..4].copy_from_slice(&i.to_be_bytes());
        harbor.record(&k, Channel::Call, "+18005550142", T0 + 8 * 60);
    }
    let t = T0 + 9 * 60;
    s.add_beacon(&harbor.publish(t)).expect("beacon signed by a listed key");

    // 2:09 pm, a call that shows Harbor's real number (spoofed)
    let o = s.receive(json(&comm(Channel::Call, "+1 800 555 0142", "")), t).unwrap();
    posted.extend(link.on_item(&o, t));
    check(&mut out, "W2", "2:09 call claims Harbor by its number", Some("Harbor Financial"), o.institution.as_deref());
    check(
        &mut out,
        "W2",
        "2:09 call: beacon says Harbor did not call",
        Some(crate::beacon::BeaconResult::NotConfirmed),
        o.beacon,
    );
    check(&mut out, "W2", "2:09 call: contradicted", Tier::Contradicted, o.tier);
    check(&mut out, "W2", "2:09 call: rings with a warning (Balanced)", Decision::Warn, o.decision);
    check(&mut out, "W2", "2:09 call: linked to the 2:02 text", (2usize, 2usize), (o.chain.events, o.chain.channels));

    // 2:14 pm, the caller asks the user to open a link
    let t = T0 + 14 * 60;
    let a = s
        .check_action(
            &Action { kind: ActionKind::OpenLink, target: "https://harbor-secure-login.example/verify".into() },
            t,
        )
        .unwrap();
    check(&mut out, "W3", "2:14 link: chain reached the ask stage", true, a.chain.stages.contains(&Stage::Ask));
    check(&mut out, "W3", "2:14 link: held", Intervention::Hold, a.intervention);
    check(
        &mut out,
        "W3",
        "2:14 link: verified Harbor number offered",
        Some("+1 800 555 0142"),
        a.safe_route.as_ref().map(|r| r.phone.as_str()),
    );
    check(&mut out, "W3", "2:14 link: guardian alert (tier only)", true, a.guardian_alert);
    posted.extend(link.on_action(ActionKind::OpenLink, &a, t));
    guardian_checks(&mut out, &mut guardian, &link, &posted);

    // controls: genuine contact must not be blocked
    let t = T0 + 20 * 60;
    harbor.record(&my_secret, Channel::Call, "+18005550142", t);
    s.add_beacon(&harbor.publish(t)).unwrap();
    let o = s.receive(json(&comm(Channel::Call, "+18005550142", "")), t + 10).unwrap();
    check(&mut out, "C1", "real Harbor call: beacon confirms", Some(crate::beacon::BeaconResult::Confirmed), o.beacon);
    check(&mut out, "C1", "real Harbor call: verified", Decision::DeliverVerified, o.decision);
    let mut mis_signed = comm(Channel::Call, "+1 800 555 0142", "");
    mis_signed.evidence.stir_failed = true;
    let o = s.receive(json(&mis_signed), t + 12).unwrap();
    check(
        &mut out,
        "C1",
        "real Harbor call the carrier failed to verify: beacon outranks it, kept as a caution",
        (Decision::DeliverVerified, vec![Contradiction::CarrierSaysSpoofed]),
        (o.decision, o.cautions.clone()),
    );

    let mut email = comm(
        Channel::Email,
        "alerts@harborfinancial.example",
        "Your statement is ready https://click.mailtrack.example/abc",
    );
    email.subject = "Harbor Financial statement".into();
    email.evidence.dkim_domain = Some("harborfinancial.example".into());
    email.evidence.dmarc_pass = true;
    let o = s.receive(json(&email), t + 20).unwrap();
    check(
        &mut out,
        "C2",
        "real Harbor email (DKIM aligned): verified",
        (Tier::Proven, Decision::DeliverVerified),
        (o.tier, o.decision),
    );
    check(
        &mut out,
        "C2",
        "tracking link kept as a caution, not a contradiction",
        vec![Contradiction::LinkNotTheirs],
        o.cautions.clone(),
    );

    // spoof of Harbor's own address: the provider's DMARC check failed for the domain.
    // A device not enrolled with Harbor (no beacon to ask), so DMARC is the only signal.
    let mut fresh = Sentinel::new(f.root.public(), &f.registry, t, Mode::Balanced).expect("engine");
    let mut spoof = comm(Channel::Email, "alerts@harborfinancial.example", "Payment received. Thank you.");
    spoof.subject = "Harbor Financial".into();
    spoof.evidence.dmarc_fail = true;
    let o = fresh.receive(json(&spoof), t + 22).unwrap();
    check(
        &mut out,
        "C10",
        "email from Harbor's own domain failing DMARC: contradicted, not delivered",
        (Tier::Contradicted, vec![Contradiction::OwnDomainFailedDmarc], Decision::Quarantine),
        (o.tier, o.contradictions.clone(), o.decision),
    );
    spoof.evidence.dmarc_fail = false;
    let o = fresh.receive(json(&spoof), t + 24).unwrap();
    check(
        &mut out,
        "C10",
        "control: same email with no DMARC result: unproven, delivered with a caution",
        (Tier::Unproven, Decision::Warn),
        (o.tier, o.decision),
    );

    // a call showing Harbor's own number, on the same un-enrolled device: the carrier's
    // STIR/SHAKEN check is the only signal
    let mut call = comm(Channel::Call, "+1 800 555 0142", "");
    call.evidence.stir_failed = true;
    let o = fresh.receive(json(&call), t + 26).unwrap();
    check(
        &mut out,
        "C11",
        "call on Harbor's number that the carrier says is spoofed: contradicted",
        (Tier::Contradicted, vec![Contradiction::CarrierSaysSpoofed], Decision::Warn),
        (o.tier, o.contradictions.clone(), o.decision),
    );
    call.evidence.stir_failed = false;
    call.evidence.stir = Some(Stir::A);
    let o = fresh.receive(json(&call), t + 28).unwrap();
    check(
        &mut out,
        "C11",
        "control: carrier attests the caller may use Harbor's number (A): proven",
        (Tier::Proven, vec![ProofKind::StirA], Decision::DeliverVerified),
        (o.tier, o.proofs.clone(), o.decision),
    );

    // threat desk 2026-12-18 (operator-run vishing kit): its texts warn of a pending
    // charge, a blocked sign-in, a changed password or an outgoing transfer and ask for
    // a YES or NO reply, with no link and no number; such a text is a claim to be the
    // institution, not a mention. A fresh engine, so only this signal can speak
    let mut kit = Sentinel::new(f.root.public(), &f.registry, t, Mode::Balanced).expect("engine");
    let bait = "Summit Card Services: an outgoing transfer of $2,950.00 is scheduled for today. Reply NO to cancel it.";
    let o = kit.receive(json(&comm(Channel::Sms, "+1 555 0175", bait)), t + 29).unwrap();
    check(
        &mut out,
        "VK1",
        "kit reply bait naming Summit from an unlisted number: a claim, contradicted, held",
        (Tier::Contradicted, vec![Contradiction::SenderNumberNotTheirs], Decision::Quarantine),
        (o.tier, o.contradictions.clone(), o.decision),
    );
    let genuine = "Lakeside Pay: your password was changed. If this was not you, reply NO.";
    let o = kit.receive(json(&comm(Channel::Sms, "52900", genuine)), t + 29).unwrap();
    check(
        &mut out,
        "VK1",
        "control: the same kind of alert from Lakeside's registered short code: verified",
        (Tier::Proven, Decision::DeliverVerified),
        (o.tier, o.decision),
    );
    let friend = "My password was changed on the game account, can you reply when you are free?";
    let o = kit.receive(json(&comm(Channel::Sms, "+1 555 0111", friend)), t + 29).unwrap();
    check(
        &mut out,
        "VK1",
        "control: the same words with no institution named: delivered",
        Decision::Deliver,
        o.decision,
    );

    let mut passed =
        comm(Channel::Email, "notices@harbor-mail.example", "Harbor Financial: your new card has shipped.");
    passed.to = "pat@example.com".into();
    passed.evidence.sender_pass =
        Some(SenderPass::issue(&f.harbor_key, "harbor-financial", &RecipientBinding::Enrolled(&my_secret), "email", t));
    let o = s.receive(json(&passed), t + 30).unwrap();
    check(
        &mut out,
        "C3",
        "Sender Pass: proven",
        (Tier::Proven, vec![ProofKind::SenderPass]),
        (o.tier, o.proofs.clone()),
    );
    let o = s.receive(json(&passed), t + 40).unwrap();
    check(
        &mut out,
        "C3",
        "same pass replayed: refused",
        (Some(sentinel_trust::Reason::Replayed), Decision::Quarantine),
        (o.pass_refusal, o.decision),
    );

    let o = s.receive(json(&comm(Channel::Sms, "+1 555 0111", "See you at lunch")), t + 50).unwrap();
    check(&mut out, "C4", "ordinary text: delivered", (Tier::NoClaim, Decision::Deliver), (o.tier, o.decision));

    let a = s
        .check_action(
            &Action { kind: ActionKind::OpenLink, target: "https://harborfinancial.example/login".into() },
            t + 60,
        )
        .unwrap();
    check(&mut out, "C5", "opening Harbor's real site: allowed", Intervention::Allow, a.intervention);

    let o = s.receive(b"{not json".to_vec(), t + 70).unwrap();
    check(
        &mut out,
        "C6",
        "unreadable item: held, still erased",
        (Decision::Hold, true),
        (o.decision, o.receipt.report.verified),
    );

    // the on-device model: a scam with no institution claim and none of the word-list
    // stages is still flagged; a plain personal text is not
    let o = s
        .receive(
            json(&comm(
                Channel::Sms,
                "+1 555 0177",
                "Hey its me, got a new phone. Can u send money for a bill, pay u back friday",
            )),
            t + 75,
        )
        .unwrap();
    check(
        &mut out,
        "C8",
        "model flags a scam the word list misses: warned",
        // only the Ask stage: the word-list scam pattern alone would have delivered it
        (true, vec![Stage::Ask], Decision::Warn),
        (o.model_flag, o.stages.clone(), o.decision),
    );
    let o = s.receive(json(&comm(Channel::Sms, "+1 555 0178", "Practice moved to 6, bring water")), t + 76).unwrap();
    check(
        &mut out,
        "C9",
        "control: plain personal text delivered",
        (false, Decision::Deliver),
        (o.model_flag, o.decision),
    );

    // threat desk 2026-12-17 (GhostBroker, sideloaded through a fake investment
    // platform): an unproven message that asks to sideload an app or switch on
    // accessibility or screen sharing is warned about; a fresh engine, so only this
    // signal can speak
    let mut fresh = Sentinel::new(f.root.public(), &f.registry, t, Mode::Balanced).expect("engine");
    let lure = "Install the trading app from https://northwind-ex.example/app.apk, it is not on the Play \
                Store yet so allow installs from unknown sources.";
    let o = fresh.receive(json(&comm(Channel::Chat, "Mia", lure)), t + 77).unwrap();
    check(&mut out, "DT1", "sideload lure in a chat: warned", (Tier::NoClaim, Decision::Warn), (o.tier, o.decision));
    let steps = "Once the app is installed, open settings, turn on accessibility for it and allow screen sharing.";
    let o = fresh.receive(json(&comm(Channel::Chat, "Mia", steps)), t + 78).unwrap();
    check(&mut out, "DT1", "accessibility and screen-sharing steps: warned", Decision::Warn, o.decision);
    let o = fresh
        .receive(json(&comm(Channel::Chat, "Sam", "Did you install the new game yet? Level 3 is hard")), t + 79)
        .unwrap();
    check(&mut out, "DT2", "control: install alone in a chat is delivered", Decision::Deliver, o.decision);
    let mut notice = comm(
        Channel::Email,
        "news@harborfinancial.example",
        "We will never send you an apk file or ask you to turn on accessibility or share your screen.",
    );
    notice.subject = "Staying safe with the Harbor Financial app".into();
    notice.evidence.dkim_domain = Some("harborfinancial.example".into());
    notice.evidence.dmarc_pass = true;
    let o = fresh.receive(json(&notice), t + 80).unwrap();
    check(
        &mut out,
        "DT2",
        "control: proven Harbor notice naming the same steps: verified",
        (Tier::Proven, Decision::DeliverVerified),
        (o.tier, o.decision),
    );

    s.mode = Mode::Fortress;
    let o = s.receive(json(&comm(Channel::Call, "+1 555 0122", "")), t + 80).unwrap();
    check(&mut out, "C7", "Fortress: unknown caller silenced", Decision::Silence, o.decision);
    s.mode = Mode::Balanced;

    // 3:09 pm and later: the window key is destroyed and nothing links any more
    let later = T0 + 2 * WINDOW_SECS + 60;
    let o = s.receive(json(&comm(Channel::Sms, "+1 555 0199", "Harbor Financial: call 555-0100")), later).unwrap();
    check(&mut out, "W4", "after two windows: earlier events unlinkable", 1usize, o.chain.events);
    let (ok, failed) = s.shreds();
    check(&mut out, "W4", "epoch keys destroyed and read back as zero", (true, 0u64), (ok >= 1, failed));

    let all_verified = s.receipts().all(|r| r.verify() && r.report.verified && r.report.residue_bytes == 0);
    check(&mut out, "S8", "every receipt signed and verified, zero residue", true, all_verified);
    verify_caller_checks(&mut out, &f);
    advisory_checks(&mut out, &f);
    reported_number_checks(&mut out, &f);
    reported_sender_checks(&mut out, &f);
    chat_and_report_checks(&mut out, &f);
    safe_code_checks(&mut out, &f);
    agent_checks(&mut out, &f);
    resilience_checks(&mut out);
    lookalike_sender_checks(&mut out, &f);
    out
}

/// Threat desk 2026-12-19 (travel identity-verification breach, Malwarebytes Labs, 18
/// December 2026): a follow-up email from a domain that carries the institution's name
/// ("summitcard-travel.example") asks for a photo of the card and its security code, with
/// no link and no number. It names the institution, so it is a claim and the sender domain
/// contradicts it. Controls: the genuine institution, a domain that only contains the name
/// inside a longer word, and a domain carrying the name in an email that does not name it.
fn lookalike_sender_checks(out: &mut Vec<Check>, f: &Fixture) {
    use crate::origin::ClaimBasis;
    let t = T0 + 55 * 60;
    let ask = "Summit Card travel desk: your passport details were exposed in a travel site breach. \
               Reply to this email with a photo of your card and its security code so we can reissue it.";
    let mut s = Sentinel::new(f.root.public(), &f.registry, T0, Mode::Balanced).expect("engine");
    let o = s.receive(json(&comm(Channel::Email, "travel@summitcard-travel.example", ask)), t).unwrap();
    check(
        out,
        "LS1",
        "lookalike sender domain naming Summit Card: held, sender domain not theirs",
        (Decision::Quarantine, true, true),
        (
            o.decision,
            o.contradictions.contains(&Contradiction::SenderDomainNotTheirs),
            o.claim_basis.contains(&ClaimBasis::NameInSenderDomain),
        ),
    );
    let mut genuine = comm(
        Channel::Email,
        "service@summitcard.example",
        "Travelling soon? Add a travel notice in the Summit Card app. We never ask for your security code.",
    );
    genuine.evidence.dkim_domain = Some("summitcard.example".into());
    genuine.evidence.dmarc_pass = true;
    let mut s = Sentinel::new(f.root.public(), &f.registry, T0, Mode::Balanced).expect("engine");
    let o = s.receive(json(&genuine), t + 1).unwrap();
    check(out, "LS1", "control: genuine Summit Card email still verified", Decision::DeliverVerified, o.decision);
    let mut s = Sentinel::new(f.root.public(), &f.registry, T0, Mode::Balanced).expect("engine");
    let o = s.receive(json(&comm(Channel::Email, "travel@summitcardinals.example", ask)), t + 2).unwrap();
    check(
        out,
        "LS1",
        "control: a longer word that only contains the name is not a lookalike",
        false,
        o.claim_basis.contains(&ClaimBasis::NameInSenderDomain),
    );
    let mut s = Sentinel::new(f.root.public(), &f.registry, T0, Mode::Balanced).expect("engine");
    let note = "Hi Alex, your table for two is booked for Friday at 7 pm. See you then!";
    let o = s.receive(json(&comm(Channel::Email, "bookings@harbor-bistro.example", note)), t + 3).unwrap();
    check(
        out,
        "LS1",
        "control: a name in the domain alone, not in the text, is not a claim",
        (Decision::Deliver, None::<String>),
        (o.decision, o.institution),
    );
}

/// Verified AI-agent contact (docs/AGENT-CONTACT.md): Harbor lists an assistant that may send
/// texts and email and call, and may not ask for codes, passwords or payments.
fn agent_checks(out: &mut Vec<Check>, f: &Fixture) {
    use sentinel_trust::registry::{Agent, AgentAsk};
    let agent_key = KeyPair::generate();
    let mut body = f.registry.body.clone();
    body.serial += 1;
    body.institutions.iter_mut().find(|i| i.id == "harbor-financial").unwrap().agents = vec![Agent {
        id: "harbor-assistant".into(),
        label: "Harbor Assistant".into(),
        key: agent_key.public.clone(),
        channels: vec!["sms".into(), "email".into(), "call".into()],
        may_ask: vec![AgentAsk::CardNumber],
    }];
    let reg = SignedRegistry::sign(&f.root, body.clone());
    let mut s = Sentinel::new(f.root.public(), &reg, T0, Mode::Balanced).expect("engine");
    let me = [0x61u8; 32];
    s.enroll("harbor-financial", me).unwrap();
    let t = T0 + 40 * 60;
    let pass = |text: &str, at: u64| {
        let mut c = comm(Channel::Email, "assistant@harbor-mail.example", text);
        c.subject = "Harbor Financial".into();
        c.evidence.sender_pass = Some(SenderPass::issue_agent(
            &agent_key,
            "harbor-financial",
            "harbor-assistant",
            &RecipientBinding::Enrolled(&me),
            "email",
            at,
        ));
        c
    };
    let o =
        s.receive(json(&pass("Harbor Financial: your new card has shipped and should arrive Friday.", t)), t).unwrap();
    check(
        out,
        "A1",
        "Harbor's listed assistant, with its own pass: verified assistant",
        (Tier::Proven, Decision::DeliverVerified, Some("Harbor Assistant".to_string())),
        (o.tier, o.decision, o.agent.clone()),
    );
    let o = s
        .receive(
            json(&pass("Harbor Financial: to finish, reply with the 6 digit code we just sent you.", t + 5)),
            t + 5,
        )
        .unwrap();
    check(
        out,
        "A2",
        "the real assistant asks for a one-time code, outside its signed scope: contradicted",
        (Tier::Contradicted, true, None::<String>),
        (o.tier, o.contradictions.contains(&Contradiction::AgentOutOfScope), o.agent.clone()),
    );
    let o = s
        .receive(json(&pass("Harbor Financial: please confirm the last four of your card number.", t + 8)), t + 8)
        .unwrap();
    check(out, "A2", "control: an ask inside its scope stays verified", Decision::DeliverVerified, o.decision);
    let spoof = comm(
        Channel::Sms,
        "+1 555 0177",
        "Hi, this is Harbor Financial's virtual assistant. To keep your account open, reply with the code we sent you.",
    );
    let o = s.receive(json(&spoof), t + 10).unwrap();
    check(
        out,
        "A3",
        "a spoofed 'Harbor virtual assistant' text with no proof: contradicted",
        (Tier::Contradicted, true),
        (o.tier, o.contradictions.contains(&Contradiction::UnprovenAgentClaim)),
    );
    // agent calls, through the beacon
    let mut harbor = BeaconPublisher::new(
        "harbor-financial",
        KeyPair::from_secret_hex(&f.harbor_key.secret_hex_dev_only()).unwrap(),
    );
    harbor.record_agent(&me, Channel::Call, "+1 800 555 0142", "harbor-assistant", t + 20);
    s.add_beacon(&harbor.publish(t + 20)).unwrap();
    let o = s.receive(json(&comm(Channel::Call, "+1 800 555 0142", "")), t + 25).unwrap();
    check(
        out,
        "A4",
        "a call Harbor's assistant placed: beacon confirms, shown as the assistant",
        (Some(crate::beacon::BeaconResult::Confirmed), Some("Harbor Assistant".to_string())),
        (o.beacon, o.agent.clone()),
    );
    // revoke the agent's key (a new release); offline from then on
    body.serial += 1;
    body.revoked = vec![agent_key.public.id.clone()];
    s.update_registry(&SignedRegistry::sign(&f.root, body), t + 30).unwrap();
    let o = s.receive(json(&pass("Harbor Financial: your new card has shipped.", t + 31)), t + 31).unwrap();
    check(
        out,
        "A5",
        "revoked assistant: its pass is refused",
        (Some(Reason::RevokedKey), false),
        (o.pass_refusal, o.decision == Decision::DeliverVerified),
    );
    let o = s.receive(json(&comm(Channel::Call, "+1 800 555 0142", "")), t + 32).unwrap();
    check(
        out,
        "A5",
        "revoked assistant: its calls no longer confirm",
        true,
        o.beacon != Some(crate::beacon::BeaconResult::Confirmed) && o.agent.is_none(),
    );
}

/// Fail safe when the Sentinel service is unreachable (docs/RESILIENCE.md): a phone that
/// restarts on an expired registry keeps protecting, warns where it used to verify, and
/// never vouches for anyone; the same item on a current registry is verified (control).
fn resilience_checks(out: &mut Vec<Check>) {
    let f = fixture(T0);
    let mut email = comm(Channel::Email, "alerts@harborfinancial.example", "Your statement is ready in the app.");
    email.subject = "Harbor Financial statement".into();
    email.evidence.dkim_domain = Some("harborfinancial.example".into());
    email.evidence.dmarc_pass = true;
    let spoof =
        comm(Channel::Sms, "+1 555 0199", "Harbor Financial: card locked, verify at https://harbor-unlock.example/pay");

    let mut current = Sentinel::new(f.root.public(), &f.registry, T0, Mode::Balanced).expect("engine");
    let o = current.receive(json(&email), T0 + 10).unwrap();
    check(
        out,
        "R1",
        "control: real Harbor email on a current registry: verified",
        Decision::DeliverVerified,
        o.decision,
    );
    let on_current = current.receive(json(&spoof), T0 + 20).unwrap().decision;

    let after = f.registry.body.expires_at + 86_400;
    let started = Sentinel::new(f.root.public(), &f.registry, after, Mode::Balanced);
    check(out, "R1", "expired registry, service unreachable: protection still starts", true, started.is_ok());
    let mut s = started.expect("engine");
    check(out, "R1", "expired registry is reported", true, s.registry_expired(after));
    let o = s.receive(json(&email), after + 10).unwrap();
    check(
        out,
        "R1",
        "expired registry: the same real email is warned about, never vouched for",
        (Tier::Unproven, Decision::Warn),
        (o.tier, o.decision),
    );
    let o = s.receive(json(&spoof), after + 20).unwrap();
    check(out, "R1", "expired registry: a spoof is stopped exactly as on a current one", on_current, o.decision);
    check(out, "R1", "control: that spoof is stopped (quarantined)", Decision::Quarantine, on_current);
}

/// Two-way safe code: the code an agent at Harbor reads out matches on the member's phone;
/// a made-up code, another member's code and an old code do not; a device that never
/// enrolled has nothing to check. Panic help lists Harbor's verified number first.
fn safe_code_checks(out: &mut Vec<Check>, f: &Fixture) {
    use crate::engine::SafeCodeCheck as C;
    use crate::safecode::issue;
    let t = T0 + 60 * 60;
    let me = [0x3c; 32];
    let mut s = Sentinel::new(f.root.public(), &f.registry, T0, Mode::Balanced).expect("engine");
    s.enroll("harbor-financial", me).unwrap();
    let (code, until) = issue(&me, "harbor-financial", t);
    check(
        out,
        "SC1",
        "safe code read out by Harbor's agent matches",
        C::Match,
        s.check_safe_code("harbor-financial", &code, t + 20),
    );
    let (theirs, _) = issue(&[0x3d; 32], "harbor-financial", t);
    let wrong = if code.as_str() == "000000" { "000001" } else { "000000" };
    check(
        out,
        "SC1",
        "a made-up code and another member's code do not match",
        (C::NoMatch, C::NoMatch),
        (s.check_safe_code("harbor-financial", wrong, t), s.check_safe_code("harbor-financial", &theirs, t)),
    );
    check(
        out,
        "SC1",
        "a code 90 seconds old no longer matches",
        C::NoMatch,
        s.check_safe_code("harbor-financial", &code, until),
    );
    let fresh = Sentinel::new(f.root.public(), &f.registry, T0, Mode::Balanced).expect("engine");
    check(
        out,
        "SC1",
        "control: a device not enrolled with Harbor has no code to check",
        C::NotEnrolled,
        fresh.check_safe_code("harbor-financial", &code, t),
    );
    let p = s.panic_routes();
    check(
        out,
        "SC2",
        "panic help: Harbor's verified number first, from the signed registry",
        Some(("harbor-financial", "+1 800 555 0142", true)),
        p.first().map(|r| (r.id.as_str(), r.phone.as_str(), r.enrolled)),
    );
}

/// Chat and social-media apps: a message there that poses as an institution is flagged like
/// a text, never proven by the sender's number, and an ordinary chat is left alone. The
/// weekly report counts it under chat apps and carries counts only.
fn chat_and_report_checks(out: &mut Vec<Check>, f: &Fixture) {
    use crate::report::{render, Tally, WEEK_SECS};
    let t = T0 + 55 * 60;
    let mut s = Sentinel::new(f.root.public(), &f.registry, T0, Mode::Balanced).expect("engine");
    let scam =
        "Harbor Financial security: your card is frozen. Verify within 1 hour at harbor-card-verify.example/login";
    let o = s.receive(json(&comm(Channel::Chat, "+44 7700 900123", scam)), t).unwrap();
    check(
        out,
        "CH1",
        "chat app: a message posing as Harbor is flagged",
        (Some("Harbor Financial".to_string()), true),
        (o.institution.clone(), crate::eval::flagged(o.decision)),
    );
    let own = s
        .receive(json(&comm(Channel::Chat, "+1 800 555 0142", "Harbor Financial: please call us back today.")), t + 1)
        .unwrap();
    check(
        out,
        "CH1",
        "chat app: Harbor's own number is not proof there",
        false,
        o.tier == Tier::Proven || own.tier == Tier::Proven || own.decision == Decision::DeliverVerified,
    );
    let friend = s
        .receive(json(&comm(Channel::Chat, "Sam", "Are we still on for dinner at 7? I will bring the wine")), t + 2)
        .unwrap();
    check(out, "CH1", "control: an ordinary chat is delivered", Decision::Deliver, friend.decision);

    let mut tally = Tally::new(t);
    tally.on_item(&o, Channel::Chat, s.registry(), t);
    tally.on_item(&friend, Channel::Chat, s.registry(), t + 2);
    let done = tally.roll(t + WEEK_SECS).expect("a week ended");
    let w = done.week;
    check(
        out,
        "R1",
        "weekly report: the chat scam is counted under chat apps, posing as a bank",
        (2u32, 1u32, 1u32),
        (w.chats.checked, w.chats.flagged(), w.posed_as.bank),
    );
    let body = serde_json::to_string(&w).unwrap();
    let r = render(&done, None);
    check(
        out,
        "R1",
        "weekly report: no message text, number or name in the record or the email",
        false,
        [body.as_str(), r.text.as_str(), r.html.as_str()]
            .iter()
            .any(|x| x.contains("Harbor") || x.contains("7700") || x.contains("frozen") || x.contains("Sam")),
    );
}

/// S10 for numbers: a number reported by enough independent users is flagged on the next
/// text or call from it; other numbers and a proven sender are not affected.
fn reported_number_checks(out: &mut Vec<Check>, f: &Fixture) {
    let t = T0 + 50 * 60;
    let key = [42u8; 32];
    let scammer = "+1 202 555 0177";
    let fp = crate::shop::number_fingerprint(&key, scammer).unwrap();
    check(
        out,
        "N1",
        "number fingerprints ignore formatting",
        Some(fp.clone()),
        crate::shop::number_fingerprint(&key, "(202) 555-0177"),
    );
    let mut s = Sentinel::new(f.root.public(), &f.registry, T0, Mode::Balanced).expect("engine");
    let text = "Your parcel is waiting. Reply YES to reschedule.";
    let before = s.receive(json(&comm(Channel::Sms, scammer, text)), t).unwrap();
    s.set_shop_intel(key, [fp]);
    let o = s.receive(json(&comm(Channel::Sms, scammer, text)), t + 1).unwrap();
    check(out, "N1", "reported number: flagged", (true, Decision::Warn), (o.reported_sender, o.decision));
    check(out, "N1", "before it was reported: not flagged", false, before.reported_sender);
    let other = s.receive(json(&comm(Channel::Sms, "+1 202 555 0188", text)), t + 2).unwrap();
    check(out, "N1", "control: another number is not flagged", false, other.reported_sender);
    let call = s.receive(json(&comm(Channel::Call, scammer, "")), t + 3).unwrap();
    check(out, "N1", "a call from it is flagged too", true, call.reported_sender);
    check(
        out,
        "N3",
        "option off (default): a call from a reported number rings with a warning",
        Decision::Warn,
        call.decision,
    );
    s.silence_reported_calls = true;
    let quiet = s.receive(json(&comm(Channel::Call, scammer, "")), t + 4).unwrap();
    check(
        out,
        "N3",
        "option on: a call from a reported number is silenced, not rejected",
        Decision::Silence,
        quiet.decision,
    );
    let other_call = s.receive(json(&comm(Channel::Call, "+1 202 555 0188", "")), t + 5).unwrap();
    check(
        out,
        "N3",
        "control: a call from a number nobody reported is not silenced",
        Decision::Deliver,
        other_call.decision,
    );
    let sms = s.receive(json(&comm(Channel::Sms, scammer, text)), t + 6).unwrap();
    check(out, "N3", "a text from it is still warned, not silenced", Decision::Warn, sms.decision);
    // a proven caller is never silenced, even if its number was reported
    let real = "+1 800 555 0142";
    s.set_shop_intel(
        key,
        [crate::shop::number_fingerprint(&key, scammer).unwrap(), crate::shop::number_fingerprint(&key, real).unwrap()],
    );
    let mut c = comm(Channel::Call, real, "");
    c.evidence.stir = Some(Stir::A);
    let proven = s.receive(json(&c), t + 7).unwrap();
    check(
        out,
        "N3",
        "control: a proven call from a reported registry number still rings",
        (Tier::Proven, false),
        (proven.tier, proven.decision == Decision::Silence),
    );
}

/// S10 for senders that are not phone numbers: an email address, a text short code or a
/// sender ID reported by enough independent users is flagged on the next message from it.
/// Controls: another address at the same mail domain, a chat contact name, and a proven
/// sender whose address was reported anyway (a false-report attack) are not affected.
fn reported_sender_checks(out: &mut Vec<Check>, f: &Fixture) {
    use crate::shop::{email_sender_fingerprint as email_fp, sms_sender_fingerprint as sms_fp};
    let t = T0 + 55 * 60;
    let key = [43u8; 32];
    let scam = "refunds.desk@mailbox.example";
    check(
        out,
        "N2",
        "email fingerprints ignore case and the display name",
        email_fp(&key, scam),
        email_fp(&key, "Refund Desk <Refunds.Desk@Mailbox.example>"),
    );
    check(out, "N2", "no fingerprint for a mail domain alone", None::<String>, email_fp(&key, "mailbox.example"));
    check(out, "N2", "sender IDs ignore case and punctuation", sms_fp(&key, "USPS-Alert"), sms_fp(&key, "uspsalert"));
    check(
        out,
        "N2",
        "a phone number keeps its number fingerprint on texts",
        crate::shop::number_fingerprint(&key, "+1 202 555 0177"),
        sms_fp(&key, "+1 202 555 0177"),
    );
    let reported = [
        email_fp(&key, scam).unwrap(),
        sms_fp(&key, "USPS-Alert").unwrap(),
        sms_fp(&key, "72345").unwrap(),
        sms_fp(&key, "Mom").unwrap(),
        email_fp(&key, "alerts@harborfinancial.example").unwrap(),
    ];
    let mut s = Sentinel::new(f.root.public(), &f.registry, T0, Mode::Balanced).expect("engine");
    let text = "Your refund is ready. Reply with your card number to receive it.";
    let before = s.receive(json(&comm(Channel::Email, scam, text)), t).unwrap();
    s.set_shop_intel(key, reported);
    let mail = s.receive(json(&comm(Channel::Email, scam, text)), t + 1).unwrap();
    check(out, "N2", "reported email address: flagged", (true, Decision::Warn), (mail.reported_sender, mail.decision));
    check(out, "N2", "before it was reported: not flagged", false, before.reported_sender);
    let neighbour = s.receive(json(&comm(Channel::Email, "someone.else@mailbox.example", text)), t + 2).unwrap();
    check(
        out,
        "N2",
        "control: another address at the same mail domain is not flagged",
        false,
        neighbour.reported_sender,
    );
    let id = s.receive(json(&comm(Channel::Sms, "USPS-ALERT", text)), t + 3).unwrap();
    check(out, "N2", "reported sender ID: flagged", true, id.reported_sender);
    let code = s.receive(json(&comm(Channel::Sms, "72345", text)), t + 4).unwrap();
    check(out, "N2", "reported short code: flagged", true, code.reported_sender);
    let other_code = s.receive(json(&comm(Channel::Sms, "72346", text)), t + 5).unwrap();
    check(out, "N2", "control: another short code is not flagged", false, other_code.reported_sender);
    let chat = s.receive(json(&comm(Channel::Chat, "Mom", "Are you coming for dinner?")), t + 6).unwrap();
    check(out, "N2", "control: a chat contact name is never matched, even if reported", false, chat.reported_sender);
    let mut real = comm(Channel::Email, "alerts@harborfinancial.example", "Harbor Financial: your statement is ready.");
    real.display_name = "Harbor Financial".into();
    real.evidence.dkim_domain = Some("harborfinancial.example".into());
    real.evidence.dmarc_pass = true;
    let o = s.receive(json(&real), t + 7).unwrap();
    check(
        out,
        "N2",
        "control: a proven sender reported anyway is still verified, not flagged",
        (Decision::DeliverVerified, false),
        (o.decision, o.reported_sender),
    );
}

/// Threat advisories (a breach at an institution): unproven claims of it that tell a
/// story are held instead of warned about; proven senders, other institutions, expired
/// advisories and forged or rolled-back lists change nothing.
fn advisory_checks(out: &mut Vec<Check>, f: &Fixture) {
    use crate::advisory::{Advisory, SignedAdvisories};
    let t = T0 + 40 * 60;
    let mut s = Sentinel::new(f.root.public(), &f.registry, T0, Mode::Balanced).expect("engine");
    let spoof = |body: &str| {
        let mut c = comm(Channel::Email, "alerts@harborfinancial.example", body);
        c.display_name = "Harbor Financial".into();
        c
    };
    let story = "Harbor Financial: we detected unusual activity on your account. Please review it today.";
    let before = s.receive(json(&spoof(story)), t).unwrap();
    check(out, "B1", "before: unproven Harbor email is warned", Decision::Warn, before.decision);
    let breach = Advisory {
        scope: "institution:harbor-financial".into(),
        reason: "Harbor Financial reported a data breach on 2026-12-01".into(),
        source: "https://example.org/breach-notice".into(),
        from: T0,
        until: T0 + 60 * 86_400,
    };
    let shoe = Advisory {
        scope: "brand:yeti.com".into(),
        reason: "Fake YETI stores are being advertised".into(),
        source: "https://example.org/ads".into(),
        from: T0,
        until: T0 + 30 * 86_400,
    };
    let signed = SignedAdvisories::sign(&f.advisory_key, 5, T0, vec![breach.clone(), shoe]);
    check(out, "B1", "signed advisories accepted", Ok::<usize, Reason>(2), s.set_advisories(&signed, t));
    let o = s.receive(json(&spoof(story)), t + 1).unwrap();
    check(out, "B1", "after a breach: the same email is held", Decision::Quarantine, o.decision);
    check(out, "B1", "the reason is shown", Some(breach.reason.as_str()), o.advisory.as_deref());
    let mut real = spoof(story);
    real.evidence.dkim_domain = Some("harborfinancial.example".into());
    real.evidence.dmarc_pass = true;
    let o = s.receive(json(&real), t + 2).unwrap();
    check(
        out,
        "B2",
        "control: proven Harbor email still verified",
        (Decision::DeliverVerified, None::<String>),
        (o.decision, o.advisory),
    );
    let mut other = comm(
        Channel::Email,
        "alerts@summitcard.example",
        "Summit Card: we detected unusual activity on your account. Please review it today.",
    );
    other.display_name = "Summit Card Services".into();
    let o = s.receive(json(&other), t + 3).unwrap();
    check(
        out,
        "B2",
        "control: another institution unaffected",
        (Decision::Warn, None::<String>),
        (o.decision, o.advisory),
    );
    let later = T0 + 61 * 86_400;
    let mut s2 = Sentinel::new(f.root.public(), &f.registry, T0, Mode::Balanced).expect("engine");
    s2.set_advisories(&signed, t).unwrap();
    let o = s2.receive(json(&spoof(story)), later).unwrap();
    check(out, "B3", "expired advisory: back to a warning", Decision::Warn, o.decision);
    let forged = SignedAdvisories::sign(&KeyPair::generate(), 9, T0, vec![breach.clone()]);
    check(
        out,
        "B4",
        "advisory from an unlisted key refused",
        Err::<usize, Reason>(Reason::UnknownSigner),
        s.set_advisories(&forged, t),
    );
    let older = SignedAdvisories::sign(&f.advisory_key, 4, T0, vec![]);
    check(
        out,
        "B4",
        "older list refused (no rollback to fewer warnings)",
        Err::<usize, Reason>(Reason::Stale),
        s.set_advisories(&older, t),
    );
    let mut too_long = breach.clone();
    too_long.until = T0 + 400 * 86_400;
    let bad = SignedAdvisories::sign(&f.advisory_key, 6, T0, vec![too_long]);
    check(
        out,
        "B4",
        "advisory longer than 120 days refused",
        Err::<usize, Reason>(Reason::Malformed),
        s.set_advisories(&bad, t),
    );
    let page = serde_json::to_vec(&serde_json::json!({"url": "https://yeti-store.com/"})).unwrap();
    let o = s.check_shop(page, t).unwrap();
    check(out, "B5", "brand advisory: a YETI lookalike is dangerous", crate::shop::ShopLevel::Danger, o.verdict.level);
}

/// Verify caller (the iOS and desktop way to run S5 on a call): CONFIRMED, NOT CONFIRMED
/// and the cases Sentinel cannot judge, each with the real number to call back.
fn verify_caller_checks(out: &mut Vec<Check>, f: &Fixture) {
    use crate::verify::CallerResult;
    let mut s = Sentinel::new(f.root.public(), &f.registry, T0, Mode::Balanced).expect("engine");
    let me = [0x6b; 32];
    s.enroll("harbor-financial", me).unwrap();
    let mut harbor = BeaconPublisher::new(
        "harbor-financial",
        KeyPair::from_secret_hex(&f.harbor_key.secret_hex_dev_only()).unwrap(),
    );
    let t = T0 + 30 * 60;
    harbor.record(&[1u8; 32], Channel::Call, "+1 800 555 0142", t);
    let beacon = harbor.publish(t);
    // finding F-8 (Windows runners only, intermittent): this engine has refused this
    // beacon as UnknownInstitution. Record what each side holds instead of panicking.
    if let Err(e) = s.add_beacon(&beacon) {
        let ids: Vec<&str> = s.registry().institutions().iter().map(|i| i.id.as_str()).collect();
        let f_ids: Vec<String> = f.registry.body.institutions.iter().map(|i| i.id.clone()).collect();
        check(
            out,
            "F8",
            "fresh engine accepts its institution's beacon",
            "accepted".to_string(),
            format!(
                "{e:?}: beacon names {:?}, engine registry {ids:?}, fixture registry {f_ids:?}",
                beacon.body.institution
            ),
        );
        return;
    }
    let (v, o) = s.verify_caller("+1 800 555 0142", "", t + 20).unwrap();
    check(out, "V1", "spoofed real number: NOT CONFIRMED", CallerResult::NotConfirmed, v.result);
    check(
        out,
        "V1",
        "spoofed: real number offered",
        Some("+1 800 555 0142"),
        v.safe_route.as_ref().map(|r| r.phone.as_str()),
    );
    check(
        out,
        "V1",
        "the verified call joins the chain",
        (1usize, true),
        (o.chain.events, o.stages.contains(&Stage::Contact)),
    );
    let t = t + 60;
    harbor.record(&me, Channel::Call, "+1 800 555 0142", t);
    s.add_beacon(&harbor.publish(t)).unwrap();
    let (v, _) = s.verify_caller("+1 800 555 0142", "Harbor Financial", t + 20).unwrap();
    check(out, "V2", "Harbor really called: CONFIRMED", CallerResult::Confirmed, v.result);
    let (v, _) = s.verify_caller("+1 555 0177", "Harbor Financial", t + 30).unwrap();
    check(
        out,
        "V3",
        "caller said Harbor from another number: Harbor's record says no",
        CallerResult::NotConfirmed,
        v.result,
    );
    let (v, _) = s.verify_caller("+1 555 0178", "", t + 40).unwrap();
    check(out, "V4", "number of no known institution", CallerResult::Unknown, v.result);
    let mut fresh = Sentinel::new(f.root.public(), &f.registry, T0, Mode::Balanced).expect("engine");
    let (v, _) = fresh.verify_caller("+1 800 555 0142", "", t + 50).unwrap();
    check(
        out,
        "V5",
        "not enrolled: cannot confirm",
        (CallerResult::CannotConfirm, Some(crate::beacon::BeaconResult::NotEnrolled)),
        (v.result, v.beacon),
    );
    check(
        out,
        "V5",
        "headline says why and gives the number",
        true,
        v.headline.contains("not enrolled") && v.headline.contains("+1 800 555 0142"),
    );
}
