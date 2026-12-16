//! Verified AI-agent contact (docs/AGENT-CONTACT.md): what the device refuses, by code.

use sentinel_core::beacon::{BeaconPublisher, BeaconResult};
use sentinel_core::engine::Decision;
use sentinel_core::origin::{Contradiction, Tier};
use sentinel_core::{demo, Channel, Communication, Mode, Sentinel};
use sentinel_trust::pass::{RecipientBinding, SenderPass, FORMAT_AGENT};
use sentinel_trust::registry::{Agent, AgentAsk, SignedRegistry};
use sentinel_trust::sig::KeyPair;
use sentinel_trust::stop::SignedStop;
use sentinel_trust::Reason;
use std::collections::HashSet;

#[global_allocator]
static A: sentinel_erasure::DomainAllocator = sentinel_erasure::DomainAllocator;

const HARBOR: &str = "harbor-financial";
const ME: [u8; 32] = [0x33; 32];

struct World {
    f: demo::Fixture,
    agent: KeyPair,
    emergency: KeyPair,
    reg: SignedRegistry,
}

fn world() -> World {
    let f = demo::fixture(demo::T0);
    let agent = KeyPair::generate();
    let emergency = KeyPair::generate();
    let mut body = f.registry.body.clone();
    body.serial += 1;
    let h = body.institutions.iter_mut().find(|i| i.id == HARBOR).unwrap();
    h.emergency_keys = vec![emergency.public.clone()];
    h.agents = vec![Agent {
        id: "harbor-assistant".into(),
        label: "Harbor Assistant".into(),
        key: agent.public.clone(),
        channels: vec!["sms".into(), "email".into()],
        may_ask: vec![AgentAsk::Payment],
    }];
    let reg = SignedRegistry::sign(&f.root, body);
    World { f, agent, emergency, reg }
}

fn phone(w: &World) -> Sentinel {
    let mut s = Sentinel::new(w.f.root.public(), &w.reg, demo::T0, Mode::Balanced).unwrap();
    s.enroll(HARBOR, ME).unwrap();
    s
}

fn email(text: &str, pass: SenderPass) -> Vec<u8> {
    let mut c: Communication = serde_json::from_value(serde_json::json!({
        "channel": "email", "from": "assistant@harbor-mail.example", "subject": "Harbor Financial", "body": text
    }))
    .unwrap();
    c.evidence.sender_pass = Some(pass);
    serde_json::to_vec(&c).unwrap()
}

#[test]
fn agent_passes_are_bound_to_a_listed_agent_its_channels_and_its_format() {
    let w = world();
    let reg = w.reg.verify(&w.f.root.public(), demo::T0, None).unwrap();
    let t = demo::T0 + 60;
    let me = [RecipientBinding::Enrolled(&ME)];
    let ok = SenderPass::issue_agent(&w.agent, HARBOR, "harbor-assistant", &me[0], "email", t);
    assert_eq!(ok.body.format, FORMAT_AGENT);
    assert_eq!(ok.verify(&reg, &me, "email", t, &mut HashSet::new()), Ok(()));
    // a channel the agent is not listed for
    let call = SenderPass::issue_agent(&w.agent, HARBOR, "harbor-assistant", &me[0], "call", t);
    assert_eq!(call.verify(&reg, &me, "call", t, &mut HashSet::new()), Err(Reason::WrongRecipient));
    // an agent the registry does not list, or the agent's key under another agent id
    let stranger = SenderPass::issue_agent(&KeyPair::generate(), HARBOR, "harbor-assistant", &me[0], "email", t);
    assert_eq!(stranger.verify(&reg, &me, "email", t, &mut HashSet::new()), Err(Reason::UnknownSigner));
    let renamed = SenderPass::issue_agent(&w.agent, HARBOR, "other-bot", &me[0], "email", t);
    assert_eq!(renamed.verify(&reg, &me, "email", t, &mut HashSet::new()), Err(Reason::UnknownSigner));
    // the agent's key cannot pass as the institution's own (format 1), nor the reverse
    let as_human = SenderPass::issue(&w.agent, HARBOR, &me[0], "email", t);
    assert_eq!(as_human.verify(&reg, &me, "email", t, &mut HashSet::new()), Err(Reason::UnknownSigner));
    let human_as_agent = SenderPass::issue_agent(&w.f.harbor_key, HARBOR, "harbor-assistant", &me[0], "email", t);
    assert_eq!(human_as_agent.verify(&reg, &me, "email", t, &mut HashSet::new()), Err(Reason::UnknownSigner));
    // mixed shapes: format 2 without an agent, format 1 with one, the agent field edited
    let mut no_agent = ok.clone();
    no_agent.body.agent = None;
    assert_eq!(no_agent.verify(&reg, &me, "email", t, &mut HashSet::new()), Err(Reason::Malformed));
    let mut downgraded = ok.clone();
    downgraded.body.format = 1;
    assert_eq!(downgraded.verify(&reg, &me, "email", t, &mut HashSet::new()), Err(Reason::Malformed));
    let mut edited = SenderPass::issue_agent(&w.agent, HARBOR, "harbor-assistant", &me[0], "email", t);
    edited.body.epoch += 0; // unchanged control
    assert_eq!(edited.verify(&reg, &me, "email", t, &mut HashSet::new()), Ok(()));
    edited.body.channel = "sms".into();
    assert_eq!(edited.verify(&reg, &me, "sms", t, &mut HashSet::new()), Err(Reason::BadSignature));
}

#[test]
fn a_spoofed_assistant_is_contradicted_and_ordinary_mentions_are_not() {
    let w = world();
    let mut s = phone(&w);
    let t = demo::T0 + 60;
    let sms = |from: &str, body: &str| {
        serde_json::to_vec(&serde_json::json!({"channel": "sms", "from": from, "body": body})).unwrap()
    };
    let o = s
        .receive(
            sms(
                "+1 555 0144",
                "Harbor Financial AI Assistant: suspicious login. Confirm your password to keep access.",
            ),
            t,
        )
        .unwrap();
    assert_eq!(o.tier, Tier::Contradicted);
    assert!(o.contradictions.contains(&Contradiction::UnprovenAgentClaim), "{:?}", o.contradictions);
    assert!(o.agent.is_none());
    // the bank's genuine text mentioning its assistant without asking for anything: not an agent claim
    let o = s
        .receive(sms("+1 555 0145", "Harbor Financial: try our virtual assistant in the app for quick answers."), t + 1)
        .unwrap();
    assert!(!o.contradictions.contains(&Contradiction::UnprovenAgentClaim), "{:?}", o.contradictions);
    // advice is not an ask, even from the real assistant
    let pass =
        SenderPass::issue_agent(&w.agent, HARBOR, "harbor-assistant", &RecipientBinding::Enrolled(&ME), "email", t + 2);
    let o = s
        .receive(
            email("Harbor Financial: your card shipped. We will never ask for your verification code.", pass),
            t + 2,
        )
        .unwrap();
    assert_eq!((o.decision, o.agent.as_deref()), (Decision::DeliverVerified, Some("Harbor Assistant")));
}

#[test]
fn an_emergency_stop_revokes_an_agent_offline_and_survives_a_restart() {
    let w = world();
    let mut s = phone(&w);
    let t = demo::T0 + 120;
    let mut harbor =
        BeaconPublisher::new(HARBOR, KeyPair::from_secret_hex(&w.f.harbor_key.secret_hex_dev_only()).unwrap());
    harbor.record_agent(&ME, Channel::Sms, "+1 555 0146", "harbor-assistant", t);
    s.add_beacon(&harbor.publish(t)).unwrap();
    // a link makes it more than a mention, so the beacon is asked (a bare name is not a claim)
    let text = || {
        serde_json::to_vec(&serde_json::json!({"channel": "sms", "from": "+1 555 0146", "body": "Harbor Financial: your statement is ready at https://harborfinancial.example/statements"})).unwrap()
    };
    let o = s.receive(text(), t + 5).unwrap();
    assert_eq!((o.beacon, o.agent.as_deref()), (Some(BeaconResult::Confirmed), Some("Harbor Assistant")));
    // a human contact token does not confirm as the agent, nor the reverse
    let o = s
        .receive(serde_json::to_vec(&serde_json::json!({"channel": "call", "from": "+1 555 0146"})).unwrap(), t + 6)
        .unwrap();
    assert_ne!(
        o.beacon,
        Some(BeaconResult::Confirmed),
        "the agent texted; a call from the same number is not confirmed"
    );

    // Harbor's security team stops the agent's key; the notice reaches the phone once
    let stop = SignedStop::sign(&w.emergency, HARBOR, std::slice::from_ref(&w.agent.public.id), t + 10);
    s.apply_stop(&stop).unwrap();
    let o = s.receive(text(), t + 11).unwrap();
    assert!(o.agent.is_none() && o.beacon != Some(BeaconResult::Confirmed), "{:?}", o.beacon);
    let pass = SenderPass::issue_agent(
        &w.agent,
        HARBOR,
        "harbor-assistant",
        &RecipientBinding::Enrolled(&ME),
        "email",
        t + 12,
    );
    let o = s.receive(email("Harbor Financial: your card shipped.", pass.clone()), t + 12).unwrap();
    assert_eq!(o.pass_refusal, Some(Reason::RevokedKey));
    // after a restart, offline, it stays revoked
    let saved = s.durable();
    drop(s);
    let mut s = Sentinel::resume(w.f.root.public(), &w.reg, &saved, t + 20, Mode::Balanced).unwrap();
    s.enroll(HARBOR, ME).unwrap();
    let pass = SenderPass::issue_agent(
        &w.agent,
        HARBOR,
        "harbor-assistant",
        &RecipientBinding::Enrolled(&ME),
        "email",
        t + 21,
    );
    let o = s.receive(email("Harbor Financial: your card shipped.", pass), t + 21).unwrap();
    assert_eq!(o.pass_refusal, Some(Reason::RevokedKey));
}
