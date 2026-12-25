//! The body of every fuzz target, shared by the libFuzzer binaries and the regression
//! test that replays stored crash inputs on the stable compiler (`tests/regressions.rs`).
//! A panic here is a finding.

use crate::*;

/// Raw item JSON into the phone engine, as an app or the share sheet delivers it.
pub fn engine_item(data: &[u8]) {
    with_engine(|s| {
        let r = s.receive(data.to_vec(), NOW);
        still_protects(s, r.is_err());
    });
}

const CHANNELS: [&str; 7] = ["sms", "chat", "email", "link", "qr", "voip", "call"];

/// Free text on every channel: texts, chat, email, links, QR payloads, pasted and screenshot text (screenshot text reaches the engine as pasted text after on-device recognition).
pub fn engine_text(data: &[u8]) {
    let Some((sel, rest)) = split(data) else { return };
    let (from, body) = two(rest);
    let channel = CHANNELS[sel as usize % CHANNELS.len()];
    let (subject, body) = match body.split_once('\n') {
        Some((s, b)) if channel == "email" => (s.to_string(), b.to_string()),
        _ => (String::new(), body),
    };
    let item = serde_json::json!({"channel": channel, "from": from, "to": "pat@example.com",
        "subject": subject, "display_name": "", "body": body});
    with_engine(|s| {
        let r = s.receive(serde_json::to_vec(&item).unwrap(), NOW);
        still_protects(s, r.is_err());
    });
}

/// Actions, store pages, caller checks, safe codes, alert kinds and call audio.
pub fn engine_surfaces(data: &[u8]) {
    let Some((sel, rest)) = split(data) else { return };
    with_engine(|s| surfaces(s, sel, rest));
}

fn surfaces(s: &mut sentinel_core::Sentinel, sel: u8, rest: &[u8]) {
    let refused = match sel % 6 {
        0 => match serde_json::from_slice::<sentinel_core::Action>(rest) {
            Ok(a) => s.check_action(&a, NOW).is_err(),
            Err(_) => false,
        },
        1 => s.check_shop(rest.to_vec(), NOW).is_err(),
        2 => {
            let (number, claimed) = two(rest);
            s.verify_caller(&number, &claimed, NOW).is_err()
        }
        3 => {
            let _ = s.check_safe_code(HARBOR, &text(rest), NOW);
            false
        }
        4 => {
            let _ = sentinel_core::ask::AskKind::parse(&text(rest));
            false
        }
        _ => {
            // up to half a second of 16 kHz audio: the sanitizer build runs the voice model
            // about 20 times slower than release, and full 4 s windows (0.3 s each without it)
            // would time out every run. Window framing is the same at any length.
            let pcm = rest[..rest.len().min(16_000)].to_vec();
            s.check_voice(pcm).is_err()
        }
    };
    still_protects(s, refused);
}

/// Raw email (RFC 5322 and MIME) through the patched mail parser, then the engine.
pub fn mail_raw(data: &[u8]) {
    let _ = sentinel_mail::topmost_header(data, "authentication-results");
    let _ = sentinel_mail::auth_results_from(&text(data), Some("mx.example.com"));
    if let Some((item, _, _)) = sentinel_mail::item_from_raw_with(data, "pat@example.com", Some("mx.example.com")) {
        with_engine(|s| {
            let r = s.receive(serde_json::to_vec(&item).unwrap(), NOW);
            still_protects(s, r.is_err());
        });
    }
}

/// URLs, domains, numbers, enrollment links and guardian pairing links.
pub fn links(data: &[u8]) {
    let w = World::get();
    let s = text(data);
    if let Some(h) = sentinel_core::shop::host_of(&s) {
        let site = sentinel_core::shop::registrable(&h);
        let _ = w.registry.by_domain(&site);
    }
    let _ = sentinel_trust::registry::normalize_domain(&s);
    let n = sentinel_trust::registry::normalize_number(&s);
    let _ = w.registry.by_number(&n);
    let _ = sentinel_core::beacon::parse_enrollment_uri(&s);
    if let Ok((inst, secret)) = sentinel_core::beacon::verify_enrollment_link(&s, &w.registry, NOW) {
        // only the institution's own signed link may enroll, and only as it was signed
        assert_eq!(inst, HARBOR, "enrollment link for another institution accepted");
        assert_eq!(secret, MEMBER, "altered enrollment secret accepted");
    }
    let _ = sentinel_core::guardian::GuardianLink::from_uri(&s);
}

/// Greyscale images through the QR decoder the desktop app uses for on-screen codes.
pub fn qr_image(data: &[u8]) {
    if data.len() < 2 {
        return;
    }
    let (w, h) = (data[0] as usize % 96 + 21, data[1] as usize % 96 + 21);
    let px = &data[2..];
    if px.len() < w * h {
        return;
    }
    // The desktop catches rqrr's panics (F-22, desktop/src/screenqr.rs); do the same here so
    // the fuzzer keeps looking past that known upstream panic. libFuzzer's hook aborts on any
    // panic, so it is set aside for this call only.
    let hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(|_| {}));
    let found = std::panic::catch_unwind(|| {
        let mut img = rqrr::PreparedImage::prepare_from_greyscale(w, h, |x, y| px[y * w + x]);
        img.detect_grids().into_iter().filter_map(|g| g.decode().ok().map(|(_, s)| s)).collect::<Vec<String>>()
    });
    std::panic::set_hook(hook);
    for content in found.unwrap_or_default() {
        let _ = sentinel_core::shop::host_of(&content);
    }
}

/// Signed registry releases: parse, verify, and never accept altered content.
pub fn registry(data: &[u8]) {
    let w = World::get();
    if let Ok(r) = serde_json::from_slice::<sentinel_trust::registry::SignedRegistry>(data) {
        if r.verify(&w.root.public(), NOW, None).is_ok() {
            assert_unforged("registry", &r, &w.fx.registry);
        }
    }
}

/// Contact beacons and emergency stop notices.
pub fn beacon_stop(data: &[u8]) {
    let w = World::get();
    let Some((sel, rest)) = split(data) else { return };
    if sel % 2 == 0 {
        if let Ok(b) = serde_json::from_slice::<sentinel_core::beacon::SignedBeacon>(rest) {
            if b.verify(&w.registry).is_ok() {
                assert_unforged("beacon", &b, &w.fx.beacon);
            }
        }
    } else if let Ok(st) = serde_json::from_slice::<sentinel_trust::stop::SignedStop>(rest) {
        if st.verify(&w.registry).is_ok() {
            assert_unforged("stop notice", &st, &w.fx.stop);
        }
    }
}

/// Sender Passes carried in email and texts.
pub fn sender_pass(data: &[u8]) {
    use sentinel_trust::pass::{RecipientBinding, SenderPass};
    let w = World::get();
    if let Ok(p) = serde_json::from_slice::<SenderPass>(data) {
        let mut seen = std::collections::HashSet::new();
        if p.verify(&w.registry, &[RecipientBinding::Enrolled(&MEMBER)], "email", NOW, &mut seen).is_ok() {
            assert_unforged("sender pass", &p, &w.fx.pass);
        }
    }
}

/// Signed threat advisories.
pub fn advisories(data: &[u8]) {
    let w = World::get();
    if let Ok(a) = serde_json::from_slice::<sentinel_core::advisory::SignedAdvisories>(data) {
        if a.verify(&w.registry, NOW, None).is_ok() {
            assert_unforged("advisories", &a, &w.fx.advisories);
        }
    }
}

/// Sealed guardian alerts as the relay delivers them, including summaries with range proofs.
pub fn guardian(data: &[u8]) {
    let w = World::get();
    if let Ok(env) = serde_json::from_slice::<sentinel_core::guardian::Envelope>(data) {
        let mut inbox = w.inbox();
        if inbox.open(&env).is_ok() {
            // only an envelope the paired device sealed may open. Hex is compared as bytes:
            // upper-case hex decodes to the same ciphertext, so it is the same envelope (the
            // first campaign's "critical" was this harness mistake, docs/ASSURANCE.md)
            let bytes = |e: &sentinel_core::guardian::Envelope| {
                (e.format, e.mailbox.to_ascii_lowercase(), e.eph.to_ascii_lowercase(), e.ct.to_ascii_lowercase())
            };
            assert!(
                w.fx.envelopes.iter().any(|e| bytes(e) == bytes(&env)),
                "guardian accepted an envelope the device never sent"
            );
        }
    }
}

/// Range proofs (Bulletproofs over Ristretto) from untrusted bytes.
pub fn range_proof(data: &[u8]) {
    if let Ok(p) = serde_json::from_slice::<sentinel_zk::Proof>(data) {
        let _ = sentinel_zk::verify(&zk_circuit(), &p, ZK_CONTEXT);
    }
}

/// Oblivious HTTP: encapsulated requests at the gateway, the binary HTTP inside them, and responses at the device.
pub fn ohttp(data: &[u8]) {
    let w = World::get();
    let gw = sentinel_oblivious::Gateway::from_seed(1, &w.ohttp_seed).expect("gateway");
    let Some((sel, rest)) = split(data) else { return };
    match sel % 3 {
        // hostile bytes straight at the gateway
        0 => {
            let _ = gw.open(rest);
        }
        // a correctly encrypted request whose binary HTTP message is hostile
        1 => {
            let client = ohttp::ClientRequest::from_encoded_config(gw.key_config()).expect("config");
            let (enc, _) = client.encapsulate(rest).expect("encapsulate");
            if let Ok((_inner, reply)) = gw.open(&enc) {
                let _ = reply(200, "application/json", b"{}");
            }
        }
        // a hostile response at the device
        _ => {
            let (_enc, pending) =
                sentinel_oblivious::request(gw.key_config(), "GET", "/v1/registry", "", b"").expect("request");
            let _ = pending.response(rest);
        }
    }
}

/// Whatever a hostile or broken IMAP server sends, through a whole Inbox Check session
/// (greeting, sign-in, EXAMINE, UID FETCH, LOGOUT). It may fail; it must not panic, hang or
/// hand back a message bigger than the response cap.
pub fn imap_server(data: &[u8]) {
    struct Server<'a>(&'a [u8]);
    impl std::io::Read for Server<'_> {
        fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
            // a few bytes at a time, so responses split at every boundary
            let n = out.len().min(self.0.len()).min(7);
            out[..n].copy_from_slice(&self.0[..n]);
            self.0 = &self.0[n..];
            Ok(n)
        }
    }
    impl std::io::Write for Server<'_> {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            Ok(b.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let Ok(mut s) = sentinel_mail::imap::Session::new(Server(data)) else { return };
    if s.login("pat@example.com", "p\u{e4}ssword \"quoted\"").is_err() {
        return;
    }
    if s.examine("INBOX").is_err() {
        return;
    }
    let _ = s.fetch_bodies("1:*", true, |_, body| assert!(body.len() <= sentinel_mail::imap::MAX_RESPONSE));
    let _ = s.logout();
}

