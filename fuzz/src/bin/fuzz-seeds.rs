//! Fuzzing fixture and seed corpus.
//!
//! `fuzz-seeds new-fixture fixture.json` makes fresh fuzzing-only keys and signed objects
//! (run once, commit the file). `fuzz-seeds corpus <dir>` writes valid starting inputs for
//! every target into `<dir>/<target>/`, from the fixture and from real formats.

use sentinel_core::engine::{Action, ActionKind};
use sentinel_fuzz::targets;
use sentinel_fuzz::*;
use serde_json::json;
use std::path::Path;

#[global_allocator]
static A: sentinel_erasure::DomainAllocator = sentinel_erasure::DomainAllocator;

fn put(dir: &Path, target: &str, name: &str, bytes: &[u8]) {
    let d = dir.join(target);
    std::fs::create_dir_all(&d).expect("corpus dir");
    std::fs::write(d.join(name), bytes).expect("write seed");
}

fn sel(s: u8, rest: &[u8]) -> Vec<u8> {
    let mut v = vec![s];
    v.extend_from_slice(rest);
    v
}

fn mail(headers: &[&str], content_type: &str, body: &str) -> Vec<u8> {
    let mut m = String::new();
    for h in headers {
        m.push_str(h);
        m.push_str("\r\n");
    }
    m.push_str("From: Harbor Financial <alerts@harborfinancial.example>\r\nTo: pat@example.com\r\n");
    m.push_str("Subject: =?UTF-8?B?SGFyYm9yIEZpbmFuY2lhbDogeW91ciBhY2NvdW50?=\r\n");
    m.push_str("Date: Wed, 09 Dec 2026 14:02:00 -0600\r\nMIME-Version: 1.0\r\n");
    m.push_str(&format!("Content-Type: {content_type}\r\n\r\n"));
    m.push_str(body);
    m.push_str("\r\n");
    m.into_bytes()
}

fn corpus(dir: &Path) {
    let w = World::get();
    let j = |v: &serde_json::Value| serde_json::to_vec(v).unwrap();

    // engine items, as the apps build them
    let mut email = json!({
        "channel": "email", "from": "alerts@harborfinancial.example", "to": "pat@example.com",
        "subject": "Harbor Financial statement", "display_name": "Harbor",
        "body": "Your statement is ready https://harborfinancial.example/s?a=1&b=2",
        "evidence": {"dkim_domain": "harborfinancial.example", "dmarc_pass": true, "dmarc_fail": false, "stir": null}
    });
    email["evidence"]["sender_pass"] = serde_json::to_value(&w.fx.pass).unwrap();
    let items = [
        email,
        json!({"channel": "sms", "from": "+1 555 0199", "body": "Harbor Financial: card locked, verify at https://harbor-unlock.example/pay or call 555-0100"}),
        json!({"channel": "sms", "from": "42742", "body": "Harbor: your code is 123456. We will never call you for it."}),
        json!({"channel": "call", "from": "+1 800 555 0142", "evidence": {"stir": "A", "stir_failed": true}}),
        json!({"channel": "chat", "from": "Harbor Support", "body": "Send the code we texted you"}),
        json!({"channel": "link", "from": "", "body": "https://xn--hrbor-9ra.example/login"}),
        json!({"channel": "qr", "from": "", "body": "https://harborfinancial.example.pay-now.example/?r=1"}),
        json!({"channel": "voip", "from": "+1 800 555 0142", "body": ""}),
    ];
    for (i, it) in items.iter().enumerate() {
        put(dir, "engine_item", &format!("item-{i}"), &j(it));
        put(dir, "ffi_boundary", &format!("receive-{i}"), &sel(0, &j(it)));
    }
    // free text on each channel (first byte picks the channel; "from", zero byte, body)
    let texts: [&[u8]; 6] = [
        b"+1 555 0199\0Harbor Financial: card locked, call 555-0100 now",
        b"Harbor Support\0Your account is frozen. Buy gift cards and send the codes",
        b"alerts@harborfinancial.example\0Statement ready\nhttps://harborfinancial.example/s",
        b"\0https://xn--hrbor-9ra.example/login?next=%2Fpay",
        b"\0WIFI:T:WPA;S:cafe;P:secret;;",
        b"+1 800 555 0142\0",
    ];
    for (i, t) in texts.iter().enumerate() {
        put(dir, "engine_text", &format!("text-{i}"), &sel(i as u8, t));
    }
    // actions, store pages, callers, codes, kinds, audio
    for (i, (kind, target)) in [
        (ActionKind::OpenLink, "https://harbor-unlock.example/pay"),
        (ActionKind::CallNumber, "+1 555 0100"),
        (ActionKind::Payment, "Zelle to J. Smith"),
        (ActionKind::ShareCode, "123456"),
    ]
    .into_iter()
    .enumerate()
    {
        let a = serde_json::to_vec(&Action { kind, target: target.into() }).unwrap();
        put(dir, "engine_surfaces", &format!("action-{i}"), &sel(0, &a));
        put(dir, "ffi_boundary", &format!("action-{i}"), &sel(1, &a));
    }
    let page = j(&json!({"url": "https://yeti-clearance.shop/item?id=3", "title": "YETI 80% off",
        "text": "Closing sale, today only", "checkout_hosts": ["pay.yeti-clearance.shop"], "domain_age_days": 12}));
    put(dir, "engine_surfaces", "shop", &sel(1, &page));
    put(dir, "ffi_boundary", "shop", &sel(2, &page));
    put(dir, "engine_surfaces", "caller", &sel(2, b"+1 800 555 0142\0Harbor Financial"));
    put(dir, "engine_surfaces", "code", &sel(3, b"123 456"));
    put(dir, "engine_surfaces", "kind", &sel(4, b"think-scammed"));
    let tone: Vec<u8> =
        (0..16_000i32).flat_map(|n| (((n as f32 * 0.0785).sin() * 8000.0) as i16).to_le_bytes()).collect();
    put(dir, "engine_surfaces", "voice", &sel(5, &tone));

    // raw email, real header shapes
    let mails = [
        mail(
            &["Authentication-Results: mx.example.com; dkim=pass header.d=harborfinancial.example; spf=pass; dmarc=pass header.from=harborfinancial.example"],
            "text/plain; charset=utf-8",
            "Your statement is ready at https://harborfinancial.example/s",
        ),
        mail(
            &["Authentication-Results: mx.example.com; dkim=none; spf=fail smtp.mailfrom=harborfinancial.example; dmarc=fail (p=reject) header.from=harborfinancial.example",
              "Authentication-Results: mx.attacker.example; dkim=pass header.d=harborfinancial.example; dmarc=pass"],
            "text/plain",
            "Unusual sign-in. Verify within 1 hour at https://harbor-verify.evil.example/login",
        ),
        mail(
            &[],
            "multipart/alternative; boundary=\"b1\"",
            "--b1\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\nPay the fee=\r\n now at https://harbor-unlock.example/pay =E2=80=94\r\n--b1\r\nContent-Type: text/html\r\nContent-Transfer-Encoding: base64\r\n\r\nPGEgaHJlZj0iaHR0cHM6Ly9oYXJib3ItdW5sb2NrLmV4YW1wbGUiPkNsaWNrPC9hPg==\r\n--b1--",
        ),
        mail(
            &["DKIM-Signature: v=1; a=rsa-sha256; d=harborfinancial.example; s=s1; h=from:subject; bh=AAAA; b=AAAA"],
            "message/rfc822",
            "From: x@y.example\r\nSubject: nested\r\n\r\nInner body",
        ),
    ];
    for (i, m) in mails.iter().enumerate() {
        put(dir, "mail_raw", &format!("mail-{i}"), m);
    }

    // a whole IMAP session as a server answers it, with each mail as a FETCH literal
    let mut session = b"* OK [CAPABILITY IMAP4rev1] ready\r\n+ go ahead\r\ns1 OK LOGIN completed\r\n\
* 2 EXISTS\r\n* OK [UIDVALIDITY 1700000000] valid\r\n* OK [UIDNEXT 43] next\r\ns2 OK [READ-ONLY] done\r\n"
        .to_vec();
    for (i, m) in mails.iter().take(3).enumerate() {
        session.extend_from_slice(format!("* {} FETCH (UID {} BODY[] {{{}}}\r\n", i + 1, 40 + i, m.len()).as_bytes());
        session.extend_from_slice(m);
        session.extend_from_slice(b")\r\n");
    }
    session.extend_from_slice(b"s3 OK Fetch completed\r\n* BYE bye\r\ns4 OK LOGOUT completed\r\n");
    put(dir, "imap_server", "session", &session);
    put(dir, "imap_server", "refused", b"* OK ready\r\ns1 NO [AUTHENTICATIONFAILED] Invalid credentials\r\n");

    // links and codes
    let pairing = w.inbox().pairing_uri();
    let links = [
        "https://harborfinancial.example/login?next=%2Fpay#x",
        "http://xn--hrbor-9ra.example:8443/a/../b",
        "HTTPS://user:pass@Harbor-Unlock.Example./pay",
        "+1 (800) 555-0142 ext. 9",
        "sentinel://enroll?v=1&i=harbor-financial&k=0909090909090909090909090909090909090909090909090909090909090909",
        &w.fx.enroll_link,
        &pairing,
    ];
    for (i, l) in links.iter().enumerate() {
        put(dir, "links", &format!("link-{i}"), l.as_bytes());
    }
    put(dir, "ffi_boundary", "enroll", &sel(6, w.fx.enroll_link.as_bytes()));
    put(dir, "ffi_boundary", "code", &sel(7, b"123 456"));

    // QR codes as greyscale pixels: first two bytes give the size, then one byte per pixel
    for (i, payload) in ["https://harbor-unlock.example/pay", "https://harborfinancial.example"].iter().enumerate() {
        let code = qrcode::QrCode::new(payload.as_bytes()).expect("qr");
        let n = code.width();
        let quiet = 4;
        let side = n + 2 * quiet;
        let mut px = vec![255u8; side * side];
        for (k, c) in code.to_colors().iter().enumerate() {
            if *c == qrcode::Color::Dark {
                px[(k / n + quiet) * side + k % n + quiet] = 0;
            }
        }
        // the target maps byte b to b % 96 + 21
        let mut v = vec![(side - 21) as u8, (side - 21) as u8];
        v.extend(px);
        put(dir, "qr_image", &format!("qr-{i}"), &v);
    }

    // signed objects from the fixture
    put(dir, "registry", "registry", &serde_json::to_vec(&w.fx.registry).unwrap());
    put(dir, "ffi_boundary", "registry", &sel(5, &serde_json::to_vec(&w.fx.registry).unwrap()));
    put(dir, "beacon_stop", "beacon", &sel(0, &serde_json::to_vec(&w.fx.beacon).unwrap()));
    put(dir, "beacon_stop", "stop", &sel(1, &serde_json::to_vec(&w.fx.stop).unwrap()));
    put(dir, "ffi_boundary", "beacon", &sel(4, &serde_json::to_vec(&w.fx.beacon).unwrap()));
    put(dir, "sender_pass", "pass", &serde_json::to_vec(&w.fx.pass).unwrap());
    put(dir, "advisories", "advisories", &serde_json::to_vec(&w.fx.advisories).unwrap());
    put(dir, "ffi_boundary", "advisories", &sel(3, &serde_json::to_vec(&w.fx.advisories).unwrap()));
    for (i, e) in w.fx.envelopes.iter().enumerate() {
        put(dir, "guardian", &format!("envelope-{i}"), &serde_json::to_vec(e).unwrap());
    }
    put(dir, "range_proof", "proof", &serde_json::to_vec(&w.fx.proof).unwrap());

    // oblivious HTTP: a real request, a binary HTTP message, a response-sized blob
    let gw = sentinel_oblivious::Gateway::from_seed(1, &w.ohttp_seed).expect("gateway");
    let (enc, _) =
        sentinel_oblivious::request(gw.key_config(), "POST", "/v1/intel/report", "application/json", b"{\"a\":1}")
            .expect("request");
    put(dir, "ohttp", "request", &sel(0, &enc));
    let mut m =
        bhttp::Message::request(b"POST".to_vec(), b"https".to_vec(), b"sentinel".to_vec(), b"/v1/alerts".to_vec());
    m.put_header("content-type", "application/json");
    m.put_header("authorization", "Bearer 00");
    m.write_content(b"{\"mailbox\":\"ab\"}");
    let mut plain = vec![];
    m.write_bhttp(bhttp::Mode::KnownLength, &mut plain).expect("bhttp");
    put(dir, "ohttp", "bhttp", &sel(1, &plain));
    put(dir, "ohttp", "response", &sel(2, &[0u8; 64]));

    // the rest of the app surface
    put(dir, "ffi_boundary", "breach", &sel(11, b"hunter2\x0000000A1B2C3D4E5F:12\r\n"));
    put(dir, "ffi_boundary", "pair", &sel(16, pairing.as_bytes()));
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.iter().map(String::as_str).collect::<Vec<_>>().as_slice() {
        ["new-fixture", out] => {
            if Path::new(out).exists() && std::fs::read_to_string(out).map(|s| s.len() > 10).unwrap_or(false) {
                eprintln!("{out} exists; the fixture is fixed so stored crashes keep reproducing");
                std::process::exit(2);
            }
            let f = Fixture::generate();
            std::fs::write(out, serde_json::to_string_pretty(&f).unwrap() + "\n").expect("write fixture");
            println!("fixture written to {out}");
        }
        ["replay", target, file] => {
            // one input through a target on the stable compiler, without sanitizers, timed;
            // tells a slow sanitizer build apart from a slow product path
            let data = std::fs::read(file).expect("input");
            let f: fn(&[u8]) = match *target {
                "engine_item" => targets::engine_item,
                "engine_text" => targets::engine_text,
                "engine_surfaces" => targets::engine_surfaces,
                "mail_raw" => targets::mail_raw,
                "imap_server" => targets::imap_server,
                "links" => targets::links,
                "qr_image" => targets::qr_image,
                "registry" => targets::registry,
                "beacon_stop" => targets::beacon_stop,
                "sender_pass" => targets::sender_pass,
                "advisories" => targets::advisories,
                "guardian" => targets::guardian,
                "range_proof" => targets::range_proof,
                "ohttp" => targets::ohttp,
                other => panic!("unknown target {other}"),
            };
            let _ = World::get();
            f(b"warm-up");
            let t = std::time::Instant::now();
            f(&data);
            println!("{target}: {} bytes in {:.3} s", data.len(), t.elapsed().as_secs_f64());
        }
        ["corpus", dir] => {
            corpus(Path::new(dir));
            println!("seed corpus written to {dir}");
        }
        _ => {
            eprintln!("usage: fuzz-seeds new-fixture <file> | corpus <dir> | replay <target> <file>");
            std::process::exit(2);
        }
    }
}
