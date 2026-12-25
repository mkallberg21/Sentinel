use clap::Parser;
use sentinel_relay_svc::{now, router, Relay};

#[derive(Parser)]
#[command(name = "sentinel-relay-svc", about = "Guardian alert relay")]
struct Args {
    /// Where breach ranges are fetched for `/v1/breach/range/{prefix}` (empty turns the route off).
    #[arg(long, default_value = "https://api.pwnedpasswords.com")]
    breach_upstream: String,
    #[arg(long, default_value = "127.0.0.1:8788")]
    listen: String,
    /// Email and phone breach hashes for `/v1/exposure/range/{prefix}` (`FULLHASH:COUNT`
    /// lines). TEST DATA ONLY until a breach data licence is signed; absent turns the route off.
    #[arg(long)]
    exposure_test_file: Option<String>,
    /// How many different mature reporters, on as many networks, must report a store.
    #[arg(long, default_value_t = 3)]
    intel_threshold: usize,
    /// Proof-of-work difficulty for registering a reporter key.
    #[arg(long, default_value_t = sentinel_relay_svc::intel::DEFAULT_POW_BITS)]
    pow_bits: u32,
    /// Seconds before a new reporter key's reports count.
    #[arg(long, default_value_t = sentinel_relay_svc::intel::DEFAULT_MATURITY_SECS)]
    maturity_secs: u64,
    /// Lookalike watch output (from `sentinel-watch`), reloaded every hour.
    #[arg(long)]
    watch_file: Option<String>,
    /// Signed threat advisories to serve at /v1/advisories (written by sentinel-watchtower).
    #[arg(long)]
    advisories_file: Option<String>,
    /// Emergency stop notices in force (JSON, kept across restarts). Needs --registry-file;
    /// see docs/BREACH-CONTAINMENT.md.
    #[arg(long)]
    stops_file: Option<String>,
    /// Federated registry bundle to serve at /v1/registry/federated (`sentinel registry publish`).
    #[arg(long)]
    federated_registry_file: Option<String>,
    /// Signed registry to serve at /v1/registry.
    #[arg(long)]
    registry_file: Option<String>,
    /// Serve self-serve sender onboarding (docs/SENDER-NETWORK.md), keeping applications in
    /// this file. Needs --senders-operator-token-file and --senders-key-file.
    #[arg(long)]
    senders_file: Option<String>,
    /// The operator's bearer token for review, suspend, export and metrics.
    #[arg(long)]
    senders_operator_token_file: Option<String>,
    /// 32-byte hex key for domain proof tokens (created if missing).
    #[arg(long)]
    senders_key_file: Option<String>,
    /// JSON object of institution id to beacon URL; serves /v1/beacon/{id} from them.
    #[arg(long)]
    beacon_sources: Option<String>,
    /// Serve the Oblivious HTTP gateway (`/ohttp`, `/ohttp-keys`) with the key derived from
    /// this 32-byte hex seed file (created if missing).
    #[arg(long)]
    ohttp_seed_file: Option<String>,
    /// Secret shared with the oblivious relay, so its network tags are trusted.
    #[arg(long)]
    relay_secret_file: Option<String>,
    /// Serve the weekly report routes; subscriptions (with email addresses) are kept in
    /// this file.
    #[arg(long)]
    report_state_file: Option<String>,
    /// Public address of this service, for the confirm and stop links in emails.
    #[arg(long, default_value = "http://127.0.0.1:8788")]
    report_public_url: String,
    /// Write report emails to this folder instead of sending them (development).
    #[arg(long)]
    report_outbox: Option<String>,
    /// File holding a Postmark server token; reports are sent through Postmark.
    #[arg(long)]
    postmark_token_file: Option<String>,
    /// Sender address for report emails (must be verified with the mail provider).
    #[arg(long, default_value = "Sentinel <reports@projectrobz.com>")]
    report_from: String,
    /// Desktop subscriptions through Stripe (docs/BILLING.md): a JSON file with
    /// `api_key_file` (restricted key), `webhook_secret_file`, `signing_key_file` (created if
    /// missing; list its public key in the registry with `--billing-key`), `prices`
    /// (plan to Stripe Price id), `success_url`, `cancel_url` and `state_file`.
    #[arg(long)]
    billing_config: Option<String>,
    /// Addresses or CIDR ranges of the TLS proxy in front of this service (comma-separated).
    /// Requests from them are attributed to the address in their X-Forwarded-For header.
    #[arg(long, default_value = "")]
    trusted_proxy: String,
    /// Keep queued guardian alerts and the threshold intel (with its key) across restarts in
    /// this file, sealed under --state-key-file (docs/OPERATIONS.md, Backups).
    #[arg(long, requires = "state_key_file")]
    state_file: Option<String>,
    /// 32-byte hex key that seals --state-file (created if missing). Keep it on other storage.
    #[arg(long, requires = "state_file")]
    state_key_file: Option<String>,
    /// Weeks of free trial shown in the reports.
    #[arg(long, default_value_t = 8)]
    trial_weeks: u32,
}

#[tokio::main]
async fn main() {
    let a = Args::parse();
    let mut r = Relay::new(now);
    r.intel.threshold = a.intel_threshold.max(1);
    r.intel.pow_bits = a.pow_bits;
    r.intel.maturity_secs = a.maturity_secs;
    r.intel.proxies = sentinel_relay_svc::proxy::TrustedProxies::parse(&a.trusted_proxy).expect("--trusted-proxy");
    if let (Some(f), Some(k)) = (&a.state_file, &a.state_key_file) {
        let store = sentinel_relay_svc::persist::Store::new(f.into(), std::path::Path::new(k)).unwrap_or_else(|e| {
            eprintln!("{e}");
            std::process::exit(2);
        });
        match store.load() {
            Ok(Some(s)) => {
                let (boxes, stores) = (s.mailboxes.len(), s.intel.reports.len());
                r.restore(s).unwrap_or_else(|e| {
                    eprintln!("{e}");
                    std::process::exit(2);
                });
                println!("relay state: {boxes} guardian mailboxes, {stores} reported fingerprints restored");
            }
            Ok(None) => println!("relay state: new file"),
            Err(e) => {
                eprintln!("{e}");
                std::process::exit(2);
            }
        }
        r.store = Some(store);
    }
    if let Some(store) = r.store.clone() {
        let fr = r.clone();
        tokio::spawn(async move {
            let mut tick =
                tokio::time::interval(std::time::Duration::from_secs(sentinel_relay_svc::persist::FLUSH_SECS));
            loop {
                tick.tick().await;
                if let Err(e) = store.flush(&fr) {
                    eprintln!("relay state not saved: {e}");
                }
            }
        });
    }
    let bg = r.clone();
    let watch = a.watch_file.clone();
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(std::time::Duration::from_secs(3600));
        loop {
            tick.tick().await;
            bg.sweep();
            if let Some(w) = &watch {
                match std::fs::read_to_string(w).map_err(|e| e.to_string()).and_then(|t| bg.intel.load_watch(&t)) {
                    Ok(n) => println!("watch list: {n} lookalike sites"),
                    Err(e) => eprintln!("watch list not loaded: {e}"),
                }
            }
        }
    });
    let l = tokio::net::TcpListener::bind(&a.listen).await.expect("bind");
    println!("guardian relay listening on {}", a.listen);
    let final_relay = r.clone();
    let mut app = router(r);
    if let Some(f) = &a.advisories_file {
        app = sentinel_relay_svc::with_advisories(app, f.into());
    }
    if let Some(f) = &a.federated_registry_file {
        app = sentinel_relay_svc::with_federated_registry(app, f.into());
    }
    let mut stops = None;
    if let Some(f) = &a.registry_file {
        app = sentinel_relay_svc::with_registry(app, f.into());
        let (with, s) = sentinel_relay_svc::with_stops(app, f.into(), a.stops_file.as_ref().map(Into::into));
        let n = s.lock().map(|g| g.len()).unwrap_or(0);
        println!("emergency stops: {n} in force");
        app = with;
        stops = Some(s);
    }
    if let Some(f) = &a.beacon_sources {
        let m: std::collections::HashMap<String, String> =
            serde_json::from_str(&std::fs::read_to_string(f).expect("read beacon sources"))
                .expect("beacon sources JSON");
        app = sentinel_relay_svc::with_beacon_proxy_and_stops(app, m, stops.clone());
    }
    if let Some(f) = &a.senders_file {
        use sentinel_relay_svc::senders::{self, Providers, Senders};
        let token =
            std::fs::read_to_string(a.senders_operator_token_file.as_ref().expect("--senders-operator-token-file"))
                .expect("read operator token");
        let kf = a.senders_key_file.as_ref().expect("--senders-key-file");
        let key: [u8; 32] = match std::fs::read_to_string(kf) {
            Ok(h) => hex::decode(h.trim()).ok().and_then(|b| b.try_into().ok()).expect("senders key: 32-byte hex"),
            Err(_) => {
                let mut k = [0u8; 32];
                rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut k);
                std::fs::write(kf, hex::encode(k)).expect("write senders key");
                k
            }
        };
        // organizations already listed, for the name-collision check
        let listed = a
            .registry_file
            .as_ref()
            .and_then(|r| std::fs::read_to_string(r).ok())
            .and_then(|t| serde_json::from_str::<sentinel_trust::registry::SignedRegistry>(&t).ok())
            .map(|r| r.body.institutions)
            .unwrap_or_default();
        let providers = Providers {
            fetch_well_known: senders::fetch_well_known,
            // no SMS or voice provider account yet: number proofs cannot be sent (GAP)
            send_code: senders::no_sms,
            rdap: sentinel_relay_svc::intel::rdap_lookup,
            lei_name: senders::gleif_lei_name,
            clock: now,
        };
        let s = Senders::new(providers, listed, token.trim(), key).with_file(f.into()).expect("senders file");
        println!("sender onboarding: {} applications", s.count());
        app = senders::with_senders(app, s);
    }
    if let Some(f) = &a.exposure_test_file {
        let text = std::fs::read_to_string(f).expect("read exposure test file");
        println!("exposure check: serving TEST DATA from {f}");
        app = sentinel_relay_svc::with_exposure_ranges(app, &text);
    }
    if !a.breach_upstream.is_empty() {
        app = sentinel_relay_svc::with_breach_proxy(app, a.breach_upstream.clone());
    }
    if let Some(f) = &a.report_state_file {
        use sentinel_relay_svc::report::{with_reports, Mailer, Reports};
        let mailer = match (&a.postmark_token_file, &a.report_outbox) {
            (Some(t), _) => Mailer::Postmark {
                server_token: std::fs::read_to_string(t).expect("read postmark token").trim().to_string(),
                from: a.report_from.clone(),
            },
            (None, Some(o)) => Mailer::Outbox(o.into()),
            (None, None) => panic!("--report-state-file needs --postmark-token-file or --report-outbox"),
        };
        let r = Reports::new(mailer, &a.report_public_url, Some(f.into()), a.trial_weeks, now);
        println!("weekly reports: {} subscriptions", r.subscriptions());
        app = with_reports(app, r);
    }
    if let Some(f) = &a.billing_config {
        app = sentinel_relay_svc::billing::with_billing(app, billing_from(f));
        println!("billing: on");
    }
    if let Some(p) = &a.ohttp_seed_file {
        let hex = std::fs::read_to_string(p).unwrap_or_else(|_| {
            use rand::RngCore;
            let mut b = [0u8; 32];
            rand::rngs::OsRng.fill_bytes(&mut b);
            let h: String = b.iter().map(|x| format!("{x:02x}")).collect();
            std::fs::write(p, &h).expect("write seed file");
            h
        });
        let seed: Vec<u8> =
            (0..32).map(|i| u8::from_str_radix(&hex.trim()[i * 2..i * 2 + 2], 16).expect("seed hex")).collect();
        let gw = sentinel_oblivious::Gateway::from_seed(1, &seed.try_into().unwrap()).expect("gateway key");
        let secret =
            a.relay_secret_file.as_ref().map(|f| std::fs::read_to_string(f).expect("relay secret").trim().to_string());
        app = sentinel_relay_svc::gateway::with_gateway(app, std::sync::Arc::new(gw), secret.as_deref());
        println!("oblivious gateway on /ohttp");
    }
    // the client address is used only to group reports by network (see intel.rs)
    let shutdown = async {
        // Ctrl-C, or SIGTERM from `docker compose stop` / the host
        #[cfg(unix)]
        {
            let mut term =
                tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).expect("SIGTERM handler");
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {}
                _ = term.recv() => {}
            }
        }
        #[cfg(not(unix))]
        let _ = tokio::signal::ctrl_c().await;
    };
    axum::serve(l, app.into_make_service_with_connect_info::<std::net::SocketAddr>())
        .with_graceful_shutdown(shutdown)
        .await
        .expect("serve");
    if let Some(store) = &final_relay.store {
        store.mark();
        match store.flush(&final_relay) {
            Ok(_) => println!("relay state saved"),
            Err(e) => eprintln!("relay state not saved: {e}"),
        }
    }
}

/// Read the billing configuration (docs/BILLING.md). Secrets come from their own files so the
/// configuration itself can be shared.
fn billing_from(path: &str) -> sentinel_relay_svc::billing::Billing {
    use sentinel_relay_svc::billing::{Billing, BillingConfig};
    let c: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(path).expect("read billing config"))
        .expect("billing config JSON");
    let s = |k: &str| c[k].as_str().unwrap_or_else(|| panic!("billing config: {k}")).to_string();
    let secret = |k: &str| std::fs::read_to_string(s(k)).unwrap_or_else(|_| panic!("read {k}")).trim().to_string();
    let key_file = s("signing_key_file");
    let key = match std::fs::read_to_string(&key_file) {
        Ok(t) => sentinel_trust::sig::KeyPair::from_secret_hex(t.trim()).expect("billing signing key"),
        Err(_) => {
            let k = sentinel_trust::sig::KeyPair::generate();
            std::fs::write(&key_file, k.secret_hex_dev_only()).expect("write billing signing key");
            std::fs::write(format!("{key_file}.pub.json"), serde_json::to_string_pretty(&k.public).unwrap())
                .expect("write billing public key");
            k
        }
    };
    let prices = serde_json::from_value(c["prices"].clone()).expect("billing config: prices");
    Billing::new(BillingConfig {
        api_key: secret("api_key_file"),
        webhook_secret: secret("webhook_secret_file"),
        prices,
        success_url: s("success_url"),
        cancel_url: s("cancel_url"),
        stripe_base: c["stripe_base"].as_str().unwrap_or("https://api.stripe.com").to_string(),
        key: std::sync::Arc::new(key),
        state_file: Some(s("state_file").into()),
        clock: now,
    })
}
