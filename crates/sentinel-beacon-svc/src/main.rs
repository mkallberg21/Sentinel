use clap::Parser;
use sentinel_beacon_svc::sealed_state::StateKey;
use sentinel_beacon_svc::{now, router, AppState, StateFile};
use sentinel_trust::sig::{KeyPair, KeySigner};

#[derive(Parser)]
#[command(name = "sentinel-beacon-svc", about = "Contact beacon and Sender Pass service for one institution")]
struct Args {
    /// Registry id of the institution, for example harbor-financial.
    #[arg(long)]
    institution: Option<String>,
    /// File with the signing key as hex (development). Created if missing; its public key
    /// must be listed for the institution in the registry.
    #[arg(long, conflicts_with = "pkcs11_key")]
    key_file: Option<String>,
    /// Sign with the key of this label in an HSM over PKCS#11 instead of a key file (build
    /// with the `pkcs11` feature; token from SENTINEL_PKCS11_MODULE, SENTINEL_PKCS11_TOKEN and
    /// SENTINEL_PKCS11_PIN_FILE or SENTINEL_PKCS11_PIN).
    #[arg(long)]
    pkcs11_key: Option<String>,
    /// With --pkcs11-key: create the key inside the token (once), print its public key and
    /// exit.
    #[arg(long, requires = "pkcs11_key")]
    pkcs11_provision: bool,
    /// File holding one API key for all routes (development). Use --systems-file instead
    /// to give each institution system its own key, routes and rate limit.
    #[arg(long)]
    api_key_file: Option<String>,
    /// JSON list of systems: [{"name","key_sha256","scopes":["enroll","unenroll","contacts","pass","emergency","safe_code","alerts","report"],"per_minute"}].
    #[arg(long)]
    systems_file: Option<String>,
    /// Append-only, hash-chained audit log of every API call.
    #[arg(long)]
    audit_log: Option<String>,
    /// Key for the customer tags in the audit log (32 bytes hex; created if missing).
    #[arg(long)]
    audit_key_file: Option<String>,
    /// Check an audit log's chain and exit (0 intact, 1 broken).
    #[arg(long)]
    verify_audit: Option<String>,
    /// The tenant's branding (sentinel_branding::TenantBranding JSON). Omit for Sentinel by K6 Labs.
    #[arg(long)]
    branding_file: Option<String>,
    /// Serve several institutions, each under /t/{tenant}/ with its own keys, systems,
    /// audit log and branding (JSON list; see sandbox/tenants.json). Replaces the
    /// single-institution options.
    #[arg(long)]
    tenants_file: Option<String>,
    /// Breach containment (docs/BREACH-CONTAINMENT.md): while this file exists the beacon is
    /// not served; POST /v1/pause creates it; deleting it on this host is the only resume.
    #[arg(long)]
    pause_file: Option<String>,
    /// Security events as JSON lines (no member data), for the institution's monitoring.
    #[arg(long)]
    security_log: Option<String>,
    /// Member phone lookup key (hex), kept apart from the state file; created if missing.
    #[arg(long)]
    lookup_key_file: Option<String>,
    /// Contacts recorded for one member per hour before more are refused.
    #[arg(long, default_value_t = 20)]
    member_contacts_per_hour: u32,
    /// Contacts in one minute above which the service pauses itself.
    #[arg(long, default_value_t = 20_000)]
    max_contacts_per_minute: u32,
    /// Vendor webhooks (Twilio, generic) that record contacts: JSON list, see
    /// sandbox/connectors.json and docs/BEACON-SERVICE.md.
    #[arg(long)]
    connectors_file: Option<String>,
    /// Member alerts for the fraud desk ("is this really you?", "I think I've been scammed"):
    /// JSON lines with member references, reloaded at start (docs/MEMBER-ALERTS.md).
    #[arg(long)]
    alerts_file: Option<String>,
    /// An automated assistant's pass signing key, as AGENT_ID=FILE (repeatable; the file is
    /// created if missing). List each agent with its public key and scope in the registry.
    #[arg(long)]
    agent_key: Vec<String>,
    /// State file (member secrets, device keys, keyed phone hashes). Omit to keep state in
    /// memory only. Sealed when --state-key-file is given; plain JSON otherwise.
    #[arg(long)]
    state: Option<String>,
    /// Key that seals the state file (hex; created if missing). Keep it on different storage
    /// from the state file (a secrets mount or the institution's key management).
    #[arg(long, requires = "state")]
    state_key_file: Option<String>,
    /// Key rotation: the key the state file is sealed under now. If the file names this key
    /// it is opened with it and saved under --state-key-file at once. Destroy the previous
    /// key file once the service has started.
    #[arg(long, requires = "state_key_file")]
    previous_state_key_file: Option<String>,
    #[arg(long, default_value = "127.0.0.1:8787")]
    listen: String,
}

#[tokio::main]
async fn main() {
    let a = Args::parse();
    if let Some(p) = &a.verify_audit {
        match sentinel_beacon_svc::audit::verify(std::path::Path::new(p)) {
            Ok(n) => {
                println!("audit log intact: {n} entries");
                return;
            }
            Err(e) => {
                eprintln!("audit log broken: {e}");
                std::process::exit(1);
            }
        }
    }
    if let Some(f) = &a.tenants_file {
        let tenants = match sentinel_beacon_svc::tenants::load(std::path::Path::new(f), now) {
            Ok(t) => t,
            Err(e) => {
                eprintln!("{e}");
                std::process::exit(1);
            }
        };
        for t in &tenants {
            let b = t.state.branding();
            println!(
                "tenant {} (institution {}): branding {}{}",
                t.id,
                t.institution,
                b.branding.display_name,
                if b.white_label { ", white label" } else { "" }
            );
        }
        let l = tokio::net::TcpListener::bind(&a.listen).await.expect("bind");
        println!("listening on {}", a.listen);
        axum::serve(l, sentinel_beacon_svc::tenants::router(&tenants)).await.expect("serve");
        return;
    }
    let institution = a.institution.clone().expect("--institution");
    let key: std::sync::Arc<dyn KeySigner> = match &a.pkcs11_key {
        Some(label) => hsm_signer(label, a.pkcs11_provision),
        None => {
            let key_file = a.key_file.clone().expect("--key-file or --pkcs11-key");
            std::sync::Arc::new(match std::fs::read_to_string(&key_file) {
                Ok(h) => KeyPair::from_secret_hex(h.trim()).expect("bad key file"),
                Err(_) => {
                    let k = KeyPair::generate();
                    std::fs::write(&key_file, k.secret_hex_dev_only()).expect("write key file");
                    k
                }
            })
        }
    };
    println!("institution {} signing key id {}", institution, key.key_id());
    println!("public key (list it in the registry): {}", serde_json::to_string(key.public()).unwrap());
    if a.pkcs11_provision {
        return;
    }
    let api_key = match &a.api_key_file {
        Some(f) => std::fs::read_to_string(f).expect("read api key file").trim().to_string(),
        // no shared key: only the systems file's keys work
        None => hex::encode(random32()),
    };
    let mut s = AppState::with_signer(&institution, key, &api_key, now);
    if let Some(f) = &a.systems_file {
        let systems: Vec<sentinel_beacon_svc::System> =
            serde_json::from_str(&std::fs::read_to_string(f).expect("read systems file")).expect("systems file JSON");
        println!(
            "{} institution systems: {}",
            systems.len(),
            systems.iter().map(|s| s.name.as_str()).collect::<Vec<_>>().join(", ")
        );
        s = s.with_systems(systems);
    } else if a.api_key_file.is_none() {
        panic!("give --api-key-file or --systems-file");
    }
    if let Some(p) = &a.audit_log {
        let kf = a.audit_key_file.clone().expect("--audit-key-file with --audit-log");
        let k = match std::fs::read_to_string(&kf) {
            Ok(h) => <[u8; 32]>::try_from(hex::decode(h.trim()).expect("audit key hex")).expect("32 bytes"),
            Err(_) => {
                let k = random32();
                std::fs::write(&kf, hex::encode(k)).expect("write audit key");
                k
            }
        };
        s = s.with_audit(sentinel_beacon_svc::audit::AuditLog::open(std::path::Path::new(p), k).expect("audit log"));
        println!("audit log {p}");
    }
    if let Some(b) = &a.branding_file {
        s = s.with_branding(b.into());
        println!("branding: {}", s.branding().branding.display_name);
    }
    s = s.with_guard(sentinel_beacon_svc::guard::GuardConfig {
        member_contacts_per_hour: a.member_contacts_per_hour,
        max_contacts_per_minute: a.max_contacts_per_minute,
    });
    if let Some(f) = &a.pause_file {
        s = s.with_pause_file(f.into());
    }
    if let Some(f) = &a.security_log {
        s = s.with_security_log(f.into());
    }
    if let Some(f) = &a.lookup_key_file {
        s = s.with_lookup_key_file(std::path::Path::new(f)).unwrap_or_else(|e| {
            eprintln!("{e}");
            std::process::exit(1);
        });
    }
    if let Some(f) = &a.connectors_file {
        s = match s.with_connectors(std::path::Path::new(f)) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("{e}");
                std::process::exit(1);
            }
        };
        println!("connectors: {}", s.connector_names().join(", "));
    }
    for spec in &a.agent_key {
        let Some((id, file)) = spec.split_once('=') else {
            eprintln!("--agent-key wants AGENT_ID=FILE, got {spec}");
            std::process::exit(1);
        };
        let k = match std::fs::read_to_string(file) {
            Ok(h) => KeyPair::from_secret_hex(h.trim()).expect("bad agent key file"),
            Err(_) => {
                let k = KeyPair::generate();
                std::fs::write(file, k.secret_hex_dev_only()).expect("write agent key file");
                k
            }
        };
        println!("agent {id} key (list it in the registry): {}", serde_json::to_string(&k.public).unwrap());
        s = s.with_agent(id, k);
    }
    if let Some(f) = &a.alerts_file {
        s = s.with_alerts_file(f.into()).unwrap_or_else(|e| {
            eprintln!("{e}");
            std::process::exit(1);
        });
    }
    let state_key = a.state_key_file.as_ref().map(|f| {
        StateKey::from_file(std::path::Path::new(f)).unwrap_or_else(|e| {
            eprintln!("{e}");
            std::process::exit(1);
        })
    });
    if let Some(p) = &a.state {
        let path = std::path::PathBuf::from(p);
        // fail closed: a sealed file that does not open stops the service, and is left as
        // it is, so no save can replace the members' secrets with an empty state
        let previous = a.previous_state_key_file.as_ref().map(|f| {
            StateKey::from_existing_file(std::path::Path::new(f)).unwrap_or_else(|e| {
                eprintln!("{e}");
                std::process::exit(1);
            })
        });
        let previous_id = previous.as_ref().map(|k| k.id());
        let (st, found) = s.with_state_store_rotating(path.clone(), state_key, previous).unwrap_or_else(|e| {
            eprintln!("{e}");
            std::process::exit(1);
        });
        s = st;
        match (s.state_key_id(), found) {
            (Some(id), StateFile::Plain) => {
                eprintln!("state file {} was plain; it is now sealed (key {id})", path.display())
            }
            (Some(id), StateFile::Rotated) => eprintln!(
                "state file {} resealed under key {id} (was {}); the previous key file can now be destroyed",
                path.display(),
                previous_id.unwrap_or_default()
            ),
            (None, _) => eprintln!(
                "warning: state file {} holds member secrets in plain form; pass --state-key-file \
                 (a key on different storage) to seal it",
                path.display()
            ),
            _ => {}
        }
    }
    // rebuild the beacon every minute (state is saved by each change, not on a timer)
    let bg = s.clone();
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(std::time::Duration::from_secs(60));
        loop {
            tick.tick().await;
            bg.refresh();
        }
    });
    let l = tokio::net::TcpListener::bind(&a.listen).await.expect("bind");
    println!("listening on {}", a.listen);
    axum::serve(l, router(s)).await.expect("serve");
}

/// The signing key in the HSM (provisioned first if asked). Exits if it cannot be used.
#[cfg(feature = "pkcs11")]
fn hsm_signer(label: &str, provision: bool) -> std::sync::Arc<dyn KeySigner> {
    use sentinel_beacon_svc::hsm::{Pkcs11Config, Pkcs11Signer};
    let fail = |e: String| -> ! {
        eprintln!("{e}");
        std::process::exit(1);
    };
    let cfg = Pkcs11Config::from_env().unwrap_or_else(|e| fail(e));
    if provision {
        Pkcs11Signer::provision(&cfg, label).unwrap_or_else(|e| fail(e));
        eprintln!("created signing key '{label}' inside token '{}'", cfg.token_label);
    }
    let s = Pkcs11Signer::open(&cfg, label).unwrap_or_else(|e| fail(e));
    eprintln!("signing with HSM key '{label}' on token '{}' (sensitive, never extractable)", cfg.token_label);
    std::sync::Arc::new(s)
}

#[cfg(not(feature = "pkcs11"))]
fn hsm_signer(_label: &str, _provision: bool) -> std::sync::Arc<dyn KeySigner> {
    eprintln!("--pkcs11-key needs a build with the pkcs11 feature (cargo build --features pkcs11)");
    std::process::exit(1);
}

fn random32() -> [u8; 32] {
    let mut k = [0u8; 32];
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut k);
    k
}
