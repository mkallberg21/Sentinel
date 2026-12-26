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
    /// With --pkcs11-key or --agent-pkcs11-key: create those keys inside the token (once),
    /// print their public keys and exit.
    #[arg(long)]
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
    /// An automated assistant's pass signing key inside the HSM, as AGENT_ID=LABEL
    /// (repeatable; `pkcs11` feature, token as for --pkcs11-key).
    #[arg(long)]
    agent_pkcs11_key: Vec<String>,
    /// State file (member secrets, device keys, keyed phone hashes). Omit to keep state in
    /// memory only. Sealed when --state-key-file is given; plain JSON otherwise.
    #[arg(long)]
    state: Option<String>,
    /// Key that seals the state file (hex; created if missing). Keep it on different storage
    /// from the state file (a secrets mount or the institution's key management).
    #[arg(long, requires = "state")]
    state_key_file: Option<String>,
    /// Keep the state key wrapped by this AES key inside the HSM (`pkcs11` feature, token as
    /// for --pkcs11-key): the key file then holds it encrypted, and is of no use without the
    /// HSM. A plain key file is wrapped in place. With --pkcs11-provision, the AES key is
    /// created inside the token first.
    #[arg(long, requires = "state_key_file")]
    state_key_pkcs11: Option<String>,
    /// Key rotation: the key the state file is sealed under now. If the file names this key
    /// it is opened with it and saved under --state-key-file at once. Destroy the previous
    /// key file once the service has started.
    #[arg(long, requires = "state_key_file")]
    previous_state_key_file: Option<String>,
    /// Workforce edition: run as this staff tenant (the company directory's tenant id), so the
    /// `/v1/staff/...` routes answer. Off by default.
    #[arg(long, requires = "staff_audience")]
    staff_tenant: Option<String>,
    /// The audience employee devices name in their statements (this service's id).
    #[arg(long, requires = "staff_tenant")]
    staff_audience: Option<String>,
    /// Accept employee device keys that are not in secure hardware (test devices only).
    #[arg(long, requires = "staff_tenant")]
    staff_allow_software_keys: bool,
    /// Shared Signals transmitter (W12): this service's public URL, used as `iss`.
    #[arg(long, requires_all = ["staff_tenant", "staff_ssf_audience", "staff_ssf_subject_issuer", "staff_ssf_key_file"])]
    staff_ssf_issuer: Option<String>,
    /// The receiver's id, used as `aud`.
    #[arg(long, requires = "staff_ssf_issuer")]
    staff_ssf_audience: Option<String>,
    /// The identity provider that issued employees' subject ids.
    #[arg(long, requires = "staff_ssf_issuer")]
    staff_ssf_subject_issuer: Option<String>,
    /// P-256 transmitter key (created if missing); its public half is at /v1/staff/ssf/jwks.
    #[arg(long, requires = "staff_ssf_issuer")]
    staff_ssf_key_file: Option<String>,
    /// How many staff the company has (decides whether weekly reports are allowed).
    #[arg(long, requires = "staff_tenant", default_value_t = 0)]
    staff_count: u32,
    /// Weekly staff reports instead of monthly (200 staff or more only).
    #[arg(long, requires = "staff_tenant")]
    staff_weekly_reports: bool,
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
    let agents = agent_signers(&a, key.key_id());
    if a.pkcs11_provision {
        if let Some(label) = &a.state_key_pkcs11 {
            provision_wrapping_key(label);
        }
        if a.pkcs11_key.is_none() && a.agent_pkcs11_key.is_empty() && a.state_key_pkcs11.is_none() {
            eprintln!("--pkcs11-provision needs --pkcs11-key, --agent-pkcs11-key or --state-key-pkcs11");
            std::process::exit(1);
        }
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
    if let (Some(tenant), Some(audience)) = (a.staff_tenant.clone(), a.staff_audience.clone()) {
        let c = sentinel_beacon_svc::staff::Config {
            tenant,
            audience,
            hardware_only: !a.staff_allow_software_keys,
            report_period: if a.staff_weekly_reports {
                sentinel_beacon_svc::staff_report::Period::Weekly
            } else {
                sentinel_beacon_svc::staff_report::Period::Monthly
            },
            staff_count: a.staff_count,
        }
        .check()
        .unwrap_or_else(|e| {
            eprintln!("{e}");
            std::process::exit(2);
        });
        s = s.with_staff(c);
        if let (Some(issuer), Some(audience), Some(subject_issuer), Some(kf)) =
            (&a.staff_ssf_issuer, &a.staff_ssf_audience, &a.staff_ssf_subject_issuer, &a.staff_ssf_key_file)
        {
            let key = match std::fs::read_to_string(kf) {
                Ok(h) => sentinel_trust::sig::KeyPair::from_secret_hex(h.trim()).expect("staff SSF key: 32-byte hex"),
                Err(_) => {
                    let k = sentinel_trust::sig::KeyPair::generate();
                    std::fs::write(kf, k.secret_hex_dev_only()).expect("write staff SSF key");
                    k
                }
            };
            println!("shared signals transmitter key {}", key.public.id);
            s = s.with_ssf(sentinel_beacon_svc::ssf::Transmitter {
                issuer: issuer.clone(),
                audience: audience.clone(),
                subject_issuer: subject_issuer.clone(),
                key: std::sync::Arc::new(key),
            });
        }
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
    for (id, k) in agents {
        s = s.with_agent_signer(&id, k);
    }
    if let Some(f) = &a.alerts_file {
        s = s.with_alerts_file(f.into()).unwrap_or_else(|e| {
            eprintln!("{e}");
            std::process::exit(1);
        });
    }
    let state_key = a.state_key_file.as_ref().map(|f| {
        let k = StateKey::from_file_with(std::path::Path::new(f), a.state_key_pkcs11.as_deref()).unwrap_or_else(|e| {
            eprintln!("{e}");
            std::process::exit(1);
        });
        if let Some(label) = &a.state_key_pkcs11 {
            eprintln!("state key {} is kept wrapped by HSM key '{label}'", k.id());
        }
        k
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

/// The automated assistants' pass keys, from files (--agent-key) or the HSM
/// (--agent-pkcs11-key). Exits on a malformed option, a repeated agent id, or a key that is
/// also the institution's or another agent's: devices refuse an agent pass signed with the
/// institution's own key, and one key for two agents would let either speak as the other.
fn agent_signers(a: &Args, institution_key_id: &str) -> Vec<(String, std::sync::Arc<dyn KeySigner>)> {
    let fail = |e: String| -> ! {
        eprintln!("{e}");
        std::process::exit(1);
    };
    let mut out: Vec<(String, std::sync::Arc<dyn KeySigner>)> = Vec::new();
    let mut ids = std::collections::HashSet::new();
    let mut keys = std::collections::HashSet::from([institution_key_id.to_string()]);
    let specs = a.agent_key.iter().map(|s| (s, false)).chain(a.agent_pkcs11_key.iter().map(|s| (s, true)));
    for (spec, in_hsm) in specs {
        let opt = if in_hsm { "--agent-pkcs11-key wants AGENT_ID=LABEL" } else { "--agent-key wants AGENT_ID=FILE" };
        let Some((id, place)) = spec.split_once('=').filter(|(i, p)| !i.is_empty() && !p.is_empty()) else {
            fail(format!("{opt}, got {spec}"));
        };
        if !ids.insert(id.to_string()) {
            fail(format!("agent {id} is given more than once"));
        }
        let k: std::sync::Arc<dyn KeySigner> = if in_hsm {
            hsm_signer(place, a.pkcs11_provision)
        } else {
            std::sync::Arc::new(match std::fs::read_to_string(place) {
                Ok(h) => {
                    KeyPair::from_secret_hex(h.trim()).unwrap_or_else(|| fail(format!("bad agent key file {place}")))
                }
                Err(_) => {
                    let k = KeyPair::generate();
                    std::fs::write(place, k.secret_hex_dev_only()).unwrap_or_else(|e| fail(format!("{place}: {e}")));
                    k
                }
            })
        };
        if !keys.insert(k.key_id().to_string()) {
            fail(format!("agent {id} uses a key that is already the institution's or another agent's"));
        }
        println!("agent {id} key (list it in the registry): {}", serde_json::to_string(k.public()).unwrap());
        out.push((id.to_string(), k));
    }
    out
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

/// Create the AES key that wraps the state key inside the HSM. Exits if it cannot.
#[cfg(feature = "pkcs11")]
fn provision_wrapping_key(label: &str) {
    use sentinel_beacon_svc::hsm::{Pkcs11Config, Pkcs11Wrapper};
    let cfg = Pkcs11Config::from_env().unwrap_or_else(|e| {
        eprintln!("{e}");
        std::process::exit(1);
    });
    Pkcs11Wrapper::provision(&cfg, label).unwrap_or_else(|e| {
        eprintln!("{e}");
        std::process::exit(1);
    });
    eprintln!("created wrapping key '{label}' inside token '{}'", cfg.token_label);
}

#[cfg(not(feature = "pkcs11"))]
fn provision_wrapping_key(_label: &str) {
    eprintln!("--state-key-pkcs11 needs a build with the pkcs11 feature (cargo build --features pkcs11)");
    std::process::exit(1);
}

#[cfg(not(feature = "pkcs11"))]
fn hsm_signer(_label: &str, _provision: bool) -> std::sync::Arc<dyn KeySigner> {
    eprintln!(
        "--pkcs11-key and --agent-pkcs11-key need a build with the pkcs11 feature (cargo build --features pkcs11)"
    );
    std::process::exit(1);
}

fn random32() -> [u8; 32] {
    let mut k = [0u8; 32];
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut k);
    k
}
