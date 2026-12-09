use clap::Parser;
use sentinel_beacon_svc::{now, router, AppState};
use sentinel_trust::sig::KeyPair;

#[derive(Parser)]
#[command(name = "sentinel-beacon-svc", about = "Contact beacon and Sender Pass service for one institution")]
struct Args {
    /// Registry id of the institution, for example harbor-financial.
    #[arg(long)]
    institution: String,
    /// File with the signing key as hex (development). Created if missing; its public key
    /// must be listed for the institution in the registry.
    #[arg(long)]
    key_file: String,
    /// File holding the API key the institution's systems send as a bearer token.
    #[arg(long)]
    api_key_file: String,
    /// Development state file (customer secrets). Omit to keep state in memory only.
    #[arg(long)]
    state: Option<String>,
    #[arg(long, default_value = "127.0.0.1:8787")]
    listen: String,
}

#[tokio::main]
async fn main() {
    let a = Args::parse();
    let key = match std::fs::read_to_string(&a.key_file) {
        Ok(h) => KeyPair::from_secret_hex(h.trim()).expect("bad key file"),
        Err(_) => {
            let k = KeyPair::generate();
            std::fs::write(&a.key_file, k.secret_hex_dev_only()).expect("write key file");
            k
        }
    };
    println!("institution {} signing key id {}", a.institution, key.public.id);
    println!("public key (list it in the registry): {}", serde_json::to_string(&key.public).unwrap());
    let api_key = std::fs::read_to_string(&a.api_key_file).expect("read api key file");
    let s = AppState::new(&a.institution, key, api_key.trim(), now);
    if let Some(p) = &a.state {
        if let Ok(t) = std::fs::read_to_string(p) {
            s.import_customers(serde_json::from_str(&t).expect("state file"));
        }
    }
    // rebuild the beacon every minute and save state
    let bg = s.clone();
    let state_path = a.state.clone();
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(std::time::Duration::from_secs(60));
        loop {
            tick.tick().await;
            bg.refresh();
            if let Some(p) = &state_path {
                let _ = std::fs::write(p, serde_json::to_string(&bg.export_customers()).unwrap());
            }
        }
    });
    let l = tokio::net::TcpListener::bind(&a.listen).await.expect("bind");
    println!("listening on {}", a.listen);
    axum::serve(l, router(s)).await.expect("serve");
}
