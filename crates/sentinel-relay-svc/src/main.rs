use clap::Parser;
use sentinel_relay_svc::{now, router, Relay};

#[derive(Parser)]
#[command(name = "sentinel-relay-svc", about = "Guardian alert relay")]
struct Args {
    #[arg(long, default_value = "127.0.0.1:8788")]
    listen: String,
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
}

#[tokio::main]
async fn main() {
    let a = Args::parse();
    let mut r = Relay::new(now);
    r.intel.threshold = a.intel_threshold.max(1);
    r.intel.pow_bits = a.pow_bits;
    r.intel.maturity_secs = a.maturity_secs;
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
    // the client address is used only to group reports by network (see intel.rs)
    axum::serve(l, router(r).into_make_service_with_connect_info::<std::net::SocketAddr>()).await.expect("serve");
}
