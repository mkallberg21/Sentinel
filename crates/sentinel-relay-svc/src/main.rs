use clap::Parser;
use sentinel_relay_svc::{now, router, Relay};

#[derive(Parser)]
#[command(name = "sentinel-relay-svc", about = "Guardian alert relay")]
struct Args {
    #[arg(long, default_value = "127.0.0.1:8788")]
    listen: String,
    /// How many different reporters must report a store before it is published.
    #[arg(long, default_value_t = 3)]
    intel_threshold: usize,
}

#[tokio::main]
async fn main() {
    let a = Args::parse();
    let mut r = Relay::new(now);
    r.threshold = a.intel_threshold.max(1);
    let bg = r.clone();
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(std::time::Duration::from_secs(3600));
        loop {
            tick.tick().await;
            bg.sweep();
        }
    });
    let l = tokio::net::TcpListener::bind(&a.listen).await.expect("bind");
    println!("guardian relay listening on {}", a.listen);
    axum::serve(l, router(r)).await.expect("serve");
}
