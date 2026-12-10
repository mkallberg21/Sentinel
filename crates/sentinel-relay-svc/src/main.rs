use clap::Parser;
use sentinel_relay_svc::{now, router, Relay};

#[derive(Parser)]
#[command(name = "sentinel-relay-svc", about = "Guardian alert relay")]
struct Args {
    #[arg(long, default_value = "127.0.0.1:8788")]
    listen: String,
}

#[tokio::main]
async fn main() {
    let a = Args::parse();
    let r = Relay::new(now);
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
