//! The oblivious relay (RFC 9458): run by a different company from the Sentinel service.
//!
//! It forwards encrypted requests from devices to the service's gateway and the encrypted
//! responses back. It sees each device's IP address but only ciphertext; the gateway sees
//! the requests but only this relay's address. It keeps no logs, forwards no device
//! headers, and adds two of its own:
//!
//! - `sentinel-network`: a keyed hash of the device's network (IPv4 /24, IPv6 /48) made with
//!   this relay's secret, so the service can count one network once per scam-store report
//!   without learning addresses;
//! - `sentinel-relay-auth`: the secret shared with the gateway, proving the tag came from
//!   this relay.
//!
//!   sentinel-oblivious-relay --gateway https://service.example --secret-file relay.secret

use axum::body::{to_bytes, Body};
use axum::extract::{ConnectInfo, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Extension, Router};
use clap::Parser;
use sentinel_oblivious::{KEYS_TYPE, REQUEST_TYPE, RESPONSE_TYPE};
use sentinel_relay_svc::proxy::TrustedProxies;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

#[derive(Parser)]
#[command(name = "sentinel-oblivious-relay", about = "Oblivious HTTP relay for Sentinel")]
struct Args {
    #[arg(long, default_value = "127.0.0.1:8790")]
    listen: String,
    /// The service's gateway base address (its `/ohttp` and `/ohttp-keys`).
    #[arg(long)]
    gateway: String,
    /// File with the secret shared with the gateway (`--relay-secret-file` there).
    #[arg(long)]
    secret_file: String,
    /// Addresses or CIDR ranges of the TLS proxy in front of this relay (comma-separated).
    /// Requests from them are tagged with the network in their X-Forwarded-For header;
    /// without this, every device behind the proxy gets the proxy's network tag.
    #[arg(long, default_value = "")]
    trusted_proxy: String,
}

struct Cfg {
    gateway: String,
    secret: String,
    agent: ureq::Agent,
    proxies: TrustedProxies,
}

fn network_tag(secret: &str, ip: IpAddr) -> String {
    let prefix = match ip {
        IpAddr::V4(a) => {
            let o = a.octets();
            format!("v4|{}.{}.{}", o[0], o[1], o[2])
        }
        IpAddr::V6(a) => {
            let s = a.segments();
            format!("v6|{:x}:{:x}:{:x}", s[0], s[1], s[2])
        }
    };
    let h = sentinel_trust::hmac256(secret.as_bytes(), &[b"sentinel-relay-network/v1|", prefix.as_bytes()]);
    h[..12].iter().map(|b| format!("{b:02x}")).collect()
}

async fn forward(
    State(c): State<Arc<Cfg>>,
    ci: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    body: Body,
) -> Response {
    let Ok(enc) = to_bytes(body, 80 * 1024).await else { return StatusCode::PAYLOAD_TOO_LARGE.into_response() };
    let peer = ci.map(|c| c.0 .0.ip()).unwrap_or(IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED));
    let ip = c.proxies.client(peer, &headers);
    let tag = network_tag(&c.secret, ip);
    let r = tokio::task::spawn_blocking(move || {
        let resp = c
            .agent
            .post(&format!("{}/ohttp", c.gateway))
            .set("content-type", REQUEST_TYPE)
            .set("sentinel-network", &tag)
            .set("sentinel-relay-auth", &c.secret)
            .send_bytes(&enc);
        match resp {
            Ok(r) => {
                let mut b = vec![];
                use std::io::Read;
                r.into_reader()
                    .take(2 * 1024 * 1024)
                    .read_to_end(&mut b)
                    .map(|_| b)
                    .map_err(|_| StatusCode::BAD_GATEWAY)
            }
            Err(ureq::Error::Status(s, _)) => Err(StatusCode::from_u16(s).unwrap_or(StatusCode::BAD_GATEWAY)),
            Err(_) => Err(StatusCode::BAD_GATEWAY),
        }
    })
    .await;
    match r {
        Ok(Ok(b)) => ([("content-type", RESPONSE_TYPE)], b).into_response(),
        Ok(Err(s)) => s.into_response(),
        Err(_) => StatusCode::BAD_GATEWAY.into_response(),
    }
}

async fn keys(State(c): State<Arc<Cfg>>) -> Response {
    let r = tokio::task::spawn_blocking(move || {
        let r = c.agent.get(&format!("{}/ohttp-keys", c.gateway)).call().map_err(|_| ())?;
        let mut b = vec![];
        use std::io::Read;
        r.into_reader().take(4096).read_to_end(&mut b).map_err(|_| ())?;
        Ok::<_, ()>(b)
    })
    .await;
    match r {
        Ok(Ok(b)) => ([("content-type", KEYS_TYPE)], b).into_response(),
        _ => StatusCode::BAD_GATEWAY.into_response(),
    }
}

/// Idle connections to the gateway kept for reuse (one per request in flight, up to this).
const MAX_UPSTREAM_IDLE: usize = 512;

#[tokio::main]
async fn main() {
    let a = Args::parse();
    let secret = std::fs::read_to_string(&a.secret_file).expect("read secret file").trim().to_string();
    assert!(secret.len() >= 32, "use a secret of at least 32 characters");
    let cfg = Arc::new(Cfg {
        gateway: a.gateway.trim_end_matches('/').to_string(),
        secret,
        // Keep connections to the gateway open for reuse. ureq keeps one idle connection per
        // host by default, so under load every other request opened a new connection and the
        // relay ran out of local ports: 2.7% of beacon requests failed with 502 at 16
        // simulated devices and 54% at 64 in the first load test (docs/OPERATIONS.md, Sizing).
        agent: ureq::AgentBuilder::new()
            .timeout(Duration::from_secs(20))
            .max_idle_connections(MAX_UPSTREAM_IDLE)
            .max_idle_connections_per_host(MAX_UPSTREAM_IDLE)
            .build(),
        proxies: TrustedProxies::parse(&a.trusted_proxy).expect("--trusted-proxy"),
    });
    let app = Router::new()
        .route("/", post(forward))
        .route("/ohttp-keys", get(keys))
        .route("/healthz", get(|| async { "ok" }))
        .with_state(cfg);
    let l = tokio::net::TcpListener::bind(&a.listen).await.expect("bind");
    println!("oblivious relay listening on {} (no logs)", a.listen);
    axum::serve(l, app.into_make_service_with_connect_info::<SocketAddr>()).await.expect("serve");
}
