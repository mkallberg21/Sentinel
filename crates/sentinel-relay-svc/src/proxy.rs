//! The client's address when the service runs behind a TLS proxy (docs/OPERATIONS.md).
//!
//! The intel threshold counts reporters per network, and the oblivious relay tags each
//! request with the device's network. Both read the TCP peer's address. Behind a proxy
//! (Caddy in `deploy/compose.yaml`) every peer is the proxy, so every device would look like
//! one network and no store could ever reach the threshold. With `--trusted-proxy`, a request
//! whose TCP peer is in one of the listed ranges is attributed to the last address in its
//! `X-Forwarded-For` header, the one that proxy itself saw. A request from any other peer
//! keeps the peer's address, so a client cannot choose its network by sending the header.

use axum::http::HeaderMap;
use std::net::IpAddr;

/// Address ranges whose requests carry a trustworthy `X-Forwarded-For`. Empty by default:
/// the header is then ignored.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct TrustedProxies(Vec<(IpAddr, u8)>);

impl TrustedProxies {
    /// Comma-separated addresses or CIDR ranges, for example `172.30.0.0/24,::1`.
    pub fn parse(list: &str) -> Result<Self, String> {
        let mut v = Vec::new();
        for part in list.split(',').map(str::trim).filter(|p| !p.is_empty()) {
            let (addr, bits) = match part.split_once('/') {
                Some((a, b)) => (a, Some(b)),
                None => (part, None),
            };
            let ip: IpAddr = addr.parse().map_err(|_| format!("not an address: {part}"))?;
            let max = if ip.is_ipv4() { 32 } else { 128 };
            let bits = match bits {
                Some(b) => b.parse::<u8>().ok().filter(|b| *b <= max).ok_or(format!("bad prefix length: {part}"))?,
                None => max,
            };
            v.push((ip, bits));
        }
        Ok(Self(v))
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        let ip = canonical(ip);
        self.0.iter().any(|&(net, bits)| in_range(ip, canonical(net), bits))
    }

    /// The address to attribute a request to.
    pub fn client(&self, peer: IpAddr, headers: &HeaderMap) -> IpAddr {
        if !self.contains(peer) {
            return peer;
        }
        // the right-most entry is the one our proxy appended; anything left of it was sent
        // by the client and may be forged
        headers
            .get_all("x-forwarded-for")
            .iter()
            .filter_map(|v| v.to_str().ok())
            .flat_map(|v| v.split(','))
            .next_back()
            .and_then(|s| s.trim().parse::<IpAddr>().ok())
            .map(canonical)
            .unwrap_or(peer)
    }
}

/// IPv4-mapped IPv6 addresses (`::ffff:1.2.3.4`) compare as IPv4.
fn canonical(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(a) => a.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(ip),
        v4 => v4,
    }
}

fn in_range(ip: IpAddr, net: IpAddr, bits: u8) -> bool {
    match (ip, net) {
        (IpAddr::V4(a), IpAddr::V4(n)) => {
            let mask = if bits == 0 { 0 } else { u32::MAX << (32 - u32::from(bits)) };
            u32::from(a) & mask == u32::from(n) & mask
        }
        (IpAddr::V6(a), IpAddr::V6(n)) => {
            let mask = if bits == 0 { 0 } else { u128::MAX << (128 - u32::from(bits)) };
            u128::from(a) & mask == u128::from(n) & mask
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn h(v: &[&str]) -> HeaderMap {
        let mut m = HeaderMap::new();
        for x in v {
            m.append("x-forwarded-for", x.parse().unwrap());
        }
        m
    }
    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn header_ignored_unless_the_peer_is_a_listed_proxy() {
        let none = TrustedProxies::default();
        assert_eq!(none.client(ip("172.30.0.5"), &h(&["203.0.113.9"])), ip("172.30.0.5"));
        let p = TrustedProxies::parse("172.30.0.0/24").unwrap();
        // a device talking to the service directly cannot pick its network
        assert_eq!(p.client(ip("198.51.100.7"), &h(&["203.0.113.9"])), ip("198.51.100.7"));
        // through the proxy, the address the proxy saw
        assert_eq!(p.client(ip("172.30.0.5"), &h(&["203.0.113.9"])), ip("203.0.113.9"));
    }

    #[test]
    fn right_most_entry_wins_so_client_supplied_entries_are_ignored() {
        let p = TrustedProxies::parse("172.30.0.0/24").unwrap();
        assert_eq!(p.client(ip("172.30.0.5"), &h(&["1.1.1.1, 2.2.2.2, 203.0.113.9"])), ip("203.0.113.9"));
        assert_eq!(p.client(ip("172.30.0.5"), &h(&["1.1.1.1", "203.0.113.9"])), ip("203.0.113.9"));
        // missing or unparsable header: the peer
        assert_eq!(p.client(ip("172.30.0.5"), &h(&[])), ip("172.30.0.5"));
        assert_eq!(p.client(ip("172.30.0.5"), &h(&["unknown"])), ip("172.30.0.5"));
    }

    #[test]
    fn ranges_and_mapped_addresses() {
        let p = TrustedProxies::parse(" 10.0.0.0/8 , ::1, fd00::/8 ").unwrap();
        assert!(p.contains(ip("10.200.1.1")) && !p.contains(ip("11.0.0.1")));
        assert!(p.contains(ip("::1")) && p.contains(ip("fd12::1")) && !p.contains(ip("fe80::1")));
        assert!(p.contains(ip("::ffff:10.1.2.3")));
        let any = TrustedProxies::parse("0.0.0.0/0").unwrap();
        assert!(any.contains(ip("8.8.8.8")) && !any.contains(ip("2001:db8::1")));
        assert!(TrustedProxies::parse("10.0.0.0/33").is_err());
        assert!(TrustedProxies::parse("example.com").is_err());
        assert!(TrustedProxies::parse("").unwrap().is_empty());
    }
}
