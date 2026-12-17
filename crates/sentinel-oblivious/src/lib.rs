//! Oblivious HTTP (RFC 9458) for Sentinel's own services.
//!
//! A device's request to the service (a beacon download, a domain-age lookup, a scam-store
//! report, a guardian alert) is encrypted to the **gateway** with HPKE (X25519, HKDF-SHA256,
//! AES-128-GCM) and sent through a **relay** run by a separate company. The relay sees the
//! device's IP address but only ciphertext; the gateway sees the request but only the
//! relay's address. Neither can link a request to the device that made it unless the two
//! operators collude.
//!
//! The inner request and response are binary HTTP (RFC 9292).

#![forbid(unsafe_code)]

use bhttp::{Message, Mode, StatusCode};
use ohttp::hpke::{Aead, Kdf, Kem};
use ohttp::{ClientRequest, ClientResponse, KeyConfig, Server, SymmetricSuite};
use std::io::Cursor;

pub const REQUEST_TYPE: &str = "message/ohttp-req";
pub const RESPONSE_TYPE: &str = "message/ohttp-res";
pub const KEYS_TYPE: &str = "application/ohttp-keys";
/// Largest inner request or response accepted.
pub const MAX_MESSAGE: usize = 64 * 1024;

#[derive(Debug)]
pub struct Error(pub String);
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}
impl std::error::Error for Error {}
fn err(e: impl std::fmt::Display) -> Error {
    Error(e.to_string())
}

fn suites() -> Vec<SymmetricSuite> {
    vec![SymmetricSuite::new(Kdf::HkdfSha256, Aead::Aes128Gcm)]
}

/// The gateway: holds the private key (derived from a 32-byte seed kept by the operator).
pub struct Gateway {
    server: Server,
    encoded: Vec<u8>,
}

/// A request the gateway decrypted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Inner {
    pub method: String,
    pub path: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl Gateway {
    pub fn from_seed(key_id: u8, seed: &[u8; 32]) -> Result<Self, Error> {
        let cfg = KeyConfig::derive(key_id, Kem::X25519Sha256, suites(), seed).map_err(err)?;
        let encoded = cfg.encode().map_err(err)?;
        Ok(Self { server: Server::new(cfg).map_err(err)?, encoded })
    }

    /// Published at `/ohttp-keys` (the public key configuration).
    pub fn key_config(&self) -> &[u8] {
        &self.encoded
    }

    /// Decrypt a request. The returned closure encrypts the response to the same client.
    #[allow(clippy::type_complexity)]
    pub fn open(
        &self,
        enc: &[u8],
    ) -> Result<(Inner, Box<dyn FnOnce(u16, &str, &[u8]) -> Result<Vec<u8>, Error> + Send>), Error> {
        let (plain, resp) = self.server.decapsulate(enc).map_err(err)?;
        if plain.len() > MAX_MESSAGE {
            return Err(Error("request too large".into()));
        }
        let m = Message::read_bhttp(&mut Cursor::new(&plain)).map_err(err)?;
        let c = m.control();
        let s = |b: Option<&[u8]>| String::from_utf8_lossy(b.unwrap_or_default()).into_owned();
        let inner = Inner {
            method: s(c.method()),
            path: s(c.path()),
            headers: m
                .header()
                .fields()
                .iter()
                .map(|f| {
                    (
                        String::from_utf8_lossy(f.name()).to_ascii_lowercase(),
                        String::from_utf8_lossy(f.value()).into_owned(),
                    )
                })
                .collect(),
            body: m.content().to_vec(),
        };
        let reply = move |status: u16, content_type: &str, body: &[u8]| -> Result<Vec<u8>, Error> {
            let mut r = Message::response(StatusCode::try_from(u64::from(status)).map_err(err)?);
            if !content_type.is_empty() {
                r.put_header("content-type", content_type);
            }
            r.write_content(body);
            let mut out = vec![];
            r.write_bhttp(Mode::KnownLength, &mut out).map_err(err)?;
            resp.encapsulate(&out).map_err(err)
        };
        Ok((inner, Box::new(reply)))
    }
}

/// A device-side request in flight.
pub struct Pending(ClientResponse);

/// Encrypt one request to the gateway whose `/ohttp-keys` is `key_config`.
pub fn request(
    key_config: &[u8],
    method: &str,
    path: &str,
    content_type: &str,
    body: &[u8],
) -> Result<(Vec<u8>, Pending), Error> {
    request_with(key_config, method, path, &[("content-type", content_type)], body)
}

/// As [`request`], with headers (empty values are skipped). The gateway honours only
/// `content-type` and `authorization`.
pub fn request_with(
    key_config: &[u8],
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> Result<(Vec<u8>, Pending), Error> {
    let mut m =
        Message::request(method.as_bytes().to_vec(), b"https".to_vec(), b"sentinel".to_vec(), path.as_bytes().to_vec());
    for (k, v) in headers {
        if !v.is_empty() {
            m.put_header(*k, *v);
        }
    }
    m.write_content(body);
    let mut plain = vec![];
    m.write_bhttp(Mode::KnownLength, &mut plain).map_err(err)?;
    let (enc, resp) = ClientRequest::from_encoded_config(key_config).map_err(err)?.encapsulate(&plain).map_err(err)?;
    Ok((enc, Pending(resp)))
}

impl Pending {
    /// Decrypt the gateway's response: status and body.
    pub fn response(self, enc: &[u8]) -> Result<(u16, Vec<u8>), Error> {
        let plain = self.0.decapsulate(enc).map_err(err)?;
        let m = Message::read_bhttp(&mut Cursor::new(&plain)).map_err(err)?;
        let status = m.control().status().map(|s| s.code()).ok_or_else(|| Error("no status".into()))?;
        Ok((status, m.content().to_vec()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_and_refusals() {
        let g = Gateway::from_seed(1, &[9u8; 32]).unwrap();
        assert_eq!(g.key_config(), Gateway::from_seed(1, &[9u8; 32]).unwrap().key_config(), "same seed, same key");
        let (enc, pending) =
            request(g.key_config(), "POST", "/v1/intel/report", "application/json", b"{\"a\":1}").unwrap();
        assert!(!enc.windows(7).any(|w| w == b"/v1/int"), "the path is not visible to the relay");
        let (inner, reply) = g.open(&enc).unwrap();
        assert_eq!(
            (inner.method.as_str(), inner.path.as_str(), inner.body.as_slice()),
            ("POST", "/v1/intel/report", &b"{\"a\":1}"[..])
        );
        assert!(inner.headers.contains(&("content-type".into(), "application/json".into())));
        let out = reply(202, "application/json", b"{}").unwrap();
        assert_eq!(pending.response(&out).unwrap(), (202, b"{}".to_vec()));
        // another gateway's key cannot open it; tampering is refused
        let other = Gateway::from_seed(1, &[8u8; 32]).unwrap();
        let (enc, _) = request(g.key_config(), "GET", "/x", "", b"").unwrap();
        assert!(other.open(&enc).is_err());
        let mut bad = enc.clone();
        let n = bad.len() - 1;
        bad[n] ^= 1;
        assert!(g.open(&bad).is_err());
    }
}
