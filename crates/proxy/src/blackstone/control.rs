//! The Blackstone control plane crypto (Go `adapter/outbound/xhttp.go`): the API envelope, the
//! chunked ChaCha20-Poly1305 payload, the certificate-wrapped leaf and the request XOR.
//!
//! - Envelope: base64 → XOR with the private key → optional gzip → JSON `{"data":{"smart":..}}`.
//! - Payload: `count` and `count` big-endian `(start, end)` ranges select the key bytes of the
//!   rest (hex, else raw); the others are `nonce[12] || ciphertext`, keyed by the VMess KDF
//!   over `CHACHA 20 POLY 1305`; the plaintext may be gzip.
//! - Request: JSON XOR the public key, base64.

use std::io::{self, Read as _};

use base64::Engine as _;
use chacha20poly1305::aead::{Aead as _, KeyInit as _};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use concord_config::Map;
use serde_json::Value;

const PRIV_KEY: &[u8] = b"NiKNssxJcXp7Mh4yjjFGdrcFoC66wcVu5j1LgBevGCm8utV4qg089xdb20tAKu";
const PUB_KEY: &[u8] = b"jMJaXZXGc1CbTri1UnRdvJ3izp8f0jGhXGr2jjr9nMkBKUZDoh3Avoijc4jQUw";
const MAX_PLAINTEXT: usize = 16 << 20;
const CERT_OFFSETS: [usize; 4] = [48, 52, 56, 64];

/// One leaf the API selected, as the Go `xhttpRealConfig` carries it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct RealConfig {
    pub(crate) name: String,
    pub(crate) kind: String,
    pub(crate) server: String,
    pub(crate) port: String,
    pub(crate) password: String,
    pub(crate) cipher: String,
    pub(crate) tcp_fake: String,
    pub(crate) udp_fake: String,
    pub(crate) udp: bool,
    pub(crate) udp_over_tcp: bool,
    pub(crate) udp_over_tcp_version: u8,
    /// The leaf of a `vless` entry, kept as the API wrote it.
    pub(crate) vless: Option<Map>,
}

fn bad(stage: &str, text: impl std::fmt::Display) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, format!("blackstone {stage}: {text}"))
}

fn xor(data: &mut [u8], key: &[u8]) {
    for (byte, k) in data.iter_mut().zip(key.iter().cycle()) {
        *byte ^= k;
    }
}

fn b64_padded(text: &str) -> io::Result<Vec<u8>> {
    let mut text = text.to_string();
    while !text.len().is_multiple_of(4) {
        text.push('=');
    }
    base64::engine::general_purpose::STANDARD
        .decode(text)
        .map_err(|err| bad("decrypt", err))
}

fn gunzip_limited(data: &[u8]) -> io::Result<Vec<u8>> {
    let mut out = Vec::new();
    flate2::read::GzDecoder::new(data)
        .take(MAX_PLAINTEXT as u64 + 1)
        .read_to_end(&mut out)
        .map_err(|err| bad("decrypt", err))?;
    if out.len() > MAX_PLAINTEXT {
        return Err(bad("decrypt", format!("plaintext exceeds {MAX_PLAINTEXT} bytes")));
    }
    Ok(out)
}

fn ungzip_if(data: Vec<u8>) -> io::Result<Vec<u8>> {
    if data.starts_with(&[0x1f, 0x8b]) {
        gunzip_limited(&data)
    } else {
        Ok(data)
    }
}

/// The request body or header as the API expects it.
pub(crate) fn encrypt_request(plain: &str) -> String {
    let mut raw = plain.as_bytes().to_vec();
    xor(&mut raw, PUB_KEY);
    base64::engine::general_purpose::STANDARD.encode(raw)
}

fn kdf(secret: &[u8]) -> [u8; 32] {
    // Go `vmessKDF(secret, "CHACHA 20 POLY 1305")`: the VMess chain with that one path.
    crate::vmess::crypto::kdf(secret, "CHACHA 20 POLY 1305", &[])
}

/// Opens one chunked payload.
pub(crate) fn decrypt_payload(raw: &[u8]) -> io::Result<Vec<u8>> {
    let (&count, rest) = raw.split_first().ok_or_else(|| bad("decrypt", "data too short"))?;
    let table_len = usize::from(count) * 8;
    let (table, payload) = rest
        .split_at_checked(table_len)
        .ok_or_else(|| bad("decrypt", "header size error"))?;
    let mut is_key = vec![false; payload.len()];
    for entry in table.as_chunks::<8>().0 {
        let [s0, s1, s2, s3, e0, e1, e2, e3] = *entry;
        let start = u32::from_be_bytes([s0, s1, s2, s3]) as usize;
        let end = u32::from_be_bytes([e0, e1, e2, e3]) as usize;
        let range = is_key
            .get_mut(start..end)
            .filter(|_| start <= end)
            .ok_or_else(|| bad("decrypt", "invalid blackstone chunk range"))?;
        range.fill(true);
    }
    let (mut seed, mut ciphertext) = (Vec::new(), Vec::new());
    for (byte, key) in payload.iter().zip(&is_key) {
        if *key {
            seed.push(*byte);
        } else {
            ciphertext.push(*byte);
        }
    }
    let secret = std::str::from_utf8(&seed)
        .ok()
        .and_then(|text| hex::decode(text).ok())
        .unwrap_or(seed);
    let (nonce, sealed) = ciphertext
        .split_at_checked(12)
        .ok_or_else(|| bad("decrypt", "ciphertext too short"))?;
    let key = kdf(&secret);
    let cipher = ChaCha20Poly1305::new((&key).into());
    let nonce = Nonce::try_from(nonce).map_err(|_| bad("decrypt", "nonce size"))?;
    let plain = cipher
        .decrypt(&nonce, sealed)
        .map_err(|_| bad("decrypt", "chacha20poly1305: message authentication failed"))?;
    if plain.starts_with(&[0x1f, 0x8b]) {
        return gunzip_limited(&plain);
    }
    if plain.len() > MAX_PLAINTEXT {
        return Err(bad("decrypt", format!("plaintext exceeds {MAX_PLAINTEXT} bytes")));
    }
    Ok(plain)
}

/// The proxies of an API envelope and the payload text they were read from.
pub(crate) fn open_envelope(envelope: &str) -> io::Result<(Vec<Map>, Vec<u8>)> {
    let mut raw = b64_padded(envelope)?;
    xor(&mut raw, PRIV_KEY);
    let raw = ungzip_if(raw)?;
    let outer: Value = serde_json::from_slice(&raw).map_err(|err| bad("parse", err))?;
    let Some(data) = outer.get("data").and_then(Value::as_object) else {
        return Err(admission_error(&outer));
    };
    let smart = data
        .get("smart")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| bad("parse", "smart field must be a non-empty string"))?;
    let packed = base64::engine::general_purpose::STANDARD
        .decode(smart)
        .map_err(|err| bad("decrypt", format!("decode smart payload: {err}")))?;
    let plain = decrypt_payload(&packed)?;
    let text = std::str::from_utf8(&plain).map_err(|err| bad("parse", err))?;
    let doc = concord_config::yaml::parse_document_plain(text)
        .map_err(|err| bad("parse", format!("decode smart config: {err}")))?;
    let proxies = doc
        .root
        .get("proxies")
        .and_then(Value::as_array)
        .map(|list| list.iter().filter_map(Value::as_object).cloned().collect())
        .unwrap_or_default();
    Ok((proxies, plain))
}

/// An API refusal: Go reports the numeric code, never the message text.
fn admission_error(response: &Value) -> io::Error {
    let code = match response.get("code") {
        Some(Value::Number(n)) => n.as_i64().or_else(|| n.as_f64().map(|f| f as i64)),
        Some(Value::String(s)) => s.parse::<i64>().ok(),
        _ => None,
    }
    .map_or_else(|| "unknown".to_string(), |n| n.to_string());
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        format!("blackstone admission: status 200 code {code}"),
    )
}

fn text(value: Option<&Value>) -> String {
    match value {
        None | Some(Value::Null) => "<nil>".to_string(),
        Some(Value::String(s)) => s.clone(),
        Some(other) => other.to_string(),
    }
}

fn field_str<'a>(map: &'a Map, key: &str) -> &'a str {
    map.get(key).and_then(Value::as_str).unwrap_or_default()
}

/// Go `parseBlackstoneConfig`: the Blackstone leaf of an `xhttp` entry or certificate.
pub(crate) fn transport_config(data: &Map) -> io::Result<RealConfig> {
    let missing = || bad("parse", "missing required transport fields");
    let port = match data.get("port") {
        Some(Value::Number(n)) => n.as_u64(),
        Some(Value::String(s)) => s.parse::<u64>().ok(),
        _ => None,
    }
    .filter(|port| (1..=65535).contains(port))
    .ok_or_else(missing)?;
    let string = |key: &str| -> io::Result<String> {
        match data.get(key) {
            None | Some(Value::Null) => Ok(String::new()),
            Some(Value::String(s)) => Ok(s.clone()),
            Some(_) => Err(bad("parse", "invalid transport fields")),
        }
    };
    let server = string("server")?;
    let password = string("password")?;
    if server.is_empty() || password.is_empty() {
        return Err(missing());
    }
    let version = match data.get("udp-over-tcp-version") {
        None | Some(Value::Null) => 0,
        Some(Value::Number(n)) => n.as_i64().ok_or_else(|| bad("parse", "invalid transport fields"))?,
        Some(_) => return Err(bad("parse", "invalid transport fields")),
    };
    let version = u8::try_from(version)
        .ok()
        .filter(|v| *v <= 2)
        .ok_or_else(|| bad("parse", "unsupported UOT version"))?;
    let flag = |key: &str| -> io::Result<bool> {
        match data.get(key) {
            None | Some(Value::Null) => Ok(false),
            Some(Value::Bool(b)) => Ok(*b),
            Some(_) => Err(bad("parse", "invalid transport fields")),
        }
    };
    let fake = data.get("fake-net").and_then(Value::as_object);
    let fake_of = |key: &str| {
        fake.and_then(|f| f.get(key))
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string()
    };
    Ok(RealConfig {
        kind: "xhttp".into(),
        server,
        port: port.to_string(),
        password,
        cipher: string("cipher")?,
        tcp_fake: fake_of("tcp"),
        udp_fake: fake_of("udp"),
        udp: flag("udp")?,
        udp_over_tcp: flag("udp-over-tcp")?,
        udp_over_tcp_version: version,
        ..RealConfig::default()
    })
}

/// Go `crackCertificate`: the leaf hidden in a certificate's DER at one of four offsets.
pub(crate) fn certificate_config(pem: &str) -> io::Result<RealConfig> {
    let body: String = pem
        .replace("-----BEGIN CERTIFICATE-----", "")
        .replace("-----END CERTIFICATE-----", "")
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    let raw = b64_padded(&body)?;
    for offset in CERT_OFFSETS {
        let Some(tail) = raw.get(offset..).filter(|t| !t.is_empty()) else {
            continue;
        };
        let Ok(plain) = decrypt_payload(tail) else {
            continue;
        };
        if let Ok(Value::Object(inner)) = serde_json::from_slice::<Value>(&plain) {
            return transport_config(&inner);
        }
    }
    Err(bad("parse", "all asn.1 offsets failed"))
}

/// Go `processApiData` (the non-exact path): every usable leaf of the envelope.
pub(crate) fn configs(envelope: &str) -> io::Result<Vec<RealConfig>> {
    let (proxies, _) = open_envelope(envelope)?;
    let mut out = Vec::new();
    for proxy in proxies {
        let name = field_str(&proxy, "name").to_string();
        match field_str(&proxy, "type") {
            kind @ ("ss" | "os") => {
                let mut cipher = field_str(&proxy, "cipher").to_string();
                if cipher.is_empty() || cipher == "<nil>" {
                    cipher = if kind == "os" {
                        "aes-128-ctr".into()
                    } else {
                        "2022-blake3-aes-128-gcm".into()
                    };
                }
                out.push(RealConfig {
                    name,
                    kind: "ss".into(),
                    server: text(proxy.get("server")),
                    port: text(proxy.get("port")),
                    password: text(proxy.get("password")),
                    cipher,
                    ..RealConfig::default()
                });
            }
            "vless" => out.push(RealConfig {
                name,
                kind: "vless".into(),
                server: text(proxy.get("server")),
                port: text(proxy.get("port")),
                vless: Some(proxy.clone()),
                ..RealConfig::default()
            }),
            "xhttp" => {
                let cert = field_str(&proxy, "certificate");
                if cert.is_empty() {
                    let mut cfg = transport_config(&proxy)?;
                    cfg.name = name;
                    out.push(cfg);
                } else if let Ok(mut cfg) = certificate_config(cert) {
                    cfg.name = name;
                    out.push(cfg);
                }
            }
            _ => {}
        }
    }
    if out.is_empty() {
        return Err(bad("node-selection", "api returned no valid nodes"));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Go output for synthetic nodes and a public secret (testdata/yf/blackstone_control.json).
    const GOLDEN: &str = include_str!("../../testdata/yf/blackstone_control.json");

    fn golden() -> Value {
        serde_json::from_str(GOLDEN).unwrap()
    }

    fn view(cfg: &RealConfig) -> Value {
        serde_json::json!({
            "Name": cfg.name, "Type": cfg.kind, "Server": cfg.server, "Port": cfg.port,
            "Password": cfg.password, "Cipher": cfg.cipher, "TcpFake": cfg.tcp_fake,
            "UdpFake": cfg.udp_fake, "UDP": cfg.udp, "UOT": cfg.udp_over_tcp,
            "UOTV": cfg.udp_over_tcp_version,
        })
    }

    #[test]
    fn the_kdf_matches_go() {
        assert_eq!(hex::encode(kdf(b"abc")), golden()["kdf"].as_str().unwrap());
    }

    #[test]
    fn the_request_matches_go() {
        let g = golden();
        assert_eq!(
            encrypt_request(g["request_plain"].as_str().unwrap()),
            g["request_enc"].as_str().unwrap()
        );
    }

    #[test]
    fn the_envelope_yields_the_go_leaves() {
        let g = golden();
        let got: Vec<Value> = configs(g["envelope"].as_str().unwrap())
            .unwrap()
            .iter()
            .map(view)
            .collect();
        assert_eq!(Value::Array(got), g["configs"]);
    }

    #[test]
    fn the_certificate_yields_the_go_leaf() {
        let g = golden();
        let cfg = certificate_config(g["cert_pem"].as_str().unwrap()).unwrap();
        assert_eq!(view(&cfg), g["cert_config"]);
    }

    #[test]
    fn a_tampered_payload_or_bad_range_fails() {
        let g = golden();
        let mut env = g["envelope"].as_str().unwrap().to_string();
        env.replace_range(40..41, if &env[40..41] == "A" { "B" } else { "A" });
        assert!(configs(&env).is_err());
        assert!(decrypt_payload(&[1, 0, 0, 0, 9, 0, 0, 0, 1]).is_err());
        assert!(decrypt_payload(&[]).is_err());
    }

    #[test]
    fn a_refusal_reports_only_the_code() {
        let mut raw = br#"{"code":4031,"message":"secret text"}"#.to_vec();
        xor(&mut raw, PRIV_KEY);
        let env = base64::engine::general_purpose::STANDARD.encode(raw);
        let err = configs(&env).unwrap_err().to_string();
        assert!(err.contains("4031") && !err.contains("secret"), "{err}");
    }

    #[test]
    fn transport_checks_match_go() {
        let parse = |v: Value| transport_config(v.as_object().unwrap());
        assert!(parse(serde_json::json!({"server": "a", "port": 0, "password": "p"})).is_err());
        assert!(parse(serde_json::json!({"server": "", "port": 1, "password": "p"})).is_err());
        assert!(
            parse(serde_json::json!({"server": "a", "port": 1, "password": "p", "udp-over-tcp-version": 3}))
                .is_err()
        );
        let cfg = parse(serde_json::json!({"server": "a", "port": "443", "password": "p"})).unwrap();
        assert!(!cfg.udp);
        assert_eq!(cfg.port, "443");
    }
}
