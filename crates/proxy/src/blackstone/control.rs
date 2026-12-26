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
use base64::alphabet;
use base64::engine::general_purpose::{GeneralPurpose, GeneralPurposeConfig};
use chacha20poly1305::aead::{Aead as _, KeyInit as _};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use concord_config::Map;
use serde_json::Value;

pub(crate) use super::leaf::transport_config;
use super::leaf::{
    LeafError, folds_to, selected_ss_config, validate_selected, validate_selected_config,
    validate_terminal,
};
use super::selection::decode_selection;
use super::vless::parse_vless;
use crate::ctx::BuildCtx;

const PRIV_KEY: &[u8] = b"NiKNssxJcXp7Mh4yjjFGdrcFoC66wcVu5j1LgBevGCm8utV4qg089xdb20tAKu";
const PUB_KEY: &[u8] = b"jMJaXZXGc1CbTri1UnRdvJ3izp8f0jGhXGr2jjr9nMkBKUZDoh3Avoijc4jQUw";
const MAX_PLAINTEXT: usize = 16 << 20;
const CERT_OFFSETS: [usize; 4] = [48, 52, 56, 64];
const CERT_BEGIN: &str = "-----BEGIN CERTIFICATE-----";
const CERT_END: &str = "-----END CERTIFICATE-----";

/// Go `base64.StdEncoding`: padded, but non-zero trailing bits are accepted (it is not `Strict`).
const GO_STD: GeneralPurpose = GeneralPurpose::new(
    &alphabet::STANDARD,
    GeneralPurposeConfig::new().with_decode_allow_trailing_bits(true),
);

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
    pub(crate) padding_len: String,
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
    go_decode(&text).map_err(|err| bad("decrypt", err))
}

/// Go `base64.StdEncoding.DecodeString`, which skips `\r` and `\n`.
fn go_decode(text: &str) -> Result<Vec<u8>, base64::DecodeError> {
    let clean: String = text.chars().filter(|c| !matches!(c, '\r' | '\n')).collect();
    GO_STD.decode(clean)
}

fn gunzip_limited(data: &[u8]) -> io::Result<Vec<u8>> {
    let mut out = Vec::new();
    flate2::read::GzDecoder::new(data)
        .take(MAX_PLAINTEXT as u64 + 1)
        .read_to_end(&mut out)
        // The kind is kept: a truncated stream is Go's `eof` cause class.
        .map_err(|err| io::Error::new(err.kind(), format!("blackstone decrypt: {err}")))?;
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

/// Go `blackstoneFailure` text for a control stage outside the network: only the cause class is
/// printed, never the cause.
fn stage_failure(stage: &str, cause: &io::Error) -> io::Error {
    let class = if cause.kind() == io::ErrorKind::UnexpectedEof {
        "eof"
    } else {
        "unclassified"
    };
    io::Error::new(
        io::ErrorKind::InvalidData,
        format!(
            "blackstone control stage={stage} last=none cause={class} http=0 \
             business=unknown message=redacted"
        ),
    )
}

fn at(stage: &'static str) -> impl Fn(io::Error) -> io::Error {
    move |err| stage_failure(stage, &err)
}

fn leaf_failure(err: LeafError) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, err.to_string())
}

/// Go `json.Unmarshal` into `struct { Data map[string]any }`: a key matches exactly or by
/// folding, a null clears the map and an object merges into it. `None` is a refusal.
///
/// Not covered: serde keeps the last of duplicate keys where Go merges each in turn.
fn envelope_data(raw: &[u8]) -> io::Result<Option<Map>> {
    let outer: Value = serde_json::from_slice(raw).map_err(|err| bad("parse", err))?;
    let fields = match outer {
        Value::Null => return Ok(None),
        Value::Object(fields) => fields,
        _ => return Err(bad("parse", "decode api envelope: not an object")),
    };
    let mut data: Option<Map> = None;
    for (key, value) in fields {
        if !folds_to(&key, "data") {
            continue;
        }
        match value {
            Value::Null => data = None,
            Value::Object(entries) => data.get_or_insert_default().extend(entries),
            _ => return Err(bad("parse", "decode api envelope: data is not an object")),
        }
    }
    Ok(data)
}

/// Go `blackstoneNumericCode`: a JSON number (`'f', -1`) or a string, read as a base-10 int64.
pub(super) fn business_code(response: &Value) -> String {
    let text = match response.get("code") {
        Some(Value::Number(n)) => n.as_f64().map(|f| format!("{f}")).unwrap_or_default(),
        Some(Value::String(s)) => s.clone(),
        _ => String::new(),
    };
    text.parse::<i64>()
        .map_or_else(|_| "unknown".to_string(), |n| n.to_string())
}

/// An API refusal (Go `blackstoneAdmissionError(200, ..)`): only the numeric code, never the
/// message text.
fn admission_error(response: &Value) -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        format!(
            "blackstone control stage=response last=response_read cause=unclassified http=200 \
             business={} message=redacted",
            business_code(response)
        ),
    )
}

/// The proxies of an API envelope and the payload text they were read from, with Go's stage
/// errors.
pub(crate) fn open_envelope(envelope: &str) -> io::Result<(Vec<Map>, Vec<u8>)> {
    let mut raw = b64_padded(envelope).map_err(at("decrypt"))?;
    xor(&mut raw, PRIV_KEY);
    let raw = ungzip_if(raw).map_err(at("decrypt"))?;
    let Some(data) = envelope_data(&raw).map_err(at("parse"))? else {
        let response = serde_json::from_slice(&raw).unwrap_or(Value::Null);
        return Err(admission_error(&response));
    };
    let smart = data
        .get("smart")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| bad("parse", "smart field must be a non-empty string"))
        .map_err(at("parse"))?;
    let packed = go_decode(smart)
        .map_err(|err| bad("decrypt", format!("decode smart payload: {err}")))
        .map_err(at("decrypt"))?;
    let plain = decrypt_payload(&packed).map_err(at("decrypt"))?;
    let proxies = smart_proxies(&plain).map_err(at("parse"))?;
    Ok((proxies, plain))
}

/// Go `yaml.Unmarshal` into `struct { Proxies []map[string]any }`: a null item is an empty leaf.
fn smart_proxies(plain: &[u8]) -> io::Result<Vec<Map>> {
    let text = std::str::from_utf8(plain).map_err(|err| bad("parse", err))?;
    let doc = concord_config::yaml::parse_document_plain(text)
        .map_err(|err| bad("parse", format!("decode smart config: {err}")))?;
    let refuse = || bad("parse", "decode smart config: proxies must be a list of mappings");
    match doc.root.get("proxies") {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::Array(items)) => items
            .iter()
            .map(|item| match item {
                Value::Null => Ok(Map::new()),
                Value::Object(map) => Ok(map.clone()),
                _ => Err(refuse()),
            })
            .collect(),
        Some(_) => Err(refuse()),
    }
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

/// Go's `-----BEGIN CERTIFICATE-----|-----END CERTIFICATE-----|\s+` removal: one left-to-right
/// pass, ASCII whitespace only.
fn strip_pem(pem: &str) -> String {
    let mut out = String::with_capacity(pem.len());
    let mut rest = pem;
    while let Some(c) = rest.chars().next() {
        if let Some(tail) = rest.strip_prefix(CERT_BEGIN).or_else(|| rest.strip_prefix(CERT_END)) {
            rest = tail;
            continue;
        }
        if !c.is_ascii_whitespace() {
            out.push(c);
        }
        rest = rest.get(c.len_utf8()..).unwrap_or_default();
    }
    out
}

/// Go `crackBlackstoneSelectionCertificate`: the leaf hidden in a certificate's DER at one of four
/// offsets. An exact selection takes only a terminal `xhttp` leaf from the first that opens.
fn crack_certificate(pem: &str, exact: bool) -> io::Result<RealConfig> {
    let raw = b64_padded(&strip_pem(pem))?;
    for offset in CERT_OFFSETS {
        let Some(tail) = raw.get(offset..).filter(|t| !t.is_empty()) else {
            continue;
        };
        let Ok(plain) = decrypt_payload(tail) else {
            continue;
        };
        let inner = match serde_json::from_slice::<Value>(&plain) {
            Ok(Value::Object(inner)) => inner,
            // Go decodes `null` into a nil map, which then lacks every field.
            Ok(Value::Null) => Map::new(),
            _ => continue,
        };
        if exact
            && (inner.get("type").and_then(Value::as_str) != Some("xhttp")
                || validate_terminal(&inner).is_err())
        {
            return Err(leaf_failure(LeafError::Capability("certificate")));
        }
        return transport_config(&inner);
    }
    Err(bad("parse", "all asn.1 offsets failed"))
}

/// Go `crackCertificate` (the non-exact path).
pub(crate) fn certificate_config(pem: &str) -> io::Result<RealConfig> {
    crack_certificate(pem, false)
}

/// One API leaf as Go's selection loop reads it; `None` is a leaf the legacy path skips.
fn leaf_config(proxy: &Map, exact: bool) -> io::Result<Option<RealConfig>> {
    let kind = field_str(proxy, "type");
    if exact {
        validate_selected(proxy).map_err(leaf_failure)?;
        if kind == "ss" {
            return selected_ss_config(proxy).map(Some).map_err(leaf_failure);
        }
    }
    let name = field_str(proxy, "name").to_string();
    match kind {
        "ss" | "os" => {
            let mut cipher = field_str(proxy, "cipher").to_string();
            if cipher.is_empty() || cipher == "<nil>" {
                cipher = if kind == "os" {
                    "aes-128-ctr".into()
                } else {
                    "2022-blake3-aes-128-gcm".into()
                };
            }
            Ok(Some(RealConfig {
                name,
                kind: "ss".into(),
                server: text(proxy.get("server")),
                port: text(proxy.get("port")),
                password: text(proxy.get("password")),
                cipher,
                ..RealConfig::default()
            }))
        }
        "vless" => parse_vless(proxy).map(Some).map_err(leaf_failure),
        "xhttp" => {
            let cert = field_str(proxy, "certificate");
            let parsed = if cert.is_empty() {
                transport_config(proxy)
            } else {
                crack_certificate(cert, exact)
            };
            match parsed {
                Ok(cfg) => Ok(Some(RealConfig { name, ..cfg })),
                Err(_) if exact => Err(leaf_failure(LeafError::Capability(if cert.is_empty() {
                    "xhttp"
                } else {
                    "certificate"
                }))),
                Err(err) if cert.is_empty() => Err(stage_failure("parse", &err)),
                // A legacy certificate that does not open is skipped.
                Err(_) => Ok(None),
            }
        }
        _ if exact => Err(leaf_failure(LeafError::Capability("unknown"))),
        _ => Ok(None),
    }
}

/// Go `processBlackstoneSelectionData`. With a build context (a device-bound node) only the
/// leaves the final `MATCH` group proves are taken, and any one the node cannot use refuses the
/// whole response before a health race could substitute another member.
fn process(envelope: &str, exact: Option<&BuildCtx>) -> io::Result<Vec<RealConfig>> {
    let (proxies, plain) = open_envelope(envelope)?;
    let proxies = match exact {
        Some(_) => decode_selection(&plain)
            .map_err(|cause| stage_failure("node-selection", &bad("node-selection", cause)))?,
        None => proxies,
    };
    let mut out = Vec::new();
    for proxy in &proxies {
        if let Some(cfg) = leaf_config(proxy, exact.is_some())? {
            out.push(cfg);
        }
    }
    if out.is_empty() {
        let none = bad("node-selection", "api returned no valid nodes");
        return Err(stage_failure("node-selection", &none));
    }
    if let Some(ctx) = exact {
        // The entire selected set, not only the eventual race winner.
        for cfg in &out {
            validate_selected_config(cfg, ctx).map_err(leaf_failure)?;
        }
    }
    Ok(out)
}

/// Go `processApiData` (the legacy, subscription path): every usable leaf of the envelope.
pub(crate) fn configs(envelope: &str) -> io::Result<Vec<RealConfig>> {
    process(envelope, None)
}

/// Go `processBlackstoneSelectionData(.., true)`: the exact leaves of a device-bound response.
pub(crate) fn exact_configs(envelope: &str, ctx: &BuildCtx) -> io::Result<Vec<RealConfig>> {
    process(envelope, Some(ctx))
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

    /// Go `processBlackstoneSelectionData` on synthetic envelopes, legacy and exact
    /// (testdata/yf/blackstone_exact.json, from a temporary Go test over the private core).
    const EXACT: &str = include_str!("../../testdata/yf/blackstone_exact.json");

    fn outcome(result: io::Result<Vec<RealConfig>>) -> Value {
        let cfgs = match result {
            Ok(cfgs) => cfgs,
            Err(err) => return serde_json::json!({ "err": err.to_string() }),
        };
        let view = |c: &RealConfig| {
            serde_json::json!({
                "Name": c.name, "Type": c.kind, "Server": c.server, "Port": c.port,
                "Password": c.password, "Cipher": c.cipher, "TcpFake": c.tcp_fake,
                "UdpFake": c.udp_fake, "UDP": c.udp, "UOT": c.udp_over_tcp,
                "UOTV": c.udp_over_tcp_version, "PaddingLen": c.padding_len,
                "VlessUUID": c.vless.as_ref().and_then(|v| v.get("uuid")).cloned().unwrap_or(Value::Null),
            })
        };
        serde_json::json!({ "configs": cfgs.iter().map(view).collect::<Vec<_>>() })
    }

    #[test]
    fn exact_and_legacy_selection_match_go() {
        let ctx = BuildCtx::new(
            concord_tls::TrustStore::new(b"", Vec::new()),
            crate::testing::test_tasks(),
        );
        let cases: Value = serde_json::from_str(EXACT).unwrap();
        let cases = cases.as_array().unwrap();
        assert_eq!(cases.len(), 56);
        let mut failed = Vec::new();
        for case in cases {
            let name = case["name"].as_str().unwrap();
            let envelope = case["envelope"].as_str().unwrap();
            let legacy = outcome(configs(envelope));
            if legacy != case["legacy"] {
                failed.push(format!("{name} legacy: got {legacy} want {}", case["legacy"]));
            }
            let exact = outcome(exact_configs(envelope, &ctx));
            if exact != case["exact"] {
                failed.push(format!("{name} exact: got {exact} want {}", case["exact"]));
            }
        }
        assert!(failed.is_empty(), "{}", failed.join("\n"));
    }

    #[test]
    fn go_base64_accepts_trailing_bits_and_pem_is_one_pass() {
        assert_eq!(b64_padded("QR").unwrap(), b"A");
        assert_eq!(go_decode("QU\r\nJD").unwrap(), b"ABC");
        assert_eq!(strip_pem("-----BEGIN CERTIFICATE-----\nQUJD\r\n-----END CERTIFICATE-----"), "QUJD");
        // Go's regexp replaces in one left-to-right pass; a marker formed by a removal stays.
        // Whitespace goes too, as Go's `\s+` does.
        let joined = "-----END CERT-----BEGIN CERTIFICATE-----IFICATE-----";
        assert_eq!(strip_pem(joined), "-----ENDCERTIFICATE-----");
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
