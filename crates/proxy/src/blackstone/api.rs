//! The Blackstone control request and reply (Go `fetchDynamicConfig` and `buildXHeader` in
//! adapter/outbound/xhttp.go) without the network: what is sent to which origin, and how a reply
//! that was read becomes leaves or a redacted error.
//!
//! A device-bound node (both `device_id` and `device_name` set) asks the CDN host with the device
//! header set and takes only the exact leaves; any other node keeps the legacy IP + Host request
//! with the fixed header set and the subscription selection.

use std::io;

use serde_json::{Map, Value};

use super::control::{RealConfig, business_code, configs, encrypt_request, exact_configs};
use crate::ctx::BuildCtx;

pub(crate) const API_HOST: &str = "g.just4test.xyz";
pub(crate) const API_CDN_HOST: &str = "cdn.heysocks.life";
pub(crate) const API_IP: &str = "104.21.41.69";
pub(crate) const API_PATH: &str = "/api/v3/proxy/config";
/// Go `xhttpMaxAPIResponseBytes`.
pub(crate) const MAX_API_RESPONSE: usize = 8 << 20;
const LEGACY_TIMESTAMP: &str = "1779367490";
const CHECK_MOBILE: &str = r#"{"isRoot":true,"isEmulator":false,"bundleID":"com.heysocks.android"}"#;

/// Where one control request goes over HTTPS (port 443).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Origin {
    /// The address dialed (the URL authority).
    pub(crate) authority: &'static str,
    /// The `Host` / `:authority` header.
    pub(crate) host: &'static str,
    /// The TLS server name, verified against the system roots.
    pub(crate) sni: &'static str,
}

/// The legacy origin: a fixed IP with the old host as `Host` and SNI.
pub(crate) const LEGACY_ORIGIN: Origin = Origin { authority: API_IP, host: API_HOST, sni: API_HOST };
/// The device origin: the CDN host by name.
pub(crate) const CDN_ORIGIN: Origin =
    Origin { authority: API_CDN_HOST, host: API_CDN_HOST, sni: API_CDN_HOST };
/// The device fallback, taken only after a CDN DNS/connect failure that cannot have sent bytes.
pub(crate) const FALLBACK_ORIGIN: Origin =
    Origin { authority: API_HOST, host: API_HOST, sni: API_HOST };

/// Go's device context: both fields of the pair present and non-empty.
pub(crate) fn device_pair<'a>(id: Option<&'a str>, name: Option<&'a str>) -> Option<(&'a str, &'a str)> {
    match (id, name) {
        (Some(id), Some(name)) if !id.is_empty() && !name.is_empty() => Some((id, name)),
        _ => None,
    }
}

/// One control request: `POST https://{origin}/api/v3/proxy/config`, never replayed once sent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Request {
    pub(crate) origin: Origin,
    /// In Go's `Header.Set` order, lowercase.
    pub(crate) headers: Vec<(&'static str, String)>,
    pub(crate) body: String,
}

/// Go `encoding/json` string text: HTML-safe (`<`, `>`, `&`), U+2028/U+2029 and control
/// characters escaped, `\b` `\f` `\n` `\r` `\t` short, `/` and DEL kept.
fn go_json_string(out: &mut String, text: &str) {
    out.push('"');
    for c in text.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '<' | '>' | '&' | '\u{2028}' | '\u{2029}' => {
                out.push_str(&format!("\\u{:04x}", u32::from(c)));
            }
            c if u32::from(c) < 0x20 => out.push_str(&format!("\\u{:04x}", u32::from(c))),
            c => out.push(c),
        }
    }
    out.push('"');
}

/// Go `json.Marshal(map[string]string)`: keys in byte order.
fn go_json_object(pairs: &mut [(&str, &str)]) -> String {
    pairs.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
    let mut out = String::from("{");
    for (i, (key, value)) in pairs.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        go_json_string(&mut out, key);
        out.push(':');
        go_json_string(&mut out, value);
    }
    out.push('}');
    out
}

/// Go `buildXHeader`: the device set carries the live Unix time, the legacy set a fixed one.
pub(crate) fn x_header(token: &str, device: Option<(&str, &str)>, now_unix: u64) -> String {
    let now = now_unix.to_string();
    let plain = match device {
        Some((id, name)) => go_json_object(&mut [
            ("X-IDENTIFIER", id),
            ("X-DEVICE-NAME", name),
            ("X-TOKEN", token),
            ("X-TIMESTAMP", &now),
            ("X-SOURCE", r#"{"mvjarp":"gp","sracun":"gp"}"#),
            ("X-CHECK-MOBILE", CHECK_MOBILE),
            ("X-BUNDLE-ID", ""),
            ("X-ABIS", "arm64-v8a,armeabi-v7a,armeabi"),
            ("X-INSTALLREFERRER", "unknown"),
            ("X-OS-VERSION", "30"),
            ("X-ISP", ""),
            ("X-COUNTRY-CODE", "CN"),
            ("X-LOADED", "false"),
        ]),
        None => go_json_object(&mut [
            ("X-DEVICE-NAME", "Lenovo - Lenovo TB-J606F"),
            ("X-IDENTIFIER", "ed7295e154b50905"),
            ("X-TOKEN", token),
            ("X-TIMESTAMP", LEGACY_TIMESTAMP),
            ("X-CHECK-MOBILE", CHECK_MOBILE),
            ("X-OS-VERSION", "30"),
        ]),
    };
    encrypt_request(&plain)
}

/// Go `fetchDynamicConfig`'s request for `node_id`, authenticated by the node password `token`.
pub(crate) fn request(node_id: &str, token: &str, device: Option<(&str, &str)>, now_unix: u64) -> Request {
    let mut inner = String::from(r#"{"energy":false,"fastest_ping":{},"id":"#);
    go_json_string(&mut inner, node_id);
    inner.push_str(r#","strategy":"smart"}"#);
    let body = go_json_object(&mut [("data", &encrypt_request(&inner))]);
    let version = if device.is_some() { "540" } else { "520" };
    let mut headers = vec![
        ("content-type", "application/json".to_string()),
        ("x-version", version.to_string()),
        ("x-platform", "android".to_string()),
        ("user-agent", "okhttp/4.9.2".to_string()),
        ("x-header", x_header(token, device, now_unix)),
    ];
    if device.is_some() {
        headers.push(("accept", "application/json, text/plain, */*".to_string()));
        headers.push(("accept-language", "zh_CN".to_string()));
    }
    let origin = if device.is_some() { CDN_ORIGIN } else { LEGACY_ORIGIN };
    Request { origin, headers, body }
}

/// Go `blackstoneFailure` text: stage, trace milestone, cause class, status and numeric code only.
pub(crate) fn failure(kind: io::ErrorKind, stage: &str, last: &str, cause: &str, status: u16, business: &str) -> io::Error {
    io::Error::new(
        kind,
        format!(
            "blackstone control stage={stage} last={last} cause={cause} http={status} \
             business={business} message=redacted"
        ),
    )
}

/// Go `blackstoneCause` over an I/O error.
pub(crate) fn cause_class(err: &io::Error) -> &'static str {
    match err.kind() {
        io::ErrorKind::TimedOut => "deadline",
        io::ErrorKind::ConnectionReset => "reset",
        io::ErrorKind::UnexpectedEof => "eof",
        _ => "unclassified",
    }
}

/// A failure while reading the body after the response headers arrived.
pub(crate) fn read_failure(status: u16, err: &io::Error) -> io::Error {
    failure(err.kind(), "read", "response_headers", cause_class(err), status, "unknown")
}

/// Go's deferred restamp of a processing failure: the inner stage, cause class and code are
/// kept, the HTTP status and trace milestone are the fetch's, and a missing inner code takes the
/// reply's. A VLESS capability failure is returned as it is.
fn restamp(err: io::Error, status: u16, business: &str) -> io::Error {
    let text = err.to_string();
    let Some(fields) = text.strip_prefix("blackstone control ") else {
        if text.starts_with("blackstone vless ") {
            return err;
        }
        return failure(err.kind(), "parse", "response_read", cause_class(&err), status, business);
    };
    let field = |name: &str| fields.split(' ').find_map(|f| f.strip_prefix(name));
    let stage = field("stage=").unwrap_or("parse");
    let cause = field("cause=").unwrap_or("unclassified");
    let business = field("business=").filter(|b| *b != "unknown").unwrap_or(business);
    failure(err.kind(), stage, "response_read", cause, status, business)
}

fn process(envelope: &str, exact: Option<&BuildCtx>) -> io::Result<Vec<RealConfig>> {
    match exact {
        Some(ctx) => exact_configs(envelope, ctx),
        None => configs(envelope),
    }
}

/// Go `json.Unmarshal` into `map[string]any`: an object, or `null` as an empty map; anything
/// else fails. Invalid UTF-8 inside strings is replaced, as Go does.
fn reply_object(body: &[u8]) -> Option<Map<String, Value>> {
    match serde_json::from_str(&String::from_utf8_lossy(body)).ok()? {
        Value::Object(map) => Some(map),
        Value::Null => Some(Map::new()),
        _ => None,
    }
}

/// A read reply as Go's `fetchDynamicConfig` takes it. `exact` is the build context of a
/// device-bound node, which accepts only the exact leaves.
pub(crate) fn response(status: u16, body: &[u8], exact: Option<&BuildCtx>) -> io::Result<Vec<RealConfig>> {
    if body.len() > MAX_API_RESPONSE {
        let err = io::Error::new(io::ErrorKind::InvalidData, "payload too large");
        return Err(read_failure(status, &err));
    }
    let refused = |business: &str| {
        failure(io::ErrorKind::PermissionDenied, "response", "response_read", "unclassified", status, business)
    };
    let object = reply_object(body);
    if status != 200 {
        let code = object.map_or_else(|| "unknown".to_string(), |o| business_code(&Value::Object(o)));
        return Err(refused(&code));
    }
    let Some(object) = object else {
        // Not a JSON object: the body is the envelope itself, maybe quoted.
        let text = String::from_utf8_lossy(body);
        let envelope = text.trim_matches(|c| matches!(c, '"' | '\'' | '\n' | '\r' | '\t' | ' '));
        return process(envelope, exact).map_err(|err| restamp(err, status, "unknown"));
    };
    let business = business_code(&Value::Object(object.clone()));
    match object.get("data").and_then(Value::as_str).filter(|d| !d.is_empty()) {
        Some(envelope) => process(envelope, exact).map_err(|err| restamp(err, status, &business)),
        None => Err(refused(&business)),
    }
}

#[cfg(test)]
mod tests {
    use base64::Engine as _;

    use super::*;

    /// Go `fetchDynamicConfig` against a fixture transport on synthetic nodes
    /// (testdata/yf/blackstone_api.json, from a temporary Go test over the private core).
    const GOLDEN: &str = include_str!("../../testdata/yf/blackstone_api.json");

    fn golden() -> Value {
        serde_json::from_str(GOLDEN).unwrap()
    }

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
    fn requests_match_go() {
        let g = golden();
        let cases = g["requests"].as_array().unwrap();
        assert_eq!(cases.len(), 5);
        for case in cases {
            let name = case["name"].as_str().unwrap();
            let s = |k: &str| case[k].as_str().unwrap();
            let device = device_pair(Some(s("device_id")), Some(s("device_name")));
            let now: u64 = s("ts").parse().unwrap();
            let req = request(s("node"), s("token"), device, now);
            assert_eq!(req.body, s("body"), "{name} body");
            assert_eq!(req.origin.authority, s("url_host"), "{name} authority");
            assert_eq!(req.origin.host, s("host"), "{name} host");
            assert_eq!(s("scheme"), "https");
            assert_eq!(s("method"), "POST");
            assert_eq!(s("path"), API_PATH);
            let want = case["headers"].as_object().unwrap();
            assert_eq!(req.headers.len(), want.len(), "{name} header set");
            for (key, value) in &req.headers {
                let got = want
                    .iter()
                    .find(|(k, _)| k.eq_ignore_ascii_case(key))
                    .map(|(_, v)| v.clone())
                    .unwrap_or(Value::Null);
                assert_eq!(got, serde_json::json!([value]), "{name} header {key}");
            }
        }
    }

    #[test]
    fn the_device_header_uses_live_seconds() {
        let a = x_header("t", Some(("i", "n")), 1);
        let b = x_header("t", Some(("i", "n")), 2);
        assert_ne!(a, b);
        assert_eq!(x_header("t", None, 1), x_header("t", None, 2));
        assert_eq!(device_pair(Some("i"), Some("")), None);
        assert_eq!(device_pair(None, Some("n")), None);
        assert_eq!(FALLBACK_ORIGIN.sni, API_HOST);
    }

    #[test]
    fn responses_match_go() {
        let ctx = BuildCtx::new(concord_tls::TrustStore::new(b"", Vec::new()), crate::testing::test_tasks());
        let g = golden();
        let cases = g["responses"].as_array().unwrap();
        assert_eq!(cases.len(), 52);
        let mut failed = Vec::new();
        for case in cases {
            let name = case["name"].as_str().unwrap();
            let device = case["device"].as_bool().unwrap();
            let status = u16::try_from(case["status"].as_u64().unwrap()).unwrap();
            let body = if case["oversize"].as_bool() == Some(true) {
                vec![b'A'; MAX_API_RESPONSE + 1]
            } else {
                base64::engine::general_purpose::STANDARD
                    .decode(case["body_b64"].as_str().unwrap())
                    .unwrap()
            };
            let got = outcome(response(status, &body, device.then_some(&ctx)));
            if got != case["result"] {
                failed.push(format!("{name} device={device}: got {got} want {}", case["result"]));
            }
        }
        assert!(failed.is_empty(), "{}", failed.join("\n"));
    }

    #[test]
    fn a_read_failure_keeps_only_the_class() {
        let err = io::Error::new(io::ErrorKind::ConnectionReset, "peer 10.0.0.1 secret");
        let text = read_failure(200, &err).to_string();
        assert_eq!(
            text,
            "blackstone control stage=read last=response_headers cause=reset http=200 \
             business=unknown message=redacted"
        );
    }
}
