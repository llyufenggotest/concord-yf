//! Go `parseBlackstoneVless` (adapter/outbound/blackstone_vless.go): the exact VLESS leaf of a
//! device-bound Blackstone response.
//!
//! Go checks a few fields by hand, then decodes the whole leaf into `VlessOption` with the
//! `structure` decoder: weakly typed, `_` folded into `-`, a key matched exactly or else by case
//! folding, a field without `omitempty` required once its struct is present. [`VLESS`] mirrors
//! that struct and [`decode`] replays the decoder, so a leaf is accepted, coerced or refused as in
//! Go. The decoded option is kept as a map in Go's tag spelling: a zero field is left out, a set
//! pointer field is kept even when empty.
//!
//! Not covered: a float outside the `int64` range in an `int` field takes the amd64 conversion
//! result (the minimum), which Go leaves to the platform.

use concord_config::Map;
use serde_json::Value;

use super::control::RealConfig;
use super::leaf::{LeafError, folds_to, is_marker};
use super::selection::{NON_FINITE, TIMESTAMP};

const FIELDS: LeafError = LeafError::Capability("vless-fields");

/// A Go field type the VLESS option uses.
#[derive(Clone, Copy)]
enum Ty {
    Str,
    Bool,
    /// Go `int` (64-bit).
    Int,
    /// `C.DNSPrefer`, a text unmarshaler.
    DnsPrefer,
    StrList,
    StrMap,
    StrListMap,
    Struct(&'static [Field]),
    Ptr(&'static Ty),
}

/// A struct field: tag, required (no `omitempty`), type.
type Field = (&'static str, bool, Ty);

const ECH: &[Field] = &[
    ("enable", false, Ty::Bool),
    ("config", false, Ty::Str),
    ("query-server-name", false, Ty::Str),
];
const SHADOW_TLS: &[Field] = &[("password", false, Ty::Str), ("version", false, Ty::Int)];
const RESTLS: &[Field] = &[
    ("password", false, Ty::Str),
    ("version-hint", false, Ty::Str),
    ("restls-script", false, Ty::Str),
];
const JLS: &[Field] = &[("username", true, Ty::Str), ("password", true, Ty::Str)];
const REALITY: &[Field] = &[
    ("public-key", true, Ty::Str),
    ("short-id", false, Ty::Str),
    ("support-x25519mlkem768", false, Ty::Bool),
];
const HTTP: &[Field] = &[
    ("method", false, Ty::Str),
    ("path", false, Ty::StrList),
    ("headers", false, Ty::StrListMap),
];
const HTTP2: &[Field] = &[("host", false, Ty::StrList), ("path", false, Ty::Str)];
const GRPC: &[Field] = &[
    ("grpc-service-name", false, Ty::Str),
    ("grpc-user-agent", false, Ty::Str),
    ("ping-interval", false, Ty::Int),
    ("max-connections", false, Ty::Int),
    ("min-streams", false, Ty::Int),
    ("max-streams", false, Ty::Int),
];
const WS: &[Field] = &[
    ("path", false, Ty::Str),
    ("headers", false, Ty::StrMap),
    ("max-early-data", false, Ty::Int),
    ("early-data-header-name", false, Ty::Str),
    ("v2ray-http-upgrade", false, Ty::Bool),
    ("v2ray-http-upgrade-fast-open", false, Ty::Bool),
];
const REUSE: &[Field] = &[
    ("max-concurrency", false, Ty::Str),
    ("max-connections", false, Ty::Str),
    ("c-max-reuse-times", false, Ty::Str),
    ("h-max-request-times", false, Ty::Str),
    ("h-max-reusable-secs", false, Ty::Str),
    ("h-keep-alive-period", false, Ty::Int),
];
const DOWNLOAD: &[Field] = &[
    ("path", false, Ty::Ptr(&Ty::Str)),
    ("host", false, Ty::Ptr(&Ty::Str)),
    ("headers", false, Ty::Ptr(&Ty::StrMap)),
    ("reuse-settings", false, Ty::Ptr(&Ty::Struct(REUSE))),
    ("server", false, Ty::Ptr(&Ty::Str)),
    ("port", false, Ty::Ptr(&Ty::Int)),
    ("tls", false, Ty::Ptr(&Ty::Bool)),
    ("alpn", false, Ty::Ptr(&Ty::StrList)),
    ("ech-opts", false, Ty::Ptr(&Ty::Struct(ECH))),
    ("shadow-tls-opts", false, Ty::Ptr(&Ty::Struct(SHADOW_TLS))),
    ("restls-opts", false, Ty::Ptr(&Ty::Struct(RESTLS))),
    ("jls-opts", false, Ty::Ptr(&Ty::Struct(JLS))),
    ("reality-opts", false, Ty::Ptr(&Ty::Struct(REALITY))),
    ("skip-cert-verify", false, Ty::Ptr(&Ty::Bool)),
    ("name-cert-verify", false, Ty::Ptr(&Ty::Str)),
    ("fingerprint", false, Ty::Ptr(&Ty::Str)),
    ("certificate", false, Ty::Ptr(&Ty::Str)),
    ("private-key", false, Ty::Ptr(&Ty::Str)),
    ("servername", false, Ty::Ptr(&Ty::Str)),
    ("client-fingerprint", false, Ty::Ptr(&Ty::Str)),
];
const XHTTP: &[Field] = &[
    ("path", false, Ty::Str),
    ("host", false, Ty::Str),
    ("mode", false, Ty::Str),
    ("headers", false, Ty::StrMap),
    ("no-grpc-header", false, Ty::Bool),
    ("x-padding-bytes", false, Ty::Str),
    ("x-padding-obfs-mode", false, Ty::Bool),
    ("x-padding-key", false, Ty::Str),
    ("x-padding-header", false, Ty::Str),
    ("x-padding-placement", false, Ty::Str),
    ("x-padding-method", false, Ty::Str),
    ("uplink-http-method", false, Ty::Str),
    ("session-placement", false, Ty::Str),
    ("session-key", false, Ty::Str),
    ("session-table", false, Ty::Str),
    ("session-length", false, Ty::Str),
    ("seq-placement", false, Ty::Str),
    ("seq-key", false, Ty::Str),
    ("uplink-data-placement", false, Ty::Str),
    ("uplink-data-key", false, Ty::Str),
    ("uplink-chunk-size", false, Ty::Str),
    ("sc-max-each-post-bytes", false, Ty::Str),
    ("sc-min-posts-interval-ms", false, Ty::Str),
    ("reuse-settings", false, Ty::Ptr(&Ty::Struct(REUSE))),
    ("download-settings", false, Ty::Ptr(&Ty::Struct(DOWNLOAD))),
];

/// Go `VlessOption`, its own fields first and then the squashed `BasicOption`.
const VLESS: &[Field] = &[
    ("name", true, Ty::Str),
    ("server", true, Ty::Str),
    ("port", true, Ty::Int),
    ("uuid", true, Ty::Str),
    ("e", false, Ty::Bool),
    ("h", false, Ty::Str),
    ("flow", false, Ty::Str),
    ("tls", false, Ty::Bool),
    ("alpn", false, Ty::StrList),
    ("udp", false, Ty::Bool),
    ("packet-addr", false, Ty::Bool),
    ("xudp", false, Ty::Bool),
    ("packet-encoding", false, Ty::Str),
    ("encryption", false, Ty::Str),
    ("network", false, Ty::Str),
    ("ech-opts", false, Ty::Struct(ECH)),
    ("shadow-tls-opts", false, Ty::Struct(SHADOW_TLS)),
    ("restls-opts", false, Ty::Struct(RESTLS)),
    ("jls-opts", false, Ty::Struct(JLS)),
    ("reality-opts", false, Ty::Struct(REALITY)),
    ("http-opts", false, Ty::Struct(HTTP)),
    ("h2-opts", false, Ty::Struct(HTTP2)),
    ("grpc-opts", false, Ty::Struct(GRPC)),
    ("ws-opts", false, Ty::Struct(WS)),
    ("xhttp-opts", false, Ty::Struct(XHTTP)),
    ("ws-headers", false, Ty::StrMap),
    ("skip-cert-verify", false, Ty::Bool),
    ("name-cert-verify", false, Ty::Str),
    ("fingerprint", false, Ty::Str),
    ("certificate", false, Ty::Str),
    ("private-key", false, Ty::Str),
    ("servername", false, Ty::Str),
    ("client-fingerprint", false, Ty::Str),
    // BasicOption
    ("tfo", false, Ty::Bool),
    ("mptcp", false, Ty::Bool),
    ("interface-name", false, Ty::Str),
    ("routing-mark", false, Ty::Int),
    ("ip-version", false, Ty::DnsPrefer),
    ("dialer-proxy", false, Ty::Str),
];

/// Go `parseBlackstoneVless`. The fetched UUID must be bare; it is never repaired.
pub(crate) fn parse_vless(leaf: &Map) -> Result<RealConfig, LeafError> {
    let server = leaf
        .get("server")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty() && s.trim() == *s)
        .ok_or(FIELDS)?;
    let id = leaf
        .get("uuid")
        .and_then(Value::as_str)
        .filter(|id| id.trim() == *id && !id.contains('#') && bare_uuid(id))
        .ok_or(FIELDS)?;
    // An absent or non-boolean E, or a numeric or invalid H, never coerces into authentication.
    if !leaf.get("e").is_some_and(Value::is_boolean) {
        return Err(FIELDS);
    }
    if !leaf.get("h").and_then(Value::as_str).is_some_and(is_hex) {
        return Err(FIELDS);
    }
    // A float or bool port is refused before the weak decode could truncate it.
    let port_ok = match leaf.get("port") {
        Some(Value::Number(n)) if !n.is_f64() => n.as_i64().is_some_and(valid_port),
        Some(Value::String(s)) => s.parse::<i64>().is_ok_and(valid_port),
        _ => false,
    };
    if !port_ok || ["network", "flow"].iter().any(|k| leaf.get(*k).is_some_and(|v| !v.is_string())) {
        return Err(FIELDS);
    }
    let mut option = decode_struct(VLESS, leaf).map_err(|Refused| FIELDS)?;
    let port = option.get("port").and_then(Value::as_i64).filter(|p| valid_port(*p)).ok_or(FIELDS)?;
    validate_semantics(&option)?;
    let name = text(&option, "name").to_string();
    let udp = option.get("udp").and_then(Value::as_bool).unwrap_or(false);
    option.insert("uuid".into(), Value::String(format!("{id}#blackstone")));
    Ok(RealConfig {
        name,
        kind: "vless".into(),
        server: server.into(),
        port: port.to_string(),
        udp,
        vless: Some(option),
        ..RealConfig::default()
    })
}

/// Go `validateBlackstoneVlessSemantics`: only production transports, no flow but Vision.
fn validate_semantics(option: &Map) -> Result<(), LeafError> {
    let network = matches!(text(option, "network"), "" | "tcp" | "ws" | "http" | "h2" | "grpc" | "xhttp");
    if network && matches!(text(option, "flow"), "" | "xtls-rprx-vision") {
        Ok(())
    } else {
        Err(LeafError::VlessCapability)
    }
}

fn text<'a>(map: &'a Map, key: &str) -> &'a str {
    map.get(key).and_then(Value::as_str).unwrap_or_default()
}

fn valid_port(port: i64) -> bool {
    (1..=65535).contains(&port)
}

/// 32 hex digits, or the 36-character canonical form (gofrs `uuid.FromString`).
fn bare_uuid(id: &str) -> bool {
    let b = id.as_bytes();
    match b.len() {
        32 => b.iter().all(u8::is_ascii_hexdigit),
        36 => b.iter().enumerate().all(|(i, c)| {
            if matches!(i, 8 | 13 | 18 | 23) {
                *c == b'-'
            } else {
                c.is_ascii_hexdigit()
            }
        }),
        _ => false,
    }
}

/// Go `hex.DecodeString` succeeding on a non-empty string.
fn is_hex(h: &str) -> bool {
    !h.is_empty() && h.len().is_multiple_of(2) && h.bytes().all(|c| c.is_ascii_hexdigit())
}

/// The `structure` decoder refused the value.
struct Refused;

/// Go `decodeStructFromMap`: each field by its exact tag, else by the first key equal to it under
/// folding once `_` reads as `-`; a null leaves the field unset.
fn decode_struct(fields: &[Field], data: &Map) -> Result<Map, Refused> {
    let mut out = Map::new();
    for &(tag, required, ty) in fields {
        let found = data.get(tag).or_else(|| {
            data.iter()
                .find(|(key, _)| folds_to(&key.replace('_', "-"), tag))
                .map(|(_, value)| value)
        });
        let Some(value) = found else {
            if required {
                return Err(Refused);
            }
            continue;
        };
        if value.is_null() {
            continue;
        }
        let decoded = decode(ty, value)?;
        if matches!(ty, Ty::Ptr(_)) || !is_zero(ty, &decoded) {
            out.insert(tag.into(), decoded);
        }
    }
    Ok(out)
}

/// Go `Decoder.decode` with `WeaklyTypedInput` for a non-null value.
fn decode(ty: Ty, value: &Value) -> Result<Value, Refused> {
    Ok(match ty {
        Ty::Str => Value::String(go_string(value)?),
        Ty::Bool => Value::Bool(go_bool(value)?),
        Ty::Int => Value::from(go_int(value)?),
        Ty::DnsPrefer => Value::String(dns_prefer(value)?),
        Ty::StrList => {
            let Value::Array(items) = value else {
                return Err(Refused);
            };
            // Weakly typed: a null element stays the zero string.
            let items = items.iter().map(|item| {
                if item.is_null() {
                    Ok(Value::String(String::new()))
                } else {
                    go_string(item).map(Value::String)
                }
            });
            Value::Array(items.collect::<Result<_, _>>()?)
        }
        Ty::StrMap | Ty::StrListMap => {
            let element = if matches!(ty, Ty::StrMap) { Ty::Str } else { Ty::StrList };
            let mut out = Map::new();
            for (key, entry) in as_map(value).ok_or(Refused)? {
                // A null map value is an error even in weak mode.
                if entry.is_null() {
                    return Err(Refused);
                }
                out.insert(key.clone(), decode(element, entry)?);
            }
            Value::Object(out)
        }
        Ty::Struct(fields) => Value::Object(decode_struct(fields, as_map(value).ok_or(Refused)?)?),
        Ty::Ptr(inner) => decode(*inner, value)?,
    })
}

fn is_zero(ty: Ty, value: &Value) -> bool {
    match value {
        Value::String(s) => s.is_empty() || (matches!(ty, Ty::DnsPrefer) && s == "dual"),
        Value::Bool(b) => !b,
        Value::Number(n) => n.as_i64() == Some(0),
        Value::Array(items) => items.is_empty(),
        Value::Object(map) => map.is_empty(),
        Value::Null => true,
    }
}

/// A YAML mapping; the timestamp and non-finite markers stand for Go non-map values.
fn as_map(value: &Value) -> Option<&Map> {
    value
        .as_object()
        .filter(|map| !is_marker(map, TIMESTAMP) && !is_marker(map, NON_FINITE))
}

/// The float Go holds: a YAML number with a fraction or exponent, or a `.nan` / `.inf` marker.
fn go_float(value: &Value) -> Option<f64> {
    match value {
        Value::Number(n) if n.is_f64() => n.as_f64(),
        Value::Object(map) if is_marker(map, NON_FINITE) => {
            let raw = map.get(NON_FINITE).and_then(Value::as_str).unwrap_or_default();
            let raw = raw.to_ascii_lowercase();
            Some(if raw.contains("nan") {
                f64::NAN
            } else if raw.starts_with('-') {
                f64::NEG_INFINITY
            } else {
                f64::INFINITY
            })
        }
        _ => None,
    }
}

/// Go `decodeString`: a string, an integer's decimal text, or a float as `'E', -1`.
fn go_string(value: &Value) -> Result<String, Refused> {
    if let Some(f) = go_float(value) {
        return Ok(format_e(f));
    }
    match value {
        Value::String(s) => Ok(s.clone()),
        Value::Number(n) => Ok(n.to_string()),
        _ => Err(Refused),
    }
}

/// Go `decodeBool`: a bool, or an integer that is not zero.
fn go_bool(value: &Value) -> Result<bool, Refused> {
    match value {
        Value::Bool(b) => Ok(*b),
        Value::Number(n) if !n.is_f64() => Ok(n.as_i64() != Some(0)),
        _ => Err(Refused),
    }
}

/// Go `decodeInt`: an integer (a `uint64` wraps), a truncated float, or `ParseInt(s, 0, 64)`.
fn go_int(value: &Value) -> Result<i64, Refused> {
    if let Some(f) = go_float(value) {
        return Ok(go_trunc(f));
    }
    match value {
        Value::Number(n) => n.as_i64().or_else(|| n.as_u64().map(u64::cast_signed)).ok_or(Refused),
        Value::String(s) => parse_int_base0(s).ok_or(Refused),
        _ => Err(Refused),
    }
}

/// `C.DNSPrefer.UnmarshalText` over the weak string; an unknown name is dual stack.
fn dns_prefer(value: &Value) -> Result<String, Refused> {
    // Go falls back to decodeInt when decodeString fails, which refuses the same values.
    let name = go_string(value)?.to_lowercase();
    Ok(match name.as_str() {
        "ipv4" | "ipv6" | "ipv4-prefer" | "ipv6-prefer" => name,
        _ => "dual".into(),
    })
}

/// Go `int64(f)` on amd64: NaN and out-of-range values give the minimum.
fn go_trunc(f: f64) -> i64 {
    const LIMIT: f64 = 9_223_372_036_854_775_808.0;
    let t = f.trunc();
    if t.is_finite() && (-LIMIT..LIMIT).contains(&t) {
        t as i64
    } else {
        i64::MIN
    }
}

/// Go `strconv.FormatFloat(f, 'E', -1, 64)`.
fn format_e(f: f64) -> String {
    if f.is_nan() {
        return "NaN".into();
    }
    if f.is_infinite() {
        return if f > 0.0 { "+Inf" } else { "-Inf" }.into();
    }
    let text = format!("{f:E}");
    let (mantissa, exp) = text.split_once('E').unwrap_or((&text, "0"));
    let (sign, digits) = exp.strip_prefix('-').map_or(('+', exp), |d| ('-', d));
    format!("{mantissa}E{sign}{digits:0>2}")
}

/// Go `strconv.ParseInt(s, 0, 64)`: sign, `0b`/`0o`/`0x`/leading-`0` bases, `_` separators.
fn parse_int_base0(s: &str) -> Option<i64> {
    let (negative, body) = match s.as_bytes().first() {
        Some(b'+') => (false, s.get(1..)?),
        Some(b'-') => (true, s.get(1..)?),
        _ => (false, s),
    };
    let b = body.as_bytes();
    if b.is_empty() {
        return None;
    }
    let prefixed = b.len() >= 3 && b.first() == Some(&b'0');
    let (base, digits): (u32, &[u8]) = match b.get(1).map(u8::to_ascii_lowercase) {
        Some(b'b') if prefixed => (2, b.get(2..)?),
        Some(b'o') if prefixed => (8, b.get(2..)?),
        Some(b'x') if prefixed => (16, b.get(2..)?),
        _ if b.first() == Some(&b'0') => (8, b.get(1..)?),
        _ => (10, b),
    };
    let mut n: u64 = 0;
    let mut underscores = false;
    for &c in digits {
        if c == b'_' {
            underscores = true;
            continue;
        }
        let d = char::from(c).to_digit(16).filter(|d| *d < base)?;
        n = n.checked_mul(u64::from(base))?.checked_add(u64::from(d))?;
    }
    if underscores && !underscore_ok(body) {
        return None;
    }
    if negative {
        0_i64.checked_sub_unsigned(n)
    } else {
        i64::try_from(n).ok()
    }
}

/// Go `strconv.underscoreOK` for an unsigned body: `_` only between digits or after a prefix.
fn underscore_ok(body: &str) -> bool {
    let b = body.as_bytes();
    let mut saw = b'^';
    let mut i = 0;
    let mut hex = false;
    if b.len() >= 2
        && b.first() == Some(&b'0')
        && matches!(b.get(1).map(u8::to_ascii_lowercase), Some(b'b' | b'o' | b'x'))
    {
        i = 2;
        saw = b'0';
        hex = b.get(1).map(u8::to_ascii_lowercase) == Some(b'x');
    }
    for &c in b.iter().skip(i) {
        if c.is_ascii_digit() || (hex && c.is_ascii_hexdigit()) {
            saw = b'0';
        } else if c == b'_' {
            if saw != b'0' {
                return false;
            }
            saw = b'_';
        } else if saw == b'_' {
            return false;
        } else {
            saw = b'!';
        }
    }
    saw != b'_'
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    const GOLDEN: &str = include_str!("../../testdata/yf/blackstone_leaf.json");

    fn leaf(text: &str) -> Map {
        let doc = format!(
            "mode: rule\nrules: [\"MATCH,P\"]\nproxies:\n - {text}\nproxy-groups:\n - {{name: P, type: url-test, proxies: [a]}}\n"
        );
        super::super::selection::decode_selection(doc.as_bytes())
            .unwrap()
            .remove(0)
    }

    fn err_view(err: LeafError) -> Value {
        match err.cause() {
            Some(inner) => json!({"inner": inner, "outer": err.to_string()}),
            None => json!({"outer": err.to_string()}),
        }
    }

    /// Go `blackstoneValidateSelectedProxy` and `parseBlackstoneVless` over the 58 synthetic
    /// `vl_*` leaves of testdata/yf/blackstone_leaf.json (from a deleted `yf_golden_leaf_test.go`).
    #[test]
    fn vless_leaves_decode_as_go() {
        let cases: Vec<Value> = serde_json::from_str(GOLDEN).unwrap();
        let (mut failures, mut checked) = (Vec::new(), 0);
        for case in cases.iter().filter(|c| c["name"].as_str().unwrap().starts_with("vl_")) {
            checked += 1;
            let name = case["name"].as_str().unwrap();
            let leaf = leaf(case["leaf"].as_str().unwrap());
            let validate = super::super::leaf::validate_selected(&leaf)
                .err()
                .map_or(Value::Null, err_view);
            if validate != case["validate_err"] {
                failures.push(format!("{name} validate: got {validate}, want {}", case["validate_err"]));
            }
            let (got, got_err) = match parse_vless(&leaf) {
                Ok(c) => (
                    Some(json!({
                        "name": c.name, "option": c.vless, "port": c.port, "server": c.server, "udp": c.udp,
                    })),
                    Value::Null,
                ),
                Err(e) => (None, err_view(e)),
            };
            if got_err != case["vless_err"] || got.as_ref() != case.get("vless") {
                failures.push(format!("{name} vless: got {got:?} / {got_err}, want {:?}", case.get("vless")));
            }
        }
        assert_eq!(checked, 58);
        assert!(failures.is_empty(), "{}", failures.join("\n"));
    }

    #[test]
    fn ints_parse_as_go() {
        for (text, want) in [
            ("443", Some(443)),
            ("+443", Some(443)),
            ("-5", Some(-5)),
            ("0443", Some(291)),
            ("0x10", Some(16)),
            ("0X1f", Some(31)),
            ("0b101", Some(5)),
            ("0o17", Some(15)),
            ("0", Some(0)),
            ("1_000", Some(1000)),
            ("0x_1f", Some(31)),
            ("-9223372036854775808", Some(i64::MIN)),
            ("9223372036854775807", Some(i64::MAX)),
            ("9223372036854775808", None),
            ("08080", None),
            ("0x", None),
            ("", None),
            ("+", None),
            ("1__0", None),
            ("_1", None),
            ("1_", None),
            ("1.5", None),
            (" 1", None),
        ] {
            assert_eq!(parse_int_base0(text), want, "{text}");
        }
    }

    #[test]
    fn floats_print_as_go() {
        assert_eq!(format_e(1.5), "1.5E+00");
        assert_eq!(format_e(100.0), "1E+02");
        assert_eq!(format_e(0.0), "0E+00");
        assert_eq!(format_e(-2.5e-7), "-2.5E-07");
        assert_eq!(format_e(1e300), "1E+300");
        assert_eq!(format_e(f64::NAN), "NaN");
        assert_eq!(format_e(f64::NEG_INFINITY), "-Inf");
        assert_eq!(go_trunc(2048.9), 2048);
        assert_eq!(go_trunc(-1.9), -1);
        assert_eq!(go_trunc(f64::NAN), i64::MIN);
        assert_eq!(go_trunc(1e30), i64::MIN);
    }
}
