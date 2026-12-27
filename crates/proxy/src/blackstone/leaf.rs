//! Go exact-leaf checks for a device-bound Blackstone response
//! (adapter/outbound/blackstone_selection.go and `parseBlackstoneConfig` in xhttp.go).
//!
//! Go reads a leaf through `json.Marshal` + `json.Unmarshal` into a typed struct: map keys are
//! marshaled in byte order, each is matched to a field exactly or by Unicode case folding, and a
//! later key overwrites an earlier one. [`assignments`] replays that, so the same leaf is
//! accepted, defaulted or refused as in Go. VLESS leaves are decoded by [`super::vless`].
//!
//! Not covered: a YAML timestamp in a string field (Go would take its RFC 3339 text) is refused.

use std::sync::Arc;
use std::{fmt, io};

use concord_common::Outbound;
use concord_config::proxy::ProxyKind;
use concord_config::{Capabilities, Map, ProxyParse, parse_proxy};
use serde_json::{Number, Value};

use super::control::RealConfig;
use super::selection::NON_FINITE;
use super::transport::Client;
use crate::ctx::BuildCtx;

const CONTROL_CAPABILITY: &str = "blackstone control stage=node-capability last=none \
                                  cause=unclassified http=0 business=unknown message=redacted";

/// A leaf the device contract cannot use, with Go's exact error text.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum LeafError {
    /// Go `blackstoneSelectionCapability(kind)`.
    Capability(&'static str),
    /// Go `blackstoneVlessError("node-capability", nil)`.
    VlessCapability,
}

impl LeafError {
    /// The wrapped Go cause; it never reaches a log.
    pub(crate) fn cause(self) -> Option<String> {
        match self {
            Self::Capability(kind) => Some(format!("selected transport unsupported: {kind}")),
            Self::VlessCapability => None,
        }
    }
}

impl fmt::Display for LeafError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Capability(_) => f.write_str(CONTROL_CAPABILITY),
            Self::VlessCapability => f.write_str("blackstone vless stage=node-capability class=failure"),
        }
    }
}

impl std::error::Error for LeafError {}

/// Go `blackstoneValidateSelectedProxy`: refuse a malformed selected leaf before a health race
/// could substitute another member. Certificate payloads are checked after decryption.
pub(crate) fn validate_selected(leaf: &Map) -> Result<(), LeafError> {
    match leaf.get("type").and_then(Value::as_str) {
        Some("vless") => super::vless::parse_vless(leaf).map(drop),
        Some("ss") => validate_terminal(leaf),
        Some("xhttp") => match leaf.get("certificate") {
            None => validate_terminal(leaf),
            Some(Value::String(s)) if !s.is_empty() => Ok(()),
            Some(_) => Err(LeafError::Capability("certificate")),
        },
        _ => Err(LeafError::Capability("unknown")),
    }
}

/// Go `blackstoneValidateTerminalProxy`: an object that must carry its own endpoint. Only outer
/// wrappers may defer fields to a certificate.
pub(crate) fn validate_terminal(leaf: &Map) -> Result<(), LeafError> {
    if leaf.contains_key("certificate") {
        return Err(LeafError::Capability("certificate"));
    }
    let fields = LeafError::Capability("fields");
    for key in ["server", "password"] {
        if leaf.get(key).and_then(Value::as_str).is_none_or(|s| s.trim().is_empty()) {
            return Err(fields);
        }
    }
    let port = leaf.get("port").and_then(sprint_int);
    if port.is_some_and(|port| (1..=65535).contains(&port)) {
        Ok(())
    } else {
        Err(fields)
    }
}

const SS_FIELDS: [&str; 8] = [
    "name",
    "server",
    "port",
    "password",
    "cipher",
    "udp",
    "udp-over-tcp",
    "udp-over-tcp-version",
];

/// Go `blackstoneSelectedSSConfig`: an exact SS leaf, never coercing a malformed cipher into the
/// default.
pub(crate) fn selected_ss_config(leaf: &Map) -> Result<RealConfig, LeafError> {
    let refuse = LeafError::Capability("ss");
    if leaf.get("cipher").is_some_and(|c| !c.is_string()) || !marshals(leaf) {
        return Err(refuse);
    }
    let mut cfg = RealConfig {
        kind: "ss".into(),
        ..RealConfig::default()
    };
    let mut version = 0_i64;
    for (field, value) in assignments(leaf, &SS_FIELDS) {
        match field {
            0 => set(&mut cfg.name, string_field(value)),
            1 => set(&mut cfg.server, string_field(value)),
            2 => set(&mut cfg.port, number_field(value)),
            3 => set(&mut cfg.password, string_field(value)),
            4 => set(&mut cfg.cipher, string_field(value)),
            5 => set(&mut cfg.udp, bool_field(value)),
            6 => set(&mut cfg.udp_over_tcp, bool_field(value)),
            _ => set(&mut version, int_field(value)),
        }
        .map_err(|Mismatch| refuse)?;
    }
    cfg.udp_over_tcp_version = u8::try_from(version).ok().filter(|v| *v <= 2).ok_or(refuse)?;
    if cfg.cipher.is_empty() {
        cfg.cipher = "2022-blake3-aes-128-gcm".into();
    }
    Ok(cfg)
}

/// Go `blackstoneSelectedSS`: the delegate of a selected SS leaf, keyed by `password#BLACKSTONE`,
/// dialing with the parent's `basic` options (Go `BasicOption`, empty for validation). No plugin
/// is enabled, so building it dials nothing; the constructor's text (endpoint and key details) is
/// never attached.
pub(crate) fn selected_ss(
    cfg: &RealConfig,
    name: &str,
    basic: &Map,
    ctx: &BuildCtx,
) -> Result<Arc<dyn Outbound>, LeafError> {
    let refuse = LeafError::Capability("ss");
    let port: i64 = cfg.port.parse().map_err(|_| refuse)?;
    let node = serde_json::json!({
        "name": name, "type": "ss", "server": cfg.server, "port": port,
        "password": format!("{}#BLACKSTONE", cfg.password), "cipher": cfg.cipher,
        "udp": cfg.udp, "udp-over-tcp": cfg.udp_over_tcp,
        "udp-over-tcp-version": cfg.udp_over_tcp_version,
    });
    let Some(mut map) = node.as_object().cloned() else {
        return Err(refuse);
    };
    map.extend(basic.clone());
    let Ok(ProxyParse::Ok(def)) = parse_proxy(&map, &Capabilities::full()) else {
        return Err(refuse);
    };
    let ProxyKind::Ss(opts) = &def.kind else {
        return Err(refuse);
    };
    crate::ss::build(&def, opts, ctx).map_err(|_| refuse)
}

/// Go `blackstoneValidateSelectedConfig`: every selected leaf must build its delegate locally.
pub(crate) fn validate_selected_config(cfg: &RealConfig, ctx: &BuildCtx) -> Result<(), LeafError> {
    match cfg.kind.as_str() {
        "ss" => selected_ss(cfg, "capability-validation", &Map::new(), ctx).map(drop),
        "xhttp" => Client::new(&cfg.password, &cfg.cipher, &cfg.tcp_fake, &cfg.udp_fake)
            .map(drop)
            .map_err(|_| LeafError::Capability("xhttp")),
        "vless" if cfg.vless.is_some() => Ok(()),
        "vless" => Err(LeafError::Capability("vless-fields")),
        _ => Err(LeafError::Capability("unknown")),
    }
}

const TRANSPORT_FIELDS: [&str; 9] = [
    "server",
    "port",
    "password",
    "cipher",
    "udp",
    "udp-over-tcp",
    "udp-over-tcp-version",
    "padding-len",
    "fake-net",
];

/// Go `parseBlackstoneConfig`: the Blackstone leaf of an `xhttp` entry or certificate. Only these
/// inner fields drive the wire; outer TLS/network options are ignored.
pub(crate) fn transport_config(data: &Map) -> io::Result<RealConfig> {
    let plain = |text: &'static str| io::Error::new(io::ErrorKind::InvalidData, text);
    if !marshals(data) {
        return Err(plain("blackstone: invalid config"));
    }
    let mut cfg = RealConfig {
        kind: "xhttp".into(),
        ..RealConfig::default()
    };
    let (mut port, mut version) = (String::new(), 0_i64);
    let (mut udp, mut fake) = (None::<bool>, None::<Map>);
    for (field, value) in assignments(data, &TRANSPORT_FIELDS) {
        match field {
            0 => set(&mut cfg.server, string_field(value)),
            1 => set(&mut port, number_field(value)),
            2 => set(&mut cfg.password, string_field(value)),
            3 => set(&mut cfg.cipher, string_field(value)),
            4 => match value {
                Value::Null => {
                    udp = None;
                    Ok(())
                }
                Value::Bool(b) => {
                    udp = Some(*b);
                    Ok(())
                }
                _ => Err(Mismatch),
            },
            5 => set(&mut cfg.udp_over_tcp, bool_field(value)),
            6 => set(&mut version, int_field(value)),
            7 => set(&mut cfg.padding_len, string_field(value)),
            _ => string_map_field(&mut fake, value),
        }
        .map_err(|Mismatch| plain("blackstone: invalid transport fields"))?;
    }
    let port = port.parse::<i64>().ok().filter(|p| (1..=65535).contains(p));
    let Some(port) = port.filter(|_| !cfg.server.is_empty() && !cfg.password.is_empty()) else {
        return Err(plain("blackstone: missing required transport fields"));
    };
    cfg.udp_over_tcp_version = u8::try_from(version)
        .ok()
        .filter(|v| *v <= 2)
        .ok_or_else(|| plain("blackstone: unsupported UOT version"))?;
    cfg.port = port.to_string();
    // The official zero-initialized inner option leaves an omitted UDP disabled.
    cfg.udp = udp.unwrap_or(false);
    let fake_of = |key: &str| {
        fake.as_ref()
            .and_then(|f| f.get(key))
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string()
    };
    cfg.tcp_fake = fake_of("tcp");
    cfg.udp_fake = fake_of("udp");
    Ok(cfg)
}

/// Go `strconv.Atoi(fmt.Sprint(v))`.
fn sprint_int(value: &Value) -> Option<i64> {
    match value {
        Value::String(s) => s.parse().ok(),
        // `%v` prints a whole float below 1e6 as plain digits; larger ones are out of range.
        Value::Number(n) if n.is_f64() => n
            .as_f64()
            .filter(|f| f.fract() == 0.0 && f.abs() < 1e6)
            .map(|f| f as i64),
        Value::Number(n) => n.as_i64(),
        _ => None,
    }
}

pub(super) fn is_marker(map: &Map, key: &str) -> bool {
    map.len() == 1 && map.get(key).is_some_and(Value::is_string)
}

/// Go `json.Marshal` refuses a NaN or an infinity anywhere in the leaf.
fn marshals(map: &Map) -> bool {
    fn value(v: &Value) -> bool {
        match v {
            Value::Object(map) => marshals(map),
            Value::Array(items) => items.iter().all(value),
            _ => true,
        }
    }
    !is_marker(map, NON_FINITE) && map.values().all(value)
}

/// The text Go `json.Marshal` writes for a number.
fn go_number(n: &Number) -> String {
    let Some(f) = n.as_f64().filter(|_| n.is_f64()) else {
        return n.to_string();
    };
    let abs = f.abs();
    if abs == 0.0 || (1e-6..1e21).contains(&abs) {
        // Shortest round-trip digits, no exponent: Go's `'f', -1`.
        return format!("{f}");
    }
    let text = format!("{f:e}");
    let (mantissa, exp) = text.split_once('e').unwrap_or((&text, "0"));
    match exp.strip_prefix('-') {
        // Go writes `e-07` and then trims it to `e-7`.
        Some(digits) => format!("{mantissa}e-{digits}"),
        None => format!("{mantissa}e+{exp:0>2}"),
    }
}

/// Go `isValidNumber`: the JSON number grammar.
fn json_number_literal(text: &str) -> bool {
    let b = text.as_bytes();
    let digits = |mut i: usize| {
        while matches!(b.get(i), Some(b'0'..=b'9')) {
            i += 1;
        }
        i
    };
    let mut i = usize::from(b.first() == Some(&b'-'));
    i = match b.get(i) {
        Some(b'0') => i + 1,
        Some(b'1'..=b'9') => digits(i),
        _ => return false,
    };
    if b.get(i) == Some(&b'.') {
        if !matches!(b.get(i + 1), Some(b'0'..=b'9')) {
            return false;
        }
        i = digits(i + 1);
    }
    if matches!(b.get(i), Some(b'e' | b'E')) {
        i += 1;
        if matches!(b.get(i), Some(b'+' | b'-')) {
            i += 1;
        }
        if !matches!(b.get(i), Some(b'0'..=b'9')) {
            return false;
        }
        i = digits(i);
    }
    i == b.len()
}

/// `key` equals the ASCII `field` under Unicode simple folding: ASCII case, U+017F (long s) for
/// `s` and U+212A (Kelvin sign) for `k`.
pub(super) fn folds_to(key: &str, field: &str) -> bool {
    let mut chars = key.chars();
    let same = field.bytes().all(|f| {
        chars.next().is_some_and(|c| {
            u8::try_from(c).is_ok_and(|b| b.is_ascii() && b.to_ascii_lowercase() == f)
                || (c == '\u{17f}' && f == b's')
                || (c == '\u{212a}' && f == b'k')
        })
    });
    same && chars.next().is_none()
}

/// Go `encoding/json` decoding a marshaled map into a struct with `fields` (lowercase tags):
/// keys in byte order, each matched exactly or else by folding, unmatched keys ignored.
fn assignments<'a>(leaf: &'a Map, fields: &[&str]) -> Vec<(usize, &'a Value)> {
    let mut keys: Vec<(&String, &Value)> = leaf.iter().collect();
    keys.sort_by(|a, b| a.0.cmp(b.0));
    keys.into_iter()
        .filter_map(|(key, value)| {
            fields
                .iter()
                .position(|f| *f == key.as_str())
                .or_else(|| fields.iter().position(|f| folds_to(key, f)))
                .map(|i| (i, value))
        })
        .collect()
}

/// A JSON value Go cannot store in the field: the whole decode fails.
struct Mismatch;

/// `Ok(None)` is a null, which leaves a Go string, bool or int unchanged.
type Field<T> = Result<Option<T>, Mismatch>;

fn set<T>(slot: &mut T, decoded: Field<T>) -> Result<(), Mismatch> {
    if let Some(value) = decoded? {
        *slot = value;
    }
    Ok(())
}

fn string_field(value: &Value) -> Field<String> {
    match value {
        Value::Null => Ok(None),
        Value::String(s) => Ok(Some(s.clone())),
        // Including a timestamp, which Go would take as RFC 3339 text (see the module note).
        _ => Err(Mismatch),
    }
}

fn bool_field(value: &Value) -> Field<bool> {
    match value {
        Value::Null => Ok(None),
        Value::Bool(b) => Ok(Some(*b)),
        _ => Err(Mismatch),
    }
}

/// Go `int`: the marshaled number must read back with `strconv.ParseInt`.
fn int_field(value: &Value) -> Field<i64> {
    match value {
        Value::Null => Ok(None),
        Value::Number(n) => go_number(n).parse().map(Some).map_err(|_| Mismatch),
        _ => Err(Mismatch),
    }
}

/// Go `json.Number`: a number's own text, or a string that is a valid JSON number.
fn number_field(value: &Value) -> Field<String> {
    match value {
        Value::Null => Ok(None),
        Value::Number(n) => Ok(Some(go_number(n))),
        Value::String(s) if json_number_literal(s) => Ok(Some(s.clone())),
        _ => Err(Mismatch),
    }
}

/// Go `map[string]string`: null clears it, an object merges into it, a null entry is `""`.
fn string_map_field(slot: &mut Option<Map>, value: &Value) -> Result<(), Mismatch> {
    match value {
        Value::Null => *slot = None,
        Value::Object(entries) => {
            let map = slot.get_or_insert_with(Map::new);
            for (key, entry) in entries {
                let text = match entry {
                    Value::Null => String::new(),
                    Value::String(s) => s.clone(),
                    _ => return Err(Mismatch),
                };
                map.insert(key.clone(), Value::String(text));
            }
        }
        _ => return Err(Mismatch),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    /// Go `blackstoneValidateSelectedProxy` / `blackstoneSelectedSSConfig` /
    /// `parseBlackstoneConfig` over 114 synthetic leaves (testdata/yf/blackstone_leaf.json, from a
    /// deleted `yf_golden_leaf_test.go`).
    const GOLDEN: &str = include_str!("../../testdata/yf/blackstone_leaf.json");

    /// The leaf as the selection decoder hands it over.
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

    fn ss_view(c: &RealConfig) -> Value {
        json!({
            "cipher": c.cipher, "name": c.name, "password": c.password, "port": c.port,
            "server": c.server, "udp": c.udp, "uot": c.udp_over_tcp, "uot_version": c.udp_over_tcp_version,
        })
    }

    fn xhttp_view(c: &RealConfig) -> Value {
        json!({
            "cipher": c.cipher, "padding_len": c.padding_len, "password": c.password, "port": c.port,
            "server": c.server, "tcp_fake": c.tcp_fake, "udp": c.udp, "udp_fake": c.udp_fake,
            "uot": c.udp_over_tcp, "uot_version": c.udp_over_tcp_version,
        })
    }

    #[test]
    fn non_vless_leaves_check_as_go() {
        let cases: Vec<Value> = serde_json::from_str(GOLDEN).unwrap();
        assert_eq!(cases.len(), 114);
        let (mut failures, mut checked) = (Vec::new(), 0);
        for case in &cases {
            let name = case["name"].as_str().unwrap();
            if name.starts_with("vl_") {
                continue;
            }
            checked += 1;
            let leaf = leaf(case["leaf"].as_str().unwrap());
            let validate = validate_selected(&leaf).err().map_or(Value::Null, err_view);
            if validate != case["validate_err"] {
                failures.push(format!("{name} validate: got {validate}, want {}", case["validate_err"]));
            }
            if let Some(want_err) = case.get("ss_err") {
                let (got, got_err) = match selected_ss_config(&leaf) {
                    Ok(c) => (Some(ss_view(&c)), Value::Null),
                    Err(e) => (None, err_view(e)),
                };
                if got_err != *want_err || got.as_ref() != case.get("ss") {
                    failures.push(format!("{name} ss: got {got:?} / {got_err}"));
                }
            }
            if let Some(want_err) = case.get("xhttp_err") {
                let (got, got_err) = match transport_config(&leaf) {
                    Ok(c) => (Some(xhttp_view(&c)), Value::Null),
                    Err(e) => (None, json!({"outer": e.to_string()})),
                };
                if got_err != *want_err || got.as_ref() != case.get("xhttp") {
                    failures.push(format!("{name} xhttp: got {got:?} / {got_err}"));
                }
            }
        }
        assert_eq!(checked, 56);
        assert!(failures.is_empty(), "{}", failures.join("\n"));
    }

    #[test]
    fn numbers_print_as_go() {
        let text = |v: Value| go_number(v.as_number().unwrap());
        assert_eq!(text(json!(443.0)), "443");
        assert_eq!(text(json!(443.5)), "443.5");
        assert_eq!(text(json!(1e21)), "1e+21");
        assert_eq!(text(json!(1.5e-7)), "1.5e-7");
        assert_eq!(text(json!(1e-10)), "1e-10");
        assert_eq!(text(json!(u64::MAX)), "18446744073709551615");
        for ok in ["0", "-1", "443", "1.5", "1e3", "1E+3", "-0.0e-1"] {
            assert!(json_number_literal(ok), "{ok}");
        }
        for bad in ["", "+1", "0443", "1.", ".5", "1e", "0x1bb", "1_0", " 1"] {
            assert!(!json_number_literal(bad), "{bad}");
        }
    }

    #[test]
    fn keys_fold_like_go() {
        assert!(folds_to("SERVER", "server"));
        assert!(folds_to("\u{17f}erver", "server"));
        assert!(folds_to("\u{212a}ey", "key"));
        assert!(!folds_to("serverx", "server"));
        assert!(!folds_to("udp_over_tcp", "udp-over-tcp"));
    }
}
