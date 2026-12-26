//! Go `blackstoneDecodeSelection` (adapter/outbound/blackstone_selection.go): the exact leaves a
//! device-bound API response proves through its final `MATCH` url-test group.
//!
//! The document is read as a go-yaml `yaml.Node` first, so duplicate keys, anchors, aliases,
//! merge keys, non-string keys and extra documents are refused before any field is trusted.
//! Errors carry Go's exact text; the caller wraps them in the `node-selection` stage.

use std::collections::{HashMap, HashSet};

use concord_config::Map;
use concord_config::yaml::strict::{self, Node, NodeKind, Scalar, StrictError};
use serde_json::{Number, Value};

pub(crate) type SelectionError = &'static str;

/// go-yaml values JSON cannot hold: a `time.Time` or a non-finite float. Neither is a Go string
/// or int, so no exact check accepts them.
pub(crate) const TIMESTAMP: &str = "$yaml-timestamp";
pub(crate) const NON_FINITE: &str = "$yaml-float";
const MAX_DEPTH: usize = 64;

#[derive(Default)]
struct Document {
    mode: String,
    rules: Vec<String>,
    proxies: Vec<Map>,
    groups: Vec<Map>,
}

/// The selected leaves, in the main group's member order.
pub(crate) fn decode_selection(plain: &[u8]) -> Result<Vec<Map>, SelectionError> {
    let text = std::str::from_utf8(plain).map_err(|_| "invalid selection document")?;
    let root = match strict::parse_single(text) {
        Ok(root) => root,
        Err(StrictError::Invalid) => return Err("invalid selection document"),
        Err(StrictError::Multiple) => return Err("multiple selection documents"),
    };
    if let Some(root) = &root {
        validate(root, 1)?;
    }
    let doc = decode_document(root.as_ref()).ok_or("invalid selection fields")?;
    if doc.mode != "rule" || doc.rules.is_empty() {
        return Err("unproved selection mode or rules");
    }
    let last = doc.rules.len().saturating_sub(1);
    let mut target: Option<&str> = None;
    for (i, rule) in doc.rules.iter().enumerate() {
        let mut parts = rule.split(',');
        if parts.next().unwrap_or_default().trim() != "MATCH" {
            continue;
        }
        let rest: Vec<&str> = parts.collect();
        match rest.as_slice() {
            [group] if target.is_none() && i == last && !group.trim().is_empty() => {
                target = Some(group.trim());
            }
            _ => return Err("ambiguous final MATCH"),
        }
    }
    let target = target
        .filter(|t| !reserved(t))
        .ok_or("missing final MATCH group")?;
    let mut leaves: HashMap<&str, &Map> = HashMap::with_capacity(doc.proxies.len());
    for proxy in &doc.proxies {
        let name = proxy.get("name").and_then(Value::as_str).unwrap_or_default();
        if name.is_empty() || reserved(name) || leaves.insert(name, proxy).is_some() {
            return Err("ambiguous leaf name");
        }
    }
    let mut groups: HashMap<&str, &Map> = HashMap::with_capacity(doc.groups.len());
    for group in &doc.groups {
        let name = group.get("name").and_then(Value::as_str).unwrap_or_default();
        if name.is_empty()
            || reserved(name)
            || leaves.contains_key(name)
            || groups.insert(name, group).is_some()
        {
            return Err("ambiguous group name");
        }
    }
    let main = groups
        .get(target)
        .filter(|g| g.get("type").and_then(Value::as_str) == Some("url-test"))
        .ok_or("unproved main group")?;
    for (key, value) in main.iter() {
        match key.as_str() {
            "name" | "type" | "proxies" => {}
            "url" if !value.is_string() => return Err("invalid health URL"),
            "url" => {}
            "interval" | "tolerance" if !bounded_int(value) => return Err("invalid health option"),
            "once-check" if !bounded_int(value) => return Err("invalid once-check"),
            "interval" | "tolerance" | "once-check" => {}
            "lazy" | "disable-udp" if !value.is_boolean() => return Err("invalid group boolean"),
            "lazy" | "disable-udp" => {}
            _ => return Err("unproved main group option"),
        }
    }
    let members = main
        .get("proxies")
        .and_then(Value::as_array)
        .filter(|m| !m.is_empty())
        .ok_or("empty main group")?;
    let mut seen = HashSet::with_capacity(members.len());
    let mut selected = Vec::with_capacity(members.len());
    for member in members {
        let name = member.as_str().unwrap_or_default();
        let leaf = leaves.get(name).filter(|_| {
            !name.is_empty() && seen.insert(name) && !reserved(name) && !groups.contains_key(name)
        });
        selected.push((*leaf.ok_or("invalid exact main-group leaf")?).clone());
    }
    Ok(selected)
}

/// A Go `int` in `0..=86400`: not a float, a bool or a `uint64` past `int`.
fn bounded_int(value: &Value) -> bool {
    value
        .as_number()
        .filter(|n| !n.is_f64())
        .and_then(Number::as_i64)
        .is_some_and(|n| (0..=86400).contains(&n))
}

fn reserved(name: &str) -> bool {
    matches!(
        name.trim().to_uppercase().as_str(),
        "DIRECT" | "REJECT" | "REJECT-DROP" | "PASS" | "COMPATIBLE" | "GLOBAL"
    )
}

/// Go `blackstoneValidateYAML`: every key of this mapping first, then each child in order.
fn validate(node: &Node, depth: usize) -> Result<(), SelectionError> {
    if depth > MAX_DEPTH || node.anchored || node.kind == NodeKind::Alias {
        return Err("unproved YAML indirection");
    }
    match &node.kind {
        NodeKind::Map(pairs) => {
            let mut keys = HashSet::with_capacity(pairs.len());
            for (key, _) in pairs {
                let NodeKind::Scalar { value, tag, .. } = &key.kind else {
                    return Err("duplicate or invalid selection key");
                };
                if tag != "!!str" || value == "<<" || !keys.insert(value.as_str()) {
                    return Err("duplicate or invalid selection key");
                }
            }
            for (key, value) in pairs {
                validate(key, depth + 1)?;
                validate(value, depth + 1)?;
            }
        }
        NodeKind::Seq(items) => {
            for item in items {
                validate(item, depth + 1)?;
            }
        }
        NodeKind::Scalar { .. } | NodeKind::Alias => {}
    }
    Ok(())
}

fn is_null(node: &Node) -> bool {
    matches!(&node.kind, NodeKind::Scalar { resolved: Some(Scalar::Null), .. })
}

/// go-yaml decoding a scalar into a Go `string` field: its text, whatever it resolves to.
/// `None` is a decode error; `Some(None)` leaves the field unset.
fn decode_string(node: &Node) -> Option<Option<String>> {
    match &node.kind {
        NodeKind::Scalar { resolved: Some(Scalar::Null), .. } => Some(None),
        NodeKind::Scalar { value, resolved: Some(_), .. } => Some(Some(value.clone())),
        _ => None,
    }
}

/// go-yaml decoding into `[]map[string]any`: a null item is a nil map, kept.
fn decode_maps(node: &Node) -> Option<Vec<Map>> {
    if is_null(node) {
        return Some(Vec::new());
    }
    let NodeKind::Seq(items) = &node.kind else {
        return None;
    };
    items
        .iter()
        .map(|item| {
            if is_null(item) {
                return Some(Map::new());
            }
            match to_value(item)? {
                Value::Object(map) => Some(map),
                _ => None,
            }
        })
        .collect()
}

/// go-yaml decoding the document into Go's `blackstoneSelectionDocument`.
fn decode_document(root: Option<&Node>) -> Option<Document> {
    let mut doc = Document::default();
    let Some(root) = root.filter(|r| !is_null(r)) else {
        return Some(doc);
    };
    let NodeKind::Map(pairs) = &root.kind else {
        return None;
    };
    for (key, value) in pairs {
        let NodeKind::Scalar { value: name, .. } = &key.kind else {
            return None;
        };
        match name.as_str() {
            "mode" => {
                if let Some(mode) = decode_string(value)? {
                    doc.mode = mode;
                }
            }
            "rules" if is_null(value) => doc.rules.clear(),
            "rules" => {
                let NodeKind::Seq(items) = &value.kind else {
                    return None;
                };
                let mut rules = Vec::with_capacity(items.len());
                for item in items {
                    // A null item is skipped, as go-yaml does for a `[]string`.
                    if let Some(rule) = decode_string(item)? {
                        rules.push(rule);
                    }
                }
                doc.rules = rules;
            }
            "proxies" => doc.proxies = decode_maps(value)?,
            "proxy-groups" => doc.groups = decode_maps(value)?,
            _ => {}
        }
    }
    Some(doc)
}

fn marker(key: &str, text: &str) -> Value {
    let mut map = Map::new();
    map.insert(key.into(), Value::String(text.into()));
    Value::Object(map)
}

/// go-yaml decoding into `any`.
fn to_value(node: &Node) -> Option<Value> {
    Some(match &node.kind {
        NodeKind::Scalar { value, resolved, .. } => match resolved.as_ref()? {
            Scalar::Null => Value::Null,
            Scalar::Bool(b) => Value::Bool(*b),
            Scalar::Int(n) => Value::Number((*n).into()),
            Scalar::Uint(n) => Value::Number((*n).into()),
            Scalar::Float(f) => Number::from_f64(*f).map_or_else(|| marker(NON_FINITE, value), Value::Number),
            Scalar::Str(s) => Value::String(s.clone()),
            Scalar::Timestamp(_) => marker(TIMESTAMP, value),
        },
        NodeKind::Seq(items) => Value::Array(items.iter().map(to_value).collect::<Option<_>>()?),
        NodeKind::Map(pairs) => {
            let mut map = Map::new();
            for (key, value) in pairs {
                let NodeKind::Scalar { value: name, .. } = &key.kind else {
                    return None;
                };
                map.insert(name.clone(), to_value(value)?);
            }
            Value::Object(map)
        }
        NodeKind::Alias => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Go `blackstoneDecodeSelection` over 109 synthetic documents
    /// (testdata/yf/blackstone_selection.json, from a deleted `yf_golden_selection_test.go`).
    const GOLDEN: &str = include_str!("../../testdata/yf/blackstone_selection.json");

    #[test]
    fn every_document_decodes_as_go() {
        let cases: Vec<Value> = serde_json::from_str(GOLDEN).unwrap();
        assert_eq!(cases.len(), 109);
        let mut failures = Vec::new();
        for case in &cases {
            let name = case["name"].as_str().unwrap();
            let got = decode_selection(case["yaml"].as_str().unwrap().as_bytes());
            let want_ok = case["ok"].as_bool().unwrap();
            let matches = match &got {
                Ok(leaves) => {
                    let names: Vec<&str> = leaves
                        .iter()
                        .map(|l| l["name"].as_str().unwrap())
                        .collect();
                    let want: Vec<&str> = case["selected"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .map(|v| v.as_str().unwrap())
                        .collect();
                    want_ok && names == want
                }
                Err(err) => !want_ok && *err == case["err"].as_str().unwrap(),
            };
            if !matches {
                failures.push(format!("{name}: got {got:?}, want ok={want_ok} err={}", case["err"]));
            }
        }
        assert!(failures.is_empty(), "{}", failures.join("\n"));
    }

    #[test]
    fn selected_leaves_keep_every_field() {
        let leaves = decode_selection(
            b"mode: rule\nrules: [\"MATCH,P\"]\nproxies:\n - {name: a, type: ss, port: 0x10, cipher: x}\nproxy-groups:\n - {name: P, type: url-test, proxies: [a]}\n",
        )
        .unwrap();
        assert_eq!(leaves.len(), 1);
        assert_eq!(leaves[0]["port"], 16);
        assert_eq!(leaves[0]["cipher"], "x");
    }
}
