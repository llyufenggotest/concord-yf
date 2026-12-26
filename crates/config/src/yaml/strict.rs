//! A go-yaml v3 `yaml.Node` view for FlClashYF exact decoders (Go Blackstone selection).
//!
//! Unlike [`super::parse_document`], nothing is merged, aliased or folded: anchors, aliases, tags
//! and key spellings stay visible so the caller can refuse them the way the Go fork does. Plain
//! scalars resolve with go-yaml's `resolve` (base-0 integers, `_` separators, YAML-style floats,
//! timestamps); explicit core tags that do not match fail, as go-yaml's decoder does.
//! Not covered: `!!binary` payloads (kept as text).

use granit_parser::{Event, Options, Parser, ScalarStyle, Tag};

/// A resolved scalar as go-yaml hands it to an `interface{}`.
#[derive(Clone, Debug, PartialEq)]
pub enum Scalar {
    Null,
    Bool(bool),
    /// Go `int`.
    Int(i64),
    /// Go `uint64`, past `int`.
    Uint(u64),
    Float(f64),
    Str(String),
    /// Go `time.Time`; kept as written.
    Timestamp(String),
}

#[derive(Clone, Debug, PartialEq)]
pub enum NodeKind {
    /// `tag` is go-yaml's `Node.Tag` (`!!str`, `!!int`, ...); `resolved` is `None` when an
    /// explicit tag does not fit the text, which go-yaml's decoder rejects.
    Scalar {
        value: String,
        tag: String,
        resolved: Option<Scalar>,
    },
    Seq(Vec<Node>),
    Map(Vec<(Node, Node)>),
    Alias,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Node {
    pub kind: NodeKind,
    pub anchored: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StrictError {
    /// The first document does not parse, or there is none.
    Invalid,
    /// Anything but the end of the stream follows the first document.
    Multiple,
}

enum Frame {
    Seq(Vec<Node>, bool),
    Map(Vec<(Node, Node)>, Option<Node>, bool),
}

fn push(stack: &mut [Frame], root: &mut Option<Node>, node: Node) {
    match stack.last_mut() {
        None => *root = Some(node),
        Some(Frame::Seq(items, _)) => items.push(node),
        Some(Frame::Map(pairs, key, _)) => match key.take() {
            None => *key = Some(node),
            Some(k) => pairs.push((k, node)),
        },
    }
}

/// The single document of `text`, as go-yaml's `Decoder` sees it.
pub fn parse_single(text: &str) -> Result<Option<Node>, StrictError> {
    let mut options = Options::default();
    options.emit_comments = false;
    let mut stack: Vec<Frame> = Vec::new();
    let mut root = None;
    let mut done = false;
    for event in Parser::new_from_str_with_options(text, options) {
        let Ok((event, _)) = event else {
            return Err(if done {
                StrictError::Multiple
            } else {
                StrictError::Invalid
            });
        };
        if done {
            match event {
                Event::StreamEnd => break,
                Event::DocumentStart(..) => return Err(StrictError::Multiple),
                _ => continue,
            }
        }
        match event {
            Event::DocumentEnd => done = true,
            Event::Scalar(value, style, anchor, tag) => {
                let kind = scalar(&value, style, tag.as_deref());
                push(&mut stack, &mut root, Node { kind, anchored: anchor != 0 });
            }
            Event::SequenceStart(_, anchor, _) => stack.push(Frame::Seq(Vec::new(), anchor != 0)),
            Event::MappingStart(_, anchor, _) => {
                stack.push(Frame::Map(Vec::new(), None, anchor != 0));
            }
            Event::SequenceEnd | Event::MappingEnd => {
                let node = match stack.pop() {
                    Some(Frame::Seq(items, anchored)) => Node { kind: NodeKind::Seq(items), anchored },
                    Some(Frame::Map(pairs, _, anchored)) => Node { kind: NodeKind::Map(pairs), anchored },
                    None => return Err(StrictError::Invalid),
                };
                push(&mut stack, &mut root, node);
            }
            Event::Alias(_) => push(
                &mut stack,
                &mut root,
                Node { kind: NodeKind::Alias, anchored: false },
            ),
            _ => {}
        }
    }
    if !done {
        return Err(StrictError::Invalid);
    }
    Ok(root)
}

fn short_tag(tag: &Tag) -> String {
    if let Some(core) = tag.suffix_in_namespace("tag:yaml.org,2002:") {
        return format!("!!{core}");
    }
    let (handle, suffix) = tag.parts();
    format!("{handle}{suffix}")
}

fn scalar(value: &str, style: ScalarStyle, tag: Option<&Tag>) -> NodeKind {
    // go-yaml treats the non-specific `!` as no tag.
    let explicit = tag.map(short_tag).filter(|t| t != "!");
    let (tag, resolved) = match explicit {
        Some(t) if t == "!!str" => (t, Some(Scalar::Str(value.to_string()))),
        Some(t) => {
            let resolved = resolve_tagged(&t, value);
            (t, resolved)
        }
        None if style != ScalarStyle::Plain => ("!!str".to_string(), Some(Scalar::Str(value.to_string()))),
        None if value == "<<" => ("!!merge".to_string(), Some(Scalar::Str(value.to_string()))),
        None => {
            let resolved = resolve_plain(value);
            (tag_of(&resolved).to_string(), Some(resolved))
        }
    };
    NodeKind::Scalar {
        value: value.to_string(),
        tag,
        resolved,
    }
}

fn tag_of(scalar: &Scalar) -> &'static str {
    match scalar {
        Scalar::Null => "!!null",
        Scalar::Bool(_) => "!!bool",
        Scalar::Int(_) | Scalar::Uint(_) => "!!int",
        Scalar::Float(_) => "!!float",
        Scalar::Str(_) => "!!str",
        Scalar::Timestamp(_) => "!!timestamp",
    }
}

fn resolve_tagged(tag: &str, value: &str) -> Option<Scalar> {
    if !matches!(tag, "!!bool" | "!!int" | "!!float" | "!!null" | "!!timestamp") {
        return Some(Scalar::Str(value.to_string()));
    }
    let resolved = resolve_plain(value);
    match (tag, &resolved) {
        ("!!float", Scalar::Int(n)) => Some(Scalar::Float(*n as f64)),
        _ if tag_of(&resolved) == tag => Some(resolved),
        _ => None,
    }
}

/// go-yaml `resolve("", value)`.
pub fn resolve_plain(value: &str) -> Scalar {
    match value {
        "true" | "True" | "TRUE" => return Scalar::Bool(true),
        "false" | "False" | "FALSE" => return Scalar::Bool(false),
        "" | "~" | "null" | "Null" | "NULL" => return Scalar::Null,
        ".nan" | ".NaN" | ".NAN" => return Scalar::Float(f64::NAN),
        ".inf" | ".Inf" | ".INF" | "+.inf" | "+.Inf" | "+.INF" => return Scalar::Float(f64::INFINITY),
        "-.inf" | "-.Inf" | "-.INF" => return Scalar::Float(f64::NEG_INFINITY),
        _ => {}
    }
    match value.bytes().next() {
        Some(b'.') if is_yaml_float(value) => value.parse().map_or_else(|_| Scalar::Str(value.to_string()), Scalar::Float),
        Some(b'0'..=b'9' | b'+' | b'-') => resolve_number(value),
        _ => Scalar::Str(value.to_string()),
    }
}

fn resolve_number(value: &str) -> Scalar {
    if is_timestamp(value).is_some() {
        return Scalar::Timestamp(value.to_string());
    }
    let plain = value.replace('_', "");
    if let Some((negative, magnitude)) = parse_int_base0(&plain) {
        let signed = if negative {
            0i128.checked_sub_unsigned(magnitude)
        } else {
            i128::try_from(magnitude).ok()
        };
        if let Some(n) = signed.and_then(|n| i64::try_from(n).ok()) {
            return Scalar::Int(n);
        }
        let unsigned = !plain.starts_with(['+', '-']);
        if let Some(n) = unsigned.then(|| u64::try_from(magnitude).ok()).flatten() {
            return Scalar::Uint(n);
        }
    }
    if is_yaml_float(&plain)
        && let Ok(f) = plain.parse::<f64>()
    {
        return Scalar::Float(f);
    }
    Scalar::Str(value.to_string())
}

/// Go `strconv.ParseInt(s, 0, ..)` digits: sign, then `0x`/`0o`/`0b`, a leading-`0` octal, or decimal.
fn parse_int_base0(text: &str) -> Option<(bool, u128)> {
    let (negative, body) = match text.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, text.strip_prefix('+').unwrap_or(text)),
    };
    let prefixed = |p: &[&str]| p.iter().find_map(|p| body.strip_prefix(p));
    let (radix, digits) = if let Some(d) = prefixed(&["0x", "0X"]) {
        (16, d)
    } else if let Some(d) = prefixed(&["0o", "0O"]) {
        (8, d)
    } else if let Some(d) = prefixed(&["0b", "0B"]) {
        (2, d)
    } else if body.len() > 1 && body.starts_with('0') {
        (8, body.get(1..)?)
    } else {
        (10, body)
    };
    if digits.is_empty() || !digits.chars().all(|c| c.is_digit(radix)) {
        return None;
    }
    Some((negative, u128::from_str_radix(digits, radix).ok()?))
}

/// go-yaml `yamlStyleFloat`: `^[-+]?(\.[0-9]+|[0-9]+(\.[0-9]*)?)([eE][-+]?[0-9]+)?$`.
fn is_yaml_float(text: &str) -> bool {
    let digits = |s: &str| s.bytes().take_while(u8::is_ascii_digit).count();
    let s = text.strip_prefix(['+', '-']).unwrap_or(text);
    let rest = if let Some(frac) = s.strip_prefix('.') {
        let n = digits(frac);
        if n == 0 {
            return false;
        }
        frac.get(n..).unwrap_or_default()
    } else {
        let n = digits(s);
        if n == 0 {
            return false;
        }
        let after = s.get(n..).unwrap_or_default();
        match after.strip_prefix('.') {
            Some(frac) => frac.get(digits(frac)..).unwrap_or_default(),
            None => after,
        }
    };
    if rest.is_empty() {
        return true;
    }
    let Some(exp) = rest.strip_prefix(['e', 'E']) else {
        return false;
    };
    let exp = exp.strip_prefix(['+', '-']).unwrap_or(exp);
    !exp.is_empty() && digits(exp) == exp.len()
}

fn num(text: &str, max: usize) -> Option<(u32, &str)> {
    let n = text.bytes().take(max).take_while(u8::is_ascii_digit).count();
    if n == 0 {
        return None;
    }
    Some((text.get(..n)?.parse().ok()?, text.get(n..)?))
}

/// go-yaml's timestamp layouts: `2006-1-2`, `2006-1-2 15:4:5.9`, `2006-1-2T15:4:5.9Z07:00`.
fn is_timestamp(text: &str) -> Option<()> {
    let (year, rest) = num(text, 4)?;
    if text.len() - rest.len() != 4 {
        return None;
    }
    let (month, rest) = num(rest.strip_prefix('-')?, 2)?;
    let (day, rest) = num(rest.strip_prefix('-')?, 2)?;
    let leap = year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400));
    let days = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => return None,
    };
    if day == 0 || day > days {
        return None;
    }
    if rest.is_empty() {
        return Some(());
    }
    let (zoned, rest) = match rest.strip_prefix(['T', 't']) {
        Some(r) => (true, r),
        None => (false, rest.strip_prefix(' ')?),
    };
    let (hour, rest) = num(rest, 2)?;
    let (minute, rest) = num(rest.strip_prefix(':')?, 2)?;
    let (second, mut rest) = num(rest.strip_prefix(':')?, 2)?;
    if hour > 23 || minute > 59 || second > 59 {
        return None;
    }
    if let Some(frac) = rest.strip_prefix('.') {
        let n = frac.bytes().take_while(u8::is_ascii_digit).count();
        if n == 0 {
            return None;
        }
        rest = frac.get(n..)?;
    }
    if !zoned {
        return rest.is_empty().then_some(());
    }
    if rest == "Z" {
        return Some(());
    }
    let zone = rest.strip_prefix(['+', '-'])?;
    let (zh, zone) = num(zone, 2)?;
    let (zm, zone) = num(zone.strip_prefix(':')?, 2)?;
    (zone.is_empty() && zh <= 23 && zm <= 59).then_some(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_scalars_resolve_as_go_yaml() {
        assert_eq!(resolve_plain("0x10"), Scalar::Int(16));
        assert_eq!(resolve_plain("0o17"), Scalar::Int(15));
        assert_eq!(resolve_plain("0777"), Scalar::Int(511));
        assert_eq!(resolve_plain("08"), Scalar::Float(8.0));
        assert_eq!(resolve_plain("1_000"), Scalar::Int(1000));
        assert_eq!(resolve_plain("+5"), Scalar::Int(5));
        assert_eq!(resolve_plain("1e3"), Scalar::Float(1000.0));
        assert_eq!(resolve_plain(".5"), Scalar::Float(0.5));
        assert_eq!(resolve_plain("18446744073709551615"), Scalar::Uint(u64::MAX));
        assert_eq!(resolve_plain("yes"), Scalar::Str("yes".into()));
        assert_eq!(resolve_plain("2001-02-03"), Scalar::Timestamp("2001-02-03".into()));
        assert_eq!(resolve_plain("2001-02-30"), Scalar::Str("2001-02-30".into()));
        assert_eq!(resolve_plain("2001-2-3T4:5:6.7Z"), Scalar::Timestamp("2001-2-3T4:5:6.7Z".into()));
        assert_eq!(resolve_plain("1.2.3"), Scalar::Str("1.2.3".into()));
    }

    #[test]
    fn documents_and_indirection_stay_visible() {
        assert_eq!(parse_single(""), Err(StrictError::Invalid));
        assert_eq!(parse_single("a: 1\n---\nb: 2\n"), Err(StrictError::Multiple));
        let root = parse_single("a: &x 1\nb: *x\n").unwrap().unwrap();
        let NodeKind::Map(pairs) = root.kind else { panic!() };
        assert!(pairs[0].1.anchored);
        assert_eq!(pairs[1].1.kind, NodeKind::Alias);
    }
}
