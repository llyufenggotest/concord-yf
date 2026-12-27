use std::pin::Pin;
use std::sync::Mutex;

use concord_common::sync::lock;
use concord_common::{OutboundKind, Underlay};
use concord_tls::TrustStore;
use serde_json::json;

use super::*;
use crate::blackstone::vless::parse_vless;

const VLESS_REFUSED: &str = "blackstone vless stage=node-capability class=failure";
const VLESS_FIELDS: &str = "blackstone control stage=node-capability last=none \
                            cause=unclassified http=0 business=unknown message=redacted";

fn ctx() -> BuildCtx {
    BuildCtx::new(TrustStore::new(b"", Vec::new()), crate::testing::test_tasks())
}

fn vless_cfg(extra: Value) -> RealConfig {
    let mut leaf = json!({
        "name": "JP 01", "type": "vless", "server": "v.example", "port": 443,
        "uuid": "01234567-89ab-cdef-0123-456789abcdef", "e": true, "h": "abcd",
    });
    if let (Some(map), Value::Object(more)) = (leaf.as_object_mut(), extra) {
        map.extend(more);
    }
    parse_vless(leaf.as_object().unwrap()).unwrap()
}

fn ss_cfg(name: &str, server: &str) -> RealConfig {
    RealConfig {
        name: name.into(),
        kind: "ss".into(),
        server: server.into(),
        port: "8388".into(),
        password: "AAECAwQFBgcICQoLDA0ODw==".into(),
        cipher: "2022-blake3-aes-128-gcm".into(),
        udp: true,
        udp_over_tcp: true,
        udp_over_tcp_version: 2,
        ..RealConfig::default()
    }
}

fn xhttp_cfg(password: &str) -> RealConfig {
    RealConfig {
        name: "SG".into(),
        kind: "xhttp".into(),
        server: "x.example".into(),
        port: "443".into(),
        password: password.into(),
        cipher: "aes-128-ctr".into(),
        udp_fake: "abcd".into(),
        udp: true,
        ..RealConfig::default()
    }
}

fn common(dialer_proxy: &str) -> CommonOpts {
    CommonOpts { dialer_proxy: dialer_proxy.into(), ..CommonOpts::default() }
}

fn parent<'a>(common: &'a CommonOpts, device: bool) -> Parent<'a> {
    Parent { name: "node", common, device }
}

type DialFuture = Pin<Box<dyn Future<Output = io::Result<BoxStream>> + Send>>;

/// Connects at once to every server and logs it.
fn dialer(log: Arc<Mutex<Vec<Address>>>) -> impl Fn(Address) -> DialFuture {
    move |addr: Address| {
        lock(&log).push(addr);
        Box::pin(async {
            let (near, _far) = tokio::io::duplex(64);
            Ok(Box::new(near) as BoxStream)
        })
    }
}

#[test]
fn basic_carries_only_set_parent_fields() {
    assert!(basic(&CommonOpts::default()).is_empty());
    let full = CommonOpts {
        tfo: true,
        mptcp: true,
        interface_name: "eth0".into(),
        routing_mark: 7,
        ip_version: IpVersionPref::V6Prefer,
        dialer_proxy: "hop".into(),
        udp: true,
    };
    assert_eq!(
        Value::Object(basic(&full)),
        json!({
            "tfo": true, "mptcp": true, "interface-name": "eth0", "routing-mark": 7,
            "ip-version": "ipv6-prefer", "dialer-proxy": "hop",
        })
    );
}

#[tokio::test]
async fn vless_delegate_takes_the_parent_dialer_never_the_leaf_one() {
    let ctx = ctx();
    let leaf = vless_cfg(json!({"dialer-proxy": "evil", "interface-name": "tun9", "udp": true}));
    let none = common("");
    let own = vless(&leaf, &parent(&none, true), &ctx).unwrap();
    assert_eq!(own.underlay(), Underlay::Own);
    assert_eq!(&*own.info().name, "node_vless");
    assert_eq!(own.info().kind, OutboundKind::Vless);
    assert_eq!(&*own.info().addr, "v.example:443");
    assert!(own.info().udp);
    let hop = common("hop");
    let via = vless(&leaf, &parent(&hop, true), &ctx).unwrap();
    assert_eq!(via.underlay(), Underlay::Dialer);
}

#[tokio::test]
async fn vless_refusals_use_go_closed_texts() {
    let ctx = ctx();
    let none = common("");
    let mut bare = vless_cfg(json!({}));
    bare.vless = None;
    let err = vless(&bare, &parent(&none, false), &ctx).err().unwrap();
    assert_eq!(err.to_string(), VLESS_FIELDS);
    let mut odd = vless_cfg(json!({}));
    if let Some(option) = odd.vless.as_mut() {
        option.insert("network".into(), json!("quic"));
    }
    let err = vless(&odd, &parent(&none, false), &ctx).err().unwrap();
    assert_eq!(err.to_string(), VLESS_REFUSED);
}

#[tokio::test]
async fn device_ss_keeps_udp_and_legacy_ss_drops_it() {
    let ctx = ctx();
    let none = common("");
    let leaf = ss_cfg("JP", "s.example");
    let device = route(&leaf, &parent(&none, true), &ctx).unwrap();
    let Route::Ss(device) = device else { panic!("device ss route") };
    assert_eq!(&*device.info().name, "node_ss");
    assert_eq!(device.info().kind, OutboundKind::Shadowsocks);
    assert_eq!(&*device.info().addr, "s.example:8388");
    assert!(device.info().udp);
    let legacy = route(&leaf, &parent(&none, false), &ctx).unwrap();
    let Route::Ss(legacy) = legacy else { panic!("legacy ss route") };
    assert_eq!(&*legacy.info().name, "node_ss");
    assert!(!legacy.info().udp);
    let hop = common("hop");
    let Route::Ss(via) = route(&leaf, &parent(&hop, true), &ctx).unwrap() else { panic!("ss") };
    assert_eq!(via.underlay(), Underlay::Dialer);
    let Route::Ss(via) = route(&leaf, &parent(&hop, false), &ctx).unwrap() else { panic!("ss") };
    assert_eq!(via.underlay(), Underlay::Dialer);
}

#[tokio::test]
async fn a_bad_transport_key_fails_the_dial_not_the_generation() {
    let ctx = ctx();
    let none = common("");
    let good = Generation { best: xhttp_cfg("synthetic:0a0b0c"), route: route(&xhttp_cfg("synthetic:0a0b0c"), &parent(&none, false), &ctx).unwrap() };
    assert!(good.delegate().is_none());
    assert!(good.client().unwrap().is_ok());
    let bad = Generation { best: xhttp_cfg("nohex"), route: route(&xhttp_cfg("nohex"), &parent(&none, false), &ctx).unwrap() };
    let err = bad.client().unwrap().err().unwrap();
    assert_eq!(err.to_string(), "blackstone: password requires auth hex");
    // Each dial gets the failure again.
    assert!(bad.client().unwrap().is_err());
}

#[tokio::test]
async fn a_bad_kept_vless_leaf_fails_before_any_dial() {
    let ctx = ctx();
    let none = common("");
    let log = Arc::new(Mutex::new(Vec::new()));
    let mut bad = vless_cfg(json!({}));
    if let Some(option) = bad.vless.as_mut() {
        option.insert("flow".into(), json!("xtls-rprx-direct"));
    }
    let all = vec![ss_cfg("JP", "a.example"), bad];
    let err = prepare(all, &parent(&none, true), &ctx, &dialer(log.clone())).await.err().unwrap();
    assert_eq!(err.to_string(), VLESS_REFUSED);
    assert!(lock(&log).is_empty());
}

#[tokio::test]
async fn a_filtered_out_bad_vless_leaf_is_not_proven() {
    let ctx = ctx();
    let none = common("");
    let log = Arc::new(Mutex::new(Vec::new()));
    let mut bad = vless_cfg(json!({}));
    bad.name = "US 09".into();
    bad.vless = None;
    let all = vec![ss_cfg("JP 01", "a.example"), bad, ss_cfg("JP 02", "b.example")];
    let generation = Parent { name: "JP", common: &none, device: false };
    let got = prepare(all, &generation, &ctx, &dialer(log.clone())).await.unwrap();
    assert!(got.best.name.starts_with("JP"));
    assert!(matches!(got.route, Route::Ss(_)));
    // Only kept leaves are raced; an instant connect may end the race before the second dial.
    let dialed = lock(&log).clone();
    assert!(!dialed.is_empty());
    assert!(dialed.iter().all(|a| matches!(a.domain(), Some("a.example" | "b.example"))), "{dialed:?}");
}

#[tokio::test]
async fn a_single_leaf_gets_its_route_without_a_dial() {
    let ctx = ctx();
    let none = common("");
    let log = Arc::new(Mutex::new(Vec::new()));
    let got = prepare(vec![vless_cfg(json!({}))], &parent(&none, false), &ctx, &dialer(log.clone()))
        .await
        .unwrap();
    assert_eq!(got.best.kind, "vless");
    assert!(matches!(got.route, Route::Vless(_)));
    let got = prepare(vec![xhttp_cfg("synthetic:0a0b0c")], &parent(&none, false), &ctx, &dialer(log.clone()))
        .await
        .unwrap();
    assert!(got.client().unwrap().is_ok());
    assert!(lock(&log).is_empty());
}
