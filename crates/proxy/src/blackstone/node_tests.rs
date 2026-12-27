#![allow(
    clippy::disallowed_methods,
    reason = "the tests stand up loopback servers directly"
)]

use std::sync::atomic::{AtomicUsize, Ordering};

use concord_common::PacketSessionExt as _;
use concord_config::proxy::ProxyKind;
use concord_config::{Capabilities, ProxyParse, parse_proxy};
use concord_tls::TrustStore;
use serde_json::{Value, json};
use tokio::io::AsyncReadExt as _;
use tokio::net::{TcpListener, UdpSocket};
use tokio::time::Instant;

use super::*;
use crate::blackstone::delegate::route;
use crate::blackstone::vless::parse_vless;
use crate::testing::{test_env, test_tasks};

const AUTH: [u8; 3] = [0x0a, 0x0b, 0x0c];
/// random[128] || token[16] || auth[3] || 16 || iv[16]
const HEAD: usize = 128 + 16 + AUTH.len() + 1 + 16;

fn ctx() -> BuildCtx {
    BuildCtx::new(TrustStore::new(b"", Vec::new()), test_tasks())
}

fn def() -> (ProxyDef, BlackstoneOpts) {
    def_with(json!({}))
}

/// The base node with `extra`'s keys over it.
fn def_with(extra: Value) -> (ProxyDef, BlackstoneOpts) {
    let mut node = json!({
        "name": "JP 01", "type": "xhttp", "server": "192.0.2.1", "port": 443,
        "password": "p", "node-id": "7",
    });
    if let (Value::Object(node), Value::Object(extra)) = (&mut node, extra) {
        node.extend(extra);
    }
    let Ok(ProxyParse::Ok(def)) = parse_proxy(node.as_object().unwrap(), &Capabilities::full()) else {
        panic!("the node does not parse");
    };
    let ProxyKind::Blackstone(opts) = &def.kind else {
        panic!("not an xhttp node");
    };
    let opts = (**opts).clone();
    (*def, opts)
}

fn transport_cfg(port: u16, password: &str) -> RealConfig {
    RealConfig {
        name: "SG".into(),
        kind: "xhttp".into(),
        server: "127.0.0.1".into(),
        port: port.to_string(),
        password: password.into(),
        cipher: "aes-128-ctr".into(),
        udp: true,
        ..RealConfig::default()
    }
}

fn generation(best: RealConfig, ctx: &BuildCtx) -> Generation {
    let common = CommonOpts::default();
    let parent = Parent { name: "JP 01", common: &common, device: false };
    let route = route(&best, &parent, ctx).unwrap();
    Generation { best, route }
}

type Make = Arc<dyn Fn(&BuildCtx) -> Generation + Send + Sync>;

/// A node whose fetch counts itself, waits `delay`, then yields `make`'s generation.
fn node(make: Make, calls: Arc<AtomicUsize>, delay: Duration) -> Blackstone {
    let (def, opts) = def();
    assemble(&def, &opts, &ctx(), move |shared: Arc<Shared>| {
        move || -> InitFuture<Generation> {
            calls.fetch_add(1, Ordering::SeqCst);
            let generation = make(&shared.ctx);
            Box::pin(async move {
                tokio::time::sleep(delay).await;
                Ok(generation)
            })
        }
    })
}

#[tokio::test]
async fn building_dials_nothing_and_shows_the_configured_node() {
    let (def, opts) = def();
    let out = build(&def, &opts, &ctx()).unwrap();
    assert_eq!(out.info().kind.wire_name(), "Blackstone");
    assert_eq!(&*out.info().addr, "192.0.2.1:443");
    assert!(out.info().udp, "Go NewXHttp sets UDP: true");
}

#[tokio::test]
async fn transport_shares_one_fetch_and_sends_the_head_before_any_data() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let calls = Arc::new(AtomicUsize::new(0));
    let make: Make = Arc::new(move |ctx| generation(transport_cfg(port, "synthetic:0a0b0c"), ctx));
    let node = node(make, calls.clone(), Duration::from_millis(50));
    let env = test_env();
    let cx = DialCx::new(&env, Initiator::Rule, None);
    let dst = Address::Domain("example.com".into(), 80);
    // SOCKS domain: 03 || len || "example.com" || port
    let want = HEAD + 1 + 1 + 11 + 2;
    let accept = async {
        let mut heads = Vec::new();
        for _ in 0..2 {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut head = vec![0u8; want];
            sock.read_exact(&mut head).await.unwrap();
            heads.push((sock, head));
        }
        heads
    };
    let (a, b, heads) = tokio::join!(node.connect(&cx, &dst), node.connect(&cx, &dst), accept);
    assert!(a.is_ok() && b.is_ok());
    assert_eq!(calls.load(Ordering::SeqCst), 1, "concurrent dials share one fetch");
    for (_, head) in &heads {
        assert_eq!(head.get(144..147), Some(&AUTH[..]));
        assert_eq!(head.get(147), Some(&16));
    }
}

#[tokio::test]
async fn a_bad_transport_key_fails_every_dial_without_refetching() {
    let calls = Arc::new(AtomicUsize::new(0));
    let make: Make = Arc::new(|ctx| generation(transport_cfg(1, "nohex"), ctx));
    let node = node(make, calls.clone(), Duration::ZERO);
    let env = test_env();
    let cx = DialCx::new(&env, Initiator::Rule, None);
    let dst = Address::Domain("example.com".into(), 80);
    let first = node.connect(&cx, &dst).await.err().unwrap().to_string();
    let second = node.connect(&cx, &dst).await.err().unwrap().to_string();
    assert_eq!(first, second);
    assert!(first.starts_with("blackstone:"), "{first}");
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn a_leaf_without_udp_refuses_associate() {
    let calls = Arc::new(AtomicUsize::new(0));
    let make: Make = Arc::new(|ctx| generation(RealConfig { udp: false, ..transport_cfg(1, "synthetic:0a0b0c") }, ctx));
    let node = node(make, calls, Duration::ZERO);
    let env = test_env();
    let cx = DialCx::new(&env, Initiator::Rule, None);
    let hint = Address::Socket("1.1.1.1:53".parse().unwrap());
    let err = node.associate(&cx, &hint).await.err().unwrap();
    assert!(matches!(CoreError::of(&err), Some(CoreError::UdpUnsupported(_))), "{err}");
}

#[tokio::test]
async fn uot_opens_the_blackstone_stream_to_the_uot_destination() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let calls = Arc::new(AtomicUsize::new(0));
    let make: Make = Arc::new(move |ctx| {
        let best = RealConfig { udp_over_tcp: true, udp_over_tcp_version: 2, ..transport_cfg(port, "synthetic:0a0b0c") };
        generation(best, ctx)
    });
    let node = node(make, calls, Duration::ZERO);
    let env = test_env();
    let cx = DialCx::new(&env, Initiator::Rule, None);
    let hint = Address::Socket("1.1.1.1:53".parse().unwrap());
    // SOCKS domain sp.v2.udp-over-tcp.arpa:0
    let want = HEAD + 1 + 1 + 23 + 2;
    let accept = async {
        let (mut sock, _) = listener.accept().await.unwrap();
        let mut head = vec![0u8; want];
        sock.read_exact(&mut head).await.unwrap();
        (sock, head)
    };
    let (session, (mut sock, head)) = tokio::join!(node.associate(&cx, &hint), accept);
    let session = session.unwrap();
    assert_eq!(head.get(144..147), Some(&AUTH[..]));
    session.send(&mut PacketBuf::from_slice(b"q"), &hint).await.unwrap();
    let mut more = [0u8; 1];
    tokio::time::timeout(Duration::from_secs(5), sock.read_exact(&mut more)).await.unwrap().unwrap();
}

#[tokio::test]
async fn plain_udp_seals_each_datagram_to_the_leaf() {
    let relay = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let port = relay.local_addr().unwrap().port();
    let calls = Arc::new(AtomicUsize::new(0));
    let make: Make = Arc::new(move |ctx| generation(transport_cfg(port, "synthetic:0a0b0c"), ctx));
    let node = node(make, calls, Duration::ZERO);
    let env = test_env();
    let cx = DialCx::new(&env, Initiator::Rule, None);
    let hint = Address::Socket("1.1.1.1:53".parse().unwrap());
    let session = node.associate(&cx, &hint).await.unwrap();
    session.send(&mut PacketBuf::from_slice(b"q"), &hint).await.unwrap();
    let mut buf = [0u8; 2048];
    let (n, _) = tokio::time::timeout(Duration::from_secs(5), relay.recv_from(&mut buf)).await.unwrap().unwrap();
    // SOCKS IPv4 address (7) and the payload behind the head.
    assert_eq!(n, HEAD + 7 + 1);
    assert_eq!(buf.get(144..147), Some(&AUTH[..]));
}

#[tokio::test]
async fn a_vless_failure_names_only_the_stage() {
    let closed = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = closed.local_addr().unwrap().port();
    drop(closed);
    let calls = Arc::new(AtomicUsize::new(0));
    let make: Make = Arc::new(move |ctx| {
        let leaf = json!({
            "name": "JP 01", "type": "vless", "server": "127.0.0.1", "port": port,
            "uuid": "01234567-89ab-cdef-0123-456789abcdef", "e": true, "h": "abcd",
        });
        let Value::Object(leaf) = leaf else { unreachable!() };
        generation(parse_vless(&leaf).unwrap(), ctx)
    });
    let node = node(make, calls, Duration::ZERO);
    let env = test_env();
    let cx = DialCx::new(&env, Initiator::Rule, None);
    let dst = Address::Domain("example.com".into(), 80);
    let err = node.connect(&cx, &dst).await.err().unwrap().to_string();
    assert_eq!(err, "blackstone vless stage=data-tcp class=failure");
}

/// A node at `server:port` whose fetch only counts itself and fails.
fn unfetched(port: u16, calls: &Arc<AtomicUsize>) -> Blackstone {
    let (def, opts) = def_with(json!({"server": "127.0.0.1", "port": port, "dialer-proxy": "front"}));
    let calls = calls.clone();
    assemble(&def, &opts, &ctx(), move |_shared: Arc<Shared>| {
        move || -> InitFuture<Generation> {
            calls.fetch_add(1, Ordering::SeqCst);
            Box::pin(async { Err(io::Error::other("a probe must not fetch")) })
        }
    })
}

#[tokio::test]
async fn a_tcp_probe_dials_only_the_configured_address_past_the_dialer_proxy() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let calls = Arc::new(AtomicUsize::new(0));
    let node = unfetched(port, &calls);
    let env = test_env();
    let cx = DialCx::new(&env, Initiator::Other, Some(Instant::now() + Duration::from_secs(5)));
    for _ in 0..2 {
        let (probed, accepted) = tokio::join!(node.tcp_probe(&cx), listener.accept());
        let delay = probed.expect("an xhttp node answers delay tests by TCP").unwrap();
        assert!((1..=65534).contains(&delay), "{delay}");
        accepted.unwrap();
    }
    assert_eq!(calls.load(Ordering::SeqCst), 0, "a probe neither initializes nor refreshes");
}

#[tokio::test]
async fn a_refused_tcp_probe_fails_without_fetching() {
    let closed = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = closed.local_addr().unwrap().port();
    drop(closed);
    let calls = Arc::new(AtomicUsize::new(0));
    let node = unfetched(port, &calls);
    let env = test_env();
    let cx = DialCx::new(&env, Initiator::Other, Some(Instant::now() + Duration::from_secs(5)));
    assert!(node.tcp_probe(&cx).await.expect("probed by TCP").is_err());
    assert_eq!(calls.load(Ordering::SeqCst), 0);
}

#[test]
fn probe_delays_stay_off_the_failure_and_unavailable_sentinels() {
    assert_eq!(probe_delay(Duration::ZERO), 1);
    assert_eq!(probe_delay(Duration::from_micros(999)), 1);
    assert_eq!(probe_delay(Duration::from_millis(1500)), 1500);
    assert_eq!(probe_delay(Duration::from_millis(65534)), 65534);
    assert_eq!(probe_delay(Duration::from_secs(70)), 65534);
}

#[tokio::test]
async fn a_caller_deadline_ends_the_wait_for_the_fetch() {
    let calls = Arc::new(AtomicUsize::new(0));
    let make: Make = Arc::new(|ctx| generation(transport_cfg(1, "synthetic:0a0b0c"), ctx));
    let node = node(make, calls, Duration::from_secs(60));
    let env = test_env();
    let start = Instant::now();
    let cx = DialCx::new(&env, Initiator::Rule, Some(start + Duration::from_millis(100)));
    let dst = Address::Domain("example.com".into(), 80);
    let err = node.connect(&cx, &dst).await.err().unwrap();
    assert_eq!(err.kind(), io::ErrorKind::TimedOut);
    assert!(start.elapsed() < Duration::from_secs(5));
}
