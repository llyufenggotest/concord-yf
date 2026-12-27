#![allow(
    clippy::disallowed_methods,
    reason = "the tests stand up loopback API and leaf servers directly"
)]
//! End to end through the production node (Go `NewXHttp` → `DialContext`): `build`, the lazy
//! fetch over verified TLS to a local fake control API, the envelope of the Go golden reply,
//! selection, the Blackstone transport route and a local fake leaf speaking the server side of
//! the wire. The node's `dialer-proxy` is a test dialer that sends the API origin and the leaf
//! to the loopback servers, so nothing leaves the machine. Not a real-node acceptance.

use std::convert::Infallible;
use std::io;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use base64::Engine as _;
use bytes::Bytes;
use concord_common::sync::lock;
use concord_common::{Address, BoxStream, CoreError, DialCx, Initiator, NodeDialer, Outbound, PacketSession};
use concord_config::proxy::{BlackstoneOpts, ProxyDef, ProxyKind};
use concord_config::{Capabilities, ProxyParse, parse_proxy};
use concord_tls::TrustStore;
use http_body_util::{BodyExt as _, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use serde_json::{Value, json};
use shadowsocks::crypto::v1::Cipher;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};

use super::api::{API_CDN_HOST, API_HOST, API_IP};
use super::node::build;
use super::transport::Client;
use crate::addr_codec::SOCKS;
use crate::ctx::BuildCtx;

const GOLDEN: &str = include_str!("../../testdata/yf/blackstone_api.json");
/// The leaf of the golden `ok_json` reply: `127.0.0.1:443`, `synthetic:00`, AES-128-CTR, no UDP.
const LEAF: &str = "127.0.0.1:443";
const LEAF_PASSWORD: &str = "synthetic:00";

fn ok_body() -> Vec<u8> {
    let g: Value = serde_json::from_str(GOLDEN).unwrap();
    let case = g["responses"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == "ok_json")
        .unwrap();
    base64::engine::general_purpose::STANDARD
        .decode(case["body_b64"].as_str().unwrap())
        .unwrap()
}

/// (sni, method, x-version) of each API request.
type Seen = Arc<Mutex<Vec<(String, String, String)>>>;

struct Api {
    port: u16,
    trust: Arc<TrustStore>,
    seen: Seen,
}

/// A control API on loopback with a throwaway certificate for both API host names.
async fn api_server() -> Api {
    let made = rcgen::generate_simple_self_signed(vec![API_HOST.to_string(), API_CDN_HOST.to_string()]).unwrap();
    let trust = TrustStore::new(made.cert.pem().as_bytes(), Vec::new());
    let cert = rustls::pki_types::CertificateDer::from(made.cert.der().to_vec());
    let key = rustls::pki_types::PrivatePkcs8KeyDer::from(made.signing_key.serialize_der());
    let mut config =
        rustls::ServerConfig::builder_with_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert], key.into())
            .unwrap();
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let seen = Seen::default();
    let owned = seen.clone();
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            let seen = owned.clone();
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(tcp).await else { return };
                let sni = tls.get_ref().1.server_name().unwrap_or_default().to_string();
                let h2 = tls.get_ref().1.alpn_protocol() == Some(b"h2".as_slice());
                let service = service_fn(move |req: http::Request<Incoming>| {
                    let seen = seen.clone();
                    let sni = sni.clone();
                    async move {
                        let version = req
                            .headers()
                            .get("x-version")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or_default()
                            .to_string();
                        lock(&seen).push((sni, req.method().to_string(), version));
                        let _ = req.into_body().collect().await;
                        Ok::<_, Infallible>(http::Response::new(Full::new(Bytes::from(ok_body()))))
                    }
                });
                let io = TokioIo::new(tls);
                if h2 {
                    let _ = hyper::server::conn::http2::Builder::new(hyper_util::rt::TokioExecutor::new())
                        .serve_connection(io, service)
                        .await;
                } else {
                    let _ = hyper::server::conn::http1::Builder::new().serve_connection(io, service).await;
                }
            });
        }
    });
    Api { port, trust, seen }
}

/// The node's `dialer-proxy`: the leaf goes to the fake leaf, every other target to the API.
struct Redirect {
    api: u16,
    leaf: u16,
    dialed: Mutex<Vec<String>>,
}

#[async_trait]
impl NodeDialer for Redirect {
    async fn dial_via(&self, name: &str, _cx: &DialCx<'_>, dst: &Address) -> io::Result<BoxStream> {
        assert_eq!(name, "front");
        let target = dst.to_string();
        lock(&self.dialed).push(target.clone());
        let port = if target == LEAF { self.leaf } else { self.api };
        let tcp = TcpStream::connect(("127.0.0.1", port)).await?;
        Ok(Box::new(tcp))
    }

    async fn associate_via(&self, _name: &str, _cx: &DialCx<'_>, _hint: &Address) -> io::Result<Arc<dyn PacketSession>> {
        Err(io::ErrorKind::Unsupported.into())
    }
}

fn def_with(extra: Value) -> (ProxyDef, BlackstoneOpts) {
    let mut node = json!({
        "name": "JP 01", "type": "xhttp", "server": "192.0.2.1", "port": 443,
        "password": "synthetic-token", "node-id": "synthetic-node", "dialer-proxy": "front",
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

/// The leaf's side of the key schedule: the same password gives the same key and token.
fn leaf_keys() -> Arc<Client> {
    Client::new(LEAF_PASSWORD, "", "", "").unwrap()
}

/// Accepts one transport connection and reads its head: the uplink auth, the decrypted
/// destination and the uplink cipher to go on with.
async fn accept_leaf(listener: &TcpListener, auth_len: usize, dest_len: usize) -> (TcpStream, Vec<u8>, Vec<u8>, Cipher) {
    let (mut sock, _) = tokio::time::timeout(Duration::from_secs(10), listener.accept())
        .await
        .expect("the node dials the leaf")
        .unwrap();
    let mut head = vec![0u8; 128 + 16 + auth_len + 1 + 16 + dest_len];
    sock.read_exact(&mut head).await.unwrap();
    let keys = leaf_keys();
    assert_eq!(&head[128..144], &keys.token_for_tests()[..], "token");
    let auth = head[144..144 + auth_len].to_vec();
    assert_eq!(head[144 + auth_len], 16, "iv length");
    let iv_at = 145 + auth_len;
    let mut up = keys.ctr_for_tests(&head[iv_at..iv_at + 16]);
    let mut dest = head[iv_at + 16..].to_vec();
    assert!(up.decrypt_packet(&mut dest));
    (sock, auth, dest, up)
}

/// The downlink head publishing `auth`, then `payload` under its own IV.
async fn reply(sock: &mut TcpStream, auth: &[u8], payload: &[u8]) {
    let keys = leaf_keys();
    let iv = [7u8; 16];
    let mut wire = vec![0x33u8; 128];
    wire.extend_from_slice(&keys.token_for_tests());
    wire.push(u8::try_from(auth.len()).unwrap());
    wire.extend_from_slice(auth);
    wire.push(16);
    wire.extend_from_slice(&iv);
    let mut body = payload.to_vec();
    keys.ctr_for_tests(&iv).encrypt_packet(&mut body);
    wire.extend_from_slice(&body);
    sock.write_all(&wire).await.unwrap();
}

async fn round_trip(extra: Value, origin: &str, sni: &str, version: &str) {
    let api = api_server().await;
    let leaf = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let redirect = Arc::new(Redirect {
        api: api.port,
        leaf: leaf.local_addr().unwrap().port(),
        dialed: Mutex::default(),
    });
    let env = crate::testing::test_env_with(redirect.clone());
    let ctx = BuildCtx::new(api.trust.clone(), crate::testing::test_tasks());
    let (def, opts) = def_with(extra);
    let node: Arc<dyn Outbound> = build(&def, &opts, &ctx).unwrap();
    assert!(lock(&api.seen).is_empty(), "building fetches nothing");
    let cx = DialCx::new(&env, Initiator::Rule, None);
    let dst = Address::Domain("example.com".into(), 80);
    let mut socks = Vec::new();
    SOCKS.write(&dst, &mut socks).unwrap();

    // First connection: fetch, select, then the head with the API leaf's own auth.
    let mut stream = node.connect(&cx, &dst).await.unwrap();
    let (mut sock, auth, dest, mut up) = accept_leaf(&leaf, 1, socks.len()).await;
    assert_eq!(auth, [0x00]);
    assert_eq!(dest, socks);
    stream.write_all(b"ping").await.unwrap();
    stream.flush().await.unwrap();
    let mut data = [0u8; 4];
    sock.read_exact(&mut data).await.unwrap();
    assert!(up.decrypt_packet(&mut data));
    assert_eq!(&data, b"ping");
    reply(&mut sock, &[9, 9], b"pong").await;
    let mut got = [0u8; 4];
    stream.read_exact(&mut got).await.unwrap();
    assert_eq!(&got, b"pong");

    // Second connection: the same generation, carrying the auth the leaf published.
    let second = node.connect(&cx, &dst).await.unwrap();
    let (_sock, auth, dest, _) = accept_leaf(&leaf, 3, socks.len()).await;
    assert_eq!(auth, [2, 9, 9]);
    assert_eq!(dest, socks);
    drop(second);

    // The selected leaf carries no UDP.
    let hint = Address::Socket("1.1.1.1:53".parse().unwrap());
    let err = node.associate(&cx, &hint).await.err().unwrap();
    assert!(matches!(CoreError::of(&err), Some(CoreError::UdpUnsupported(_))), "{err}");

    assert_eq!(
        lock(&api.seen).clone(),
        vec![(sni.to_string(), "POST".to_string(), version.to_string())],
        "one fetch for the whole generation"
    );
    assert_eq!(*lock(&redirect.dialed), vec![format!("{origin}:443"), LEAF.to_string(), LEAF.to_string()]);
}

#[tokio::test]
async fn a_legacy_node_fetches_from_the_ip_origin_and_carries_data_through_the_leaf() {
    tokio::time::timeout(Duration::from_secs(30), round_trip(json!({}), API_IP, API_HOST, "520"))
        .await
        .expect("end to end within 30s");
}

#[tokio::test]
async fn a_device_node_fetches_exact_leaves_from_the_cdn_and_carries_data_through_the_leaf() {
    let device = json!({"device_id": "synthetic-id", "device_name": "synthetic-name"});
    tokio::time::timeout(Duration::from_secs(30), round_trip(device, API_CDN_HOST, API_CDN_HOST, "540"))
        .await
        .expect("end to end within 30s");
}
