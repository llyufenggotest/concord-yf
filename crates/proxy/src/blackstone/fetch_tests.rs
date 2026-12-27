#![allow(
    clippy::disallowed_methods,
    reason = "the tests dial a loopback server directly"
)]

use std::sync::atomic::{AtomicUsize, Ordering};

use base64::Engine as _;
use http_body_util::Full;
use hyper::service::service_fn;
use serde_json::Value;
use tokio::io::AsyncReadExt;
use tokio::net::TcpListener;

use super::*;
use crate::blackstone::api::{API_CDN_HOST, API_HOST, API_IP, device_pair, request};

const GOLDEN: &str = include_str!("../../testdata/yf/blackstone_api.json");

/// The `ok_json` reply of the Go golden: one synthetic leaf on either path.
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

#[derive(Clone, Copy, PartialEq)]
enum Mode {
    Ok,
    Gzip,
    Refuse401,
    Silent,
    /// Reads the request, then closes without an answer.
    Drop,
}

/// (sni, authority-or-host, x-version, method, path) of one request.
type Seen5 = (String, String, String, String, String);

#[derive(Default)]
struct Seen {
    hits: AtomicUsize,
    requests: Mutex<Vec<Seen5>>,
}

struct Server {
    port: u16,
    trust: Arc<TrustStore>,
    seen: Arc<Seen>,
}

async fn server(names: &[&str], alpn: &[&[u8]], mode: Mode) -> Server {
    let made = rcgen::generate_simple_self_signed(names.iter().map(|n| n.to_string()).collect::<Vec<_>>())
        .unwrap();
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
    config.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let seen = Arc::new(Seen::default());
    let owned = seen.clone();
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            let seen = owned.clone();
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(tcp).await else { return };
                let sni = tls.get_ref().1.server_name().unwrap_or_default().to_string();
                let h2 = tls.get_ref().1.alpn_protocol() == Some(b"h2".as_slice());
                if mode == Mode::Drop {
                    let mut buf = [0u8; 4096];
                    let _ = tls.read(&mut buf).await;
                    seen.hits.fetch_add(1, Ordering::SeqCst);
                    return;
                }
                let service = service_fn(move |req: http::Request<Incoming>| {
                    let seen = seen.clone();
                    let sni = sni.clone();
                    async move {
                        seen.hits.fetch_add(1, Ordering::SeqCst);
                        let authority = req
                            .uri()
                            .authority()
                            .map(|a| a.as_str().to_string())
                            .or_else(|| req.headers().get(HOST).map(|h| h.to_str().unwrap().to_string()))
                            .unwrap_or_default();
                        let version = req
                            .headers()
                            .get("x-version")
                            .map(|v| v.to_str().unwrap().to_string())
                            .unwrap_or_default();
                        lock(&seen.requests).push((
                            sni,
                            authority,
                            version,
                            req.method().to_string(),
                            req.uri().path().to_string(),
                        ));
                        let _ = req.into_body().collect().await;
                        let response = match mode {
                            Mode::Ok => http::Response::new(Full::new(Bytes::from(ok_body()))),
                            Mode::Gzip => {
                                let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
                                gz.write_all(&ok_body()).unwrap();
                                http::Response::builder()
                                    .header(CONTENT_ENCODING, "gzip")
                                    .body(Full::new(Bytes::from(gz.finish().unwrap())))
                                    .unwrap()
                            }
                            Mode::Refuse401 => http::Response::builder()
                                .status(401)
                                .body(Full::new(Bytes::from_static(br#"{"code":401}"#)))
                                .unwrap(),
                            Mode::Silent | Mode::Drop => std::future::pending().await,
                        };
                        Ok::<_, std::convert::Infallible>(response)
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
    Server { port, trust, seen }
}

type Dials = Arc<Mutex<Vec<String>>>;

/// A dialer that records each target and sends `fail` targets to their error instead.
fn dialer(
    port: u16,
    dials: &Dials,
    fail: impl Fn(&str) -> Option<io::Error> + Clone,
) -> impl Fn(Address) -> std::pin::Pin<Box<dyn Future<Output = io::Result<BoxStream>> + Send>> {
    let dials = dials.clone();
    move |addr: Address| {
        let target = addr.to_string();
        lock(&dials).push(target.clone());
        let failed = fail(&target);
        Box::pin(async move {
            if let Some(err) = failed {
                return Err(err);
            }
            let tcp = tokio::net::TcpStream::connect(("127.0.0.1", port)).await?;
            Ok(Box::new(tcp) as BoxStream)
        })
    }
}

fn device_request() -> Request {
    request("synthetic-node", "synthetic-token", device_pair(Some("synthetic-id"), Some("synthetic-name")), 1)
}

fn exact_ctx() -> BuildCtx {
    BuildCtx::new(TrustStore::new(b"", Vec::new()), crate::testing::test_tasks())
}

fn cdn() -> String {
    format!("{API_CDN_HOST}:443")
}

fn old() -> String {
    format!("{API_HOST}:443")
}

#[tokio::test]
async fn the_device_request_reaches_the_cdn_over_verified_h2() {
    let s = server(&[API_CDN_HOST], &[b"h2", b"http/1.1"], Mode::Ok).await;
    let dials = Dials::default();
    let ctx = exact_ctx();
    let got = fetch(dialer(s.port, &dials, |_| None), &s.trust, &ctx.tasks, &device_request(), Some(&ctx), BUDGET)
        .await
        .unwrap();
    assert_eq!(got.len(), 1);
    assert_eq!(*lock(&dials), vec![cdn()]);
    let seen = lock(&s.seen.requests).clone();
    assert_eq!(
        seen,
        vec![(API_CDN_HOST.into(), API_CDN_HOST.into(), "540".into(), "POST".into(), API_PATH.into())]
    );
}

#[tokio::test]
async fn the_legacy_request_dials_the_ip_with_the_old_host_over_http1() {
    let s = server(&[API_HOST], &[b"http/1.1"], Mode::Ok).await;
    let dials = Dials::default();
    let tasks = crate::testing::test_tasks();
    let req = request("synthetic-node", "synthetic-token", None, 1);
    let got = fetch(dialer(s.port, &dials, |_| None), &s.trust, &tasks, &req, None, BUDGET).await.unwrap();
    assert_eq!(got.len(), 1);
    assert_eq!(*lock(&dials), vec![format!("{API_IP}:443")]);
    let seen = lock(&s.seen.requests).clone();
    assert_eq!(seen, vec![(API_HOST.into(), API_HOST.into(), "520".into(), "POST".into(), API_PATH.into())]);
}

#[tokio::test]
async fn a_gzipped_reply_is_read_as_net_http_does() {
    let s = server(&[API_CDN_HOST], &[b"h2"], Mode::Gzip).await;
    let dials = Dials::default();
    let ctx = exact_ctx();
    let got = fetch(dialer(s.port, &dials, |_| None), &s.trust, &ctx.tasks, &device_request(), Some(&ctx), BUDGET)
        .await
        .unwrap();
    assert_eq!(got.len(), 1);
}

#[tokio::test]
async fn a_cdn_dns_or_connect_failure_falls_back_to_the_old_host_once() {
    let failures: [fn() -> io::Error; 3] = [
        || CoreError::IpNotFound(API_CDN_HOST.into()).into(),
        || io::Error::from(io::ErrorKind::ConnectionRefused),
        || io::Error::from(io::ErrorKind::NetworkUnreachable),
    ];
    for make in failures {
        let s = server(&[API_HOST], &[b"h2", b"http/1.1"], Mode::Ok).await;
        let dials = Dials::default();
        let ctx = exact_ctx();
        let dial = dialer(s.port, &dials, move |t| (t == cdn()).then(make));
        let got = fetch(dial, &s.trust, &ctx.tasks, &device_request(), Some(&ctx), BUDGET).await.unwrap();
        assert_eq!(got.len(), 1);
        assert_eq!(*lock(&dials), vec![cdn(), old()]);
        assert_eq!(s.seen.hits.load(Ordering::SeqCst), 1);
        let seen = lock(&s.seen.requests).clone();
        assert_eq!((seen[0].0.as_str(), seen[0].1.as_str()), (API_HOST, API_HOST));
    }
}

#[tokio::test]
async fn a_hung_cdn_dial_is_capped_and_falls_back() {
    let s = server(&[API_HOST], &[b"h2"], Mode::Ok).await;
    let dials = Dials::default();
    let ctx = exact_ctx();
    let recorded = dials.clone();
    let port = s.port;
    let dial = move |addr: Address| {
        let target = addr.to_string();
        lock(&recorded).push(target.clone());
        async move {
            if target == cdn() {
                std::future::pending::<()>().await;
            }
            let tcp = tokio::net::TcpStream::connect(("127.0.0.1", port)).await?;
            Ok(Box::new(tcp) as BoxStream)
        }
    };
    let started = std::time::Instant::now();
    let got = fetch(dial, &s.trust, &ctx.tasks, &device_request(), Some(&ctx), BUDGET).await;
    assert!(started.elapsed() >= CDN_CONNECT && started.elapsed() < BUDGET);
    assert_eq!(got.unwrap().len(), 1);
    assert_eq!(*lock(&dials), vec![cdn(), old()]);
}

#[tokio::test]
async fn nothing_else_falls_back_or_replays() {
    // An opaque dialer error is not a proven pre-connect failure.
    let s = server(&[API_CDN_HOST, API_HOST], &[b"h2"], Mode::Ok).await;
    let dials = Dials::default();
    let ctx = exact_ctx();
    let dial = dialer(s.port, &dials, |_| Some(io::Error::other("synthetic opaque proxy error")));
    let err = fetch(dial, &s.trust, &ctx.tasks, &device_request(), Some(&ctx), BUDGET).await.unwrap_err();
    assert_eq!(*lock(&dials), vec![cdn()]);
    assert!(err.to_string().starts_with("blackstone control stage=connect last=none cause=unclassified http=0"), "{err}");
    assert!(!err.to_string().contains("synthetic"), "{err}");

    // A refusal from the core keeps the request off every route.
    let dials = Dials::default();
    let dial = dialer(s.port, &dials, |_| Some(CoreError::BarredNode("synthetic".into()).into()));
    fetch(dial, &s.trust, &ctx.tasks, &device_request(), Some(&ctx), BUDGET).await.unwrap_err();
    assert_eq!(*lock(&dials), vec![cdn()]);

    // The wrong TLS identity fails before HTTP and does not fall back.
    let wrong = server(&["synthetic-wrong.invalid"], &[b"h2"], Mode::Ok).await;
    let dials = Dials::default();
    let err = fetch(dialer(wrong.port, &dials, |_| None), &wrong.trust, &ctx.tasks, &device_request(), Some(&ctx), BUDGET)
        .await
        .unwrap_err();
    assert_eq!(*lock(&dials), vec![cdn()]);
    assert_eq!(wrong.seen.hits.load(Ordering::SeqCst), 0);
    assert_eq!(
        err.to_string(),
        "blackstone control stage=tls last=tls_failed cause=certificate http=0 business=unknown message=redacted"
    );

    // An answered refusal is final.
    let refused = server(&[API_CDN_HOST], &[b"h2"], Mode::Refuse401).await;
    let dials = Dials::default();
    let err = fetch(dialer(refused.port, &dials, |_| None), &refused.trust, &ctx.tasks, &device_request(), Some(&ctx), BUDGET)
        .await
        .unwrap_err();
    assert_eq!(*lock(&dials), vec![cdn()]);
    assert_eq!(refused.seen.hits.load(Ordering::SeqCst), 1);
    assert_eq!(
        err.to_string(),
        "blackstone control stage=response last=response_read cause=unclassified http=401 business=401 message=redacted"
    );

    // A connection dropped after the POST was written is not retried.
    let dropped = server(&[API_CDN_HOST], &[b"http/1.1"], Mode::Drop).await;
    let dials = Dials::default();
    let err = fetch(dialer(dropped.port, &dials, |_| None), &dropped.trust, &ctx.tasks, &device_request(), Some(&ctx), BUDGET)
        .await
        .unwrap_err();
    assert_eq!(*lock(&dials), vec![cdn()]);
    assert_eq!(dropped.seen.hits.load(Ordering::SeqCst), 1);
    assert!(err.to_string().starts_with("blackstone control stage=response last=request_written"), "{err}");
}

#[tokio::test]
async fn the_budget_ends_a_silent_server_with_its_milestone() {
    let s = server(&[API_CDN_HOST], &[b"h2"], Mode::Silent).await;
    let dials = Dials::default();
    let ctx = exact_ctx();
    let err = fetch(
        dialer(s.port, &dials, |_| None),
        &s.trust,
        &ctx.tasks,
        &device_request(),
        Some(&ctx),
        Duration::from_millis(500),
    )
    .await
    .unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::TimedOut);
    assert_eq!(*lock(&dials), vec![cdn()]);
    assert_eq!(s.seen.hits.load(Ordering::SeqCst), 1);
    assert_eq!(
        err.to_string(),
        "blackstone control stage=response last=request_written cause=deadline http=0 business=unknown message=redacted"
    );
}
