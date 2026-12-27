//! The Blackstone control fetch on the network (Go `fetchDynamicConfig` with
//! `blackstoneAPIOriginClient` and `blackstoneOriginAttempt` in adapter/outbound/xhttp.go).
//!
//! One POST per origin over verified TLS, HTTP/2 when the server offers it, under one aggregate
//! budget. The POST is never replayed: the device request falls back to the old host only when
//! the CDN dial itself failed with a DNS/connect error (or its 4s connect cap), so no connection
//! ever existed and no byte can have been sent. Every other failure is final.

use std::convert::Infallible;
use std::future::Future;
use std::io::{self, Write as _};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use concord_common::sync::lock;
use concord_common::{Address, BoxStream, CoreError, Tasks};
use concord_tls::{TlsConnector, TlsOptions, TrustStore};
use http::header::{ACCEPT_ENCODING, CONTENT_ENCODING, HOST};
use http_body_util::BodyExt;
use hyper::body::{Frame, Incoming, SizeHint};
use hyper::client::conn::{http1, http2};
use hyper_util::rt::TokioIo;

use super::api::{self, API_PATH, FALLBACK_ORIGIN, LEGACY_ORIGIN, MAX_API_RESPONSE, Origin, Request};
use super::control::RealConfig;
use crate::ctx::BuildCtx;

/// Go `xhttpInitTimeout`: the whole fetch, fallback included.
pub(crate) const BUDGET: Duration = Duration::from_secs(15);
/// Go `xhttpCDNConnectTimeout`: DNS + connect of the CDN attempt only.
pub(crate) const CDN_CONNECT: Duration = Duration::from_secs(4);
const PORT: u16 = 443;

/// The furthest milestone, read when the budget ends the fetch.
#[derive(Clone, Copy)]
struct Mark {
    stage: &'static str,
    last: &'static str,
    status: u16,
}

struct Trace(Mutex<Mark>);

impl Trace {
    fn new() -> Self {
        Trace(Mutex::new(Mark { stage: "connect", last: "none", status: 0 }))
    }
    fn set(&self, stage: &'static str, last: &'static str) {
        let mut mark = lock(&self.0);
        mark.stage = stage;
        mark.last = last;
    }
    fn status(&self, status: u16) {
        lock(&self.0).status = status;
    }
    fn get(&self) -> Mark {
        *lock(&self.0)
    }
}

enum Dialed {
    Conn(BoxStream),
    /// Failed before any connection existed: DNS or a recognised connect error.
    Safe(io::Error),
    Unsafe(io::Error),
}

fn is_dns(err: &io::Error) -> bool {
    matches!(CoreError::of(err), Some(CoreError::IpNotFound(_) | CoreError::Ipv6Disabled))
}

/// Go `blackstonePreconnectError`: DNS failures and socket-connect errors only. A refusal from
/// the core (a barred or rejected route) or an opaque dialer error is not admitted.
fn preconnect(err: &io::Error) -> bool {
    if is_dns(err) {
        return true;
    }
    if CoreError::of(err).is_some() {
        return false;
    }
    matches!(
        err.kind(),
        io::ErrorKind::ConnectionRefused
            | io::ErrorKind::NetworkUnreachable
            | io::ErrorKind::HostUnreachable
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::TimedOut
    )
}

async fn dial_origin<D, F>(dial: &D, origin: Origin, cap: Option<Duration>) -> Dialed
where
    D: Fn(Address) -> F,
    F: Future<Output = io::Result<BoxStream>>,
{
    let attempt = dial(Address::new(origin.authority, PORT));
    let result = match cap {
        Some(cap) => tokio::time::timeout(cap, attempt)
            .await
            .unwrap_or_else(|_| Err(io::Error::from(io::ErrorKind::TimedOut))),
        None => attempt.await,
    };
    match result {
        Ok(conn) => Dialed::Conn(conn),
        Err(err) if preconnect(&err) => Dialed::Safe(err),
        Err(err) => Dialed::Unsafe(err),
    }
}

fn dial_failure(err: &io::Error) -> io::Error {
    let stage = if is_dns(err) { "dns" } else { "connect" };
    api::failure(err.kind(), stage, "none", api::cause_class(err), 0, "unknown")
}

fn certificate(err: &io::Error) -> bool {
    let mut source: Option<&(dyn std::error::Error + 'static)> = err.get_ref().map(|e| e as _);
    while let Some(current) = source {
        if let Some(rustls::Error::InvalidCertificate(_)) = current.downcast_ref::<rustls::Error>() {
            return true;
        }
        if let Some(concord_tls::TlsError::Certificate(_)) = current.downcast_ref() {
            return true;
        }
        source = current.source();
    }
    err.to_string().contains("invalid peer certificate")
}

fn tls_failure(err: &io::Error) -> io::Error {
    let cause = if certificate(err) { "certificate" } else { api::cause_class(err) };
    api::failure(err.kind(), "tls", "tls_failed", cause, 0, "unknown")
}

/// The I/O kind beneath a hyper error, so only the class survives.
fn hyper_io(err: &hyper::Error) -> io::Error {
    let mut source: Option<&(dyn std::error::Error + 'static)> = std::error::Error::source(err);
    while let Some(current) = source {
        if let Some(io) = current.downcast_ref::<io::Error>() {
            return io::Error::from(io.kind());
        }
        if let Some(io) = current.downcast_ref::<h2::Error>().and_then(h2::Error::get_io) {
            return io::Error::from(io.kind());
        }
        source = current.source();
    }
    let kind = if err.is_timeout() {
        io::ErrorKind::TimedOut
    } else if err.is_incomplete_message() {
        io::ErrorKind::UnexpectedEof
    } else {
        io::ErrorKind::Other
    };
    io::Error::from(kind)
}

/// The POST body, marking `request_written` when hyper takes it to the wire (Go `WroteRequest`).
struct Marked {
    data: Option<Bytes>,
    len: u64,
    trace: Arc<Trace>,
}

impl hyper::body::Body for Marked {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Option<Result<Frame<Bytes>, Infallible>>> {
        let this = self.get_mut();
        Poll::Ready(this.data.take().map(|data| {
            this.trace.set("response", "request_written");
            Ok(Frame::data(data))
        }))
    }

    fn is_end_stream(&self) -> bool {
        self.data.is_none()
    }

    fn size_hint(&self) -> SizeHint {
        SizeHint::with_exact(self.len)
    }
}

fn http_request(
    request: &Request,
    origin: Origin,
    h2: bool,
    trace: &Arc<Trace>,
) -> io::Result<http::Request<Marked>> {
    let builder = http::Request::builder().method(http::Method::POST);
    // HTTP/2 carries the host in `:authority`, HTTP/1.1 in `Host`; neither is the dialed IP.
    let mut builder = if h2 {
        builder.uri(format!("https://{}{API_PATH}", origin.host))
    } else {
        builder.uri(API_PATH).header(HOST, origin.host)
    };
    for (key, value) in &request.headers {
        builder = builder.header(*key, value.as_str());
    }
    // net/http asks for gzip itself and undoes it before the body is read.
    builder
        .header(ACCEPT_ENCODING, "gzip")
        .body(Marked {
            data: Some(Bytes::from(request.body.clone())),
            len: request.body.len() as u64,
            trace: trace.clone(),
        })
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err))
}

/// The body as net/http hands it over: gunzipped when the server gzipped it, cut one byte past
/// the limit so the reply check sees the overflow.
async fn read_body(response: http::Response<Incoming>, status: u16) -> io::Result<Vec<u8>> {
    let gzip = response
        .headers()
        .get(CONTENT_ENCODING)
        .is_some_and(|v| v.as_bytes().eq_ignore_ascii_case(b"gzip"));
    let mut body = response.into_body();
    let mut plain = Vec::new();
    let mut decoder = gzip.then(|| flate2::write::MultiGzDecoder::new(Vec::new()));
    let mut over = false;
    while let Some(frame) = body.frame().await {
        let frame = frame.map_err(|err| api::read_failure(status, &hyper_io(&err)))?;
        let Ok(data) = frame.into_data() else { continue };
        let len = match &mut decoder {
            Some(decoder) => {
                decoder.write_all(&data).map_err(|err| api::read_failure(status, &err))?;
                decoder.get_ref().len()
            }
            None => {
                plain.extend_from_slice(&data);
                plain.len()
            }
        };
        if len > MAX_API_RESPONSE {
            over = true;
            break;
        }
    }
    if let Some(mut decoder) = decoder {
        plain = if over {
            std::mem::take(decoder.get_mut())
        } else {
            decoder.finish().map_err(|err| api::read_failure(status, &err))?
        };
    }
    plain.truncate(MAX_API_RESPONSE + 1);
    Ok(plain)
}

async fn exchange_on(
    conn: BoxStream,
    origin: Origin,
    request: &Request,
    tls: &TlsConnector,
    tasks: &Tasks,
    trace: &Arc<Trace>,
) -> io::Result<(u16, Vec<u8>)> {
    trace.set("tls", "connect_done");
    let conn = tls.connect_unaligned(conn, origin.sni).await.map_err(|err| {
        trace.set("tls", "tls_failed");
        tls_failure(&err)
    })?;
    trace.set("write", "tls_verified");
    let h2 = conn.negotiated_alpn() == Some(b"h2".as_slice());
    let message = http_request(request, origin, h2, trace)?;
    let write_failed = |err: hyper::Error| {
        let io = hyper_io(&err);
        api::failure(io.kind(), "write", "tls_verified", api::cause_class(&io), 0, "unknown")
    };
    let sent = if h2 {
        let (mut sender, connection) = http2::Builder::new(tasks.clone())
            .handshake(TokioIo::new(conn))
            .await
            .map_err(write_failed)?;
        tasks.spawn(async move {
            let _ = connection.await;
        });
        trace.set("write", "connection_ready");
        sender.send_request(message).await
    } else {
        let (mut sender, connection) = http1::handshake(TokioIo::new(conn)).await.map_err(write_failed)?;
        tasks.spawn(async move {
            let _ = connection.await;
        });
        trace.set("write", "connection_ready");
        sender.send_request(message).await
    };
    let response = sent.map_err(|err| {
        let io = hyper_io(&err);
        let mark = trace.get();
        // Before the body went out this is a write failure, as Go's trace tells them apart.
        let stage = if mark.last == "request_written" { "response" } else { "write" };
        api::failure(io.kind(), stage, mark.last, api::cause_class(&io), 0, "unknown")
    })?;
    let status = response.status().as_u16();
    trace.status(status);
    trace.set("read", "response_headers");
    let body = read_body(response, status).await?;
    trace.set("response", "response_read");
    Ok((status, body))
}

async fn exchange<D, F>(
    dial: &D,
    request: &Request,
    tls: &TlsConnector,
    tasks: &Tasks,
    trace: &Arc<Trace>,
) -> io::Result<(u16, Vec<u8>)>
where
    D: Fn(Address) -> F,
    F: Future<Output = io::Result<BoxStream>>,
{
    // The legacy IP + old Host request keeps its single origin with no connect cap.
    let device = request.origin != LEGACY_ORIGIN;
    let cap = device.then_some(CDN_CONNECT);
    let (origin, conn) = match dial_origin(dial, request.origin, cap).await {
        Dialed::Conn(conn) => (request.origin, conn),
        Dialed::Safe(_) if device => match dial_origin(dial, FALLBACK_ORIGIN, None).await {
            Dialed::Conn(conn) => (FALLBACK_ORIGIN, conn),
            Dialed::Safe(err) | Dialed::Unsafe(err) => return Err(dial_failure(&err)),
        },
        Dialed::Safe(err) | Dialed::Unsafe(err) => return Err(dial_failure(&err)),
    };
    exchange_on(conn, origin, request, tls, tasks, trace).await
}

/// Sends `request` through `dial` (which reaches `host:443` the way the node's dialer does) and
/// classifies the reply. `exact` is the build context of a device-bound node.
pub(crate) async fn fetch<D, F>(
    dial: D,
    trust: &Arc<TrustStore>,
    tasks: &Tasks,
    request: &Request,
    exact: Option<&BuildCtx>,
    budget: Duration,
) -> io::Result<Vec<RealConfig>>
where
    D: Fn(Address) -> F,
    F: Future<Output = io::Result<BoxStream>>,
{
    let options = TlsOptions { alpn: vec!["h2".into(), "http/1.1".into()], ..TlsOptions::default() };
    let tls = TlsConnector::new(options, trust.clone()).map_err(io::Error::from)?;
    let trace = Arc::new(Trace::new());
    let reply = tokio::time::timeout(budget, exchange(&dial, request, &tls, tasks, &trace)).await;
    let (status, body) = match reply {
        Ok(reply) => reply?,
        Err(_) => {
            let mark = trace.get();
            return Err(api::failure(
                io::ErrorKind::TimedOut,
                mark.stage,
                mark.last,
                "deadline",
                mark.status,
                "unknown",
            ));
        }
    };
    api::response(status, &body, exact)
}

#[cfg(test)]
#[path = "fetch_tests.rs"]
mod tests;
