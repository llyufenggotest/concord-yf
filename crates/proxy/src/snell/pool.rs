//! FlClashYF Oix Snell v4 reuse (Go `transport/snell/pool.go`, `retry.go`): a finished
//! CONNECT_V2 request leaves its connection, cipher state included, for the next one.
//!
//! - A connection serves at most [`MAX_USES`] requests; at most [`MAX_IDLE`] wait, each for
//!   at most [`MAX_AGE`].
//! - A waiting connection keeps one read in flight, so a server that closes it is noticed
//!   at once rather than by the next request.
//! - `preconnect` warms up to four connections within [`WARM_TIMEOUT`] on the first dial,
//!   sending only the encrypted ping and checking the pong.
//! - A reused connection that fails before the reply and before any request data was
//!   written is replaced once by a connection dialed for the request.

use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::task::{Context, Poll, ready};
use std::time::Duration;

use concord_common::{Address, BoxStream, DialCx, DialEnv, Initiator, Stream, Tasks};
use futures_util::future::BoxFuture;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use tokio::time::Instant;

use super::stream::SnellStream;
use super::{CONNECT_V2, Core, request};
use crate::util::lock;

type Conn = SnellStream<BoxStream>;
type Redial = BoxFuture<'static, io::Result<Conn>>;

pub(super) const MAX_USES: u8 = 2;
const MAX_IDLE: usize = 10;
const MAX_AGE: Duration = Duration::from_secs(15);
const WARM_TIMEOUT: Duration = Duration::from_secs(10);
const REDIAL_TIMEOUT: Duration = Duration::from_secs(5);

struct Idle {
    claim: oneshot::Sender<()>,
    watch: JoinHandle<Option<Option<Conn>>>,
    since: Instant,
    uses: u8,
}

pub(super) struct Pool {
    idle: Mutex<Vec<Idle>>,
    tasks: Tasks,
    preconnect: u8,
    warm_started: AtomicBool,
    warm: Mutex<Option<JoinHandle<()>>>,
}

impl Drop for Pool {
    fn drop(&mut self) {
        self.clear();
    }
}

impl Pool {
    pub(super) fn new(tasks: Tasks, preconnect: u8) -> Arc<Pool> {
        Arc::new(Pool {
            idle: Mutex::new(Vec::new()),
            tasks,
            preconnect: preconnect.min(4),
            warm_started: AtomicBool::new(false),
            warm: Mutex::new(None),
        })
    }

    /// Drops every waiting connection and stops a warm-up; the next dial warms again.
    pub(super) fn clear(&self) {
        if let Some(task) = lock(&self.warm).take() {
            task.abort();
        }
        drop(std::mem::take(&mut *lock(&self.idle)));
        self.warm_started.store(false, Ordering::Release);
    }

    #[cfg(test)]
    fn idle_count(&self) -> usize {
        lock(&self.idle).len()
    }

    fn put(&self, mut conn: Conn, uses: u8) {
        if uses >= MAX_USES {
            return;
        }
        conn.reset_for_reuse();
        let (claim, mut claimed) = oneshot::channel::<()>();
        let watch = self.tasks.spawn_returning(async move {
            let mut probe = [0u8; 1];
            // Nothing is in flight on an idle connection: any byte, EOF or error ends it.
            let taken = tokio::select! {
                biased;
                got = &mut claimed => got.is_ok(),
                _ = conn.inner_mut().read(&mut probe) => false,
            };
            taken.then_some(conn)
        });
        let mut idle = lock(&self.idle);
        idle.push(Idle {
            claim,
            watch,
            since: Instant::now(),
            uses,
        });
        if idle.len() > MAX_IDLE {
            idle.remove(0);
        }
    }

    async fn take(&self) -> Option<(Conn, u8)> {
        loop {
            let entry = lock(&self.idle).pop()?;
            if entry.since.elapsed() > MAX_AGE || entry.claim.send(()).is_err() {
                continue;
            }
            if let Ok(Some(Some(conn))) = entry.watch.await {
                return Some((conn, entry.uses));
            }
        }
    }

    fn ensure_warm(self: &Arc<Self>, core: &Arc<Core>, env: &DialEnv) {
        if self.preconnect == 0 || self.warm_started.swap(true, Ordering::AcqRel) {
            return;
        }
        let pool = Arc::downgrade(self);
        let (core, env, count) = (core.clone(), env.clone(), self.preconnect);
        let task = self.tasks.spawn(async move {
            let deadline = Instant::now() + WARM_TIMEOUT;
            let _ = tokio::time::timeout_at(deadline, warm(pool, core, env, count, deadline)).await;
        });
        *lock(&self.warm) = Some(task);
    }
}

async fn warm(pool: Weak<Pool>, core: Arc<Core>, env: DialEnv, count: u8, deadline: Instant) {
    for _ in 0..count {
        let cx = DialCx::new(&env, Initiator::Proxy, Some(deadline));
        let Ok(mut conn) = core.fresh(&cx).await else {
            return;
        };
        if core.identity_ping && conn.ping().await.is_err() {
            return;
        }
        let Some(pool) = pool.upgrade() else {
            return;
        };
        pool.put(conn, 0);
    }
}

async fn redial(core: Arc<Core>, env: DialEnv, head: Vec<u8>) -> io::Result<Conn> {
    let deadline = Instant::now() + REDIAL_TIMEOUT;
    let cx = DialCx::new(&env, Initiator::Proxy, Some(deadline));
    let dial = async {
        let mut conn = core.fresh(&cx).await?;
        conn.keep_transport_open();
        conn.queue(&head)?;
        conn.flush().await?;
        Ok(conn)
    };
    tokio::time::timeout_at(deadline, dial)
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "snell redial timed out"))?
}

pub(super) async fn connect(
    pool: &Arc<Pool>,
    core: &Arc<Core>,
    cx: &DialCx<'_>,
    dst: &Address,
) -> io::Result<BoxStream> {
    pool.ensure_warm(core, cx.env);
    let head = request(dst, CONNECT_V2)?;
    let (mut conn, uses, reused) = match pool.take().await {
        Some((conn, uses)) => (conn, uses + 1, true),
        None => (core.fresh(cx).await?, 1, false),
    };
    conn.keep_transport_open();
    conn.queue(&head)?;
    // Go writes the header before wrapping the retry: a failed header write is the error.
    conn.flush().await?;
    let retry = reused.then(|| {
        let (core, env) = (core.clone(), cx.env.clone());
        Retry::new(Box::new(move || Box::pin(redial(core, env, head))))
    });
    Ok(Box::new(PooledStream::new(conn, pool, uses, retry)))
}

struct Retry {
    start: Option<Box<dyn FnOnce() -> Redial + Send>>,
    pending: Option<Redial>,
    /// Data was written or read, or the connection was replaced or answered: no retry.
    settled: bool,
}

impl Retry {
    fn new(start: Box<dyn FnOnce() -> Redial + Send>) -> Retry {
        Retry {
            start: Some(start),
            pending: None,
            settled: false,
        }
    }
}

fn connection_gone(err: &io::Error) -> bool {
    matches!(
        err.kind(),
        io::ErrorKind::UnexpectedEof
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::BrokenPipe
    )
}

/// A request on a pooled connection; dropping it returns a reusable connection to the pool.
pub(super) struct PooledStream {
    conn: Option<Conn>,
    pool: Weak<Pool>,
    uses: u8,
    retry: Option<Retry>,
}

impl PooledStream {
    fn new(conn: Conn, pool: &Arc<Pool>, uses: u8, retry: Option<Retry>) -> PooledStream {
        PooledStream {
            conn: Some(conn),
            pool: Arc::downgrade(pool),
            uses,
            retry,
        }
    }

    fn poll_redial(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let Some(retry) = self.retry.as_mut()
            && let Some(pending) = retry.pending.as_mut()
        {
            let fresh = ready!(pending.as_mut().poll(cx));
            retry.pending = None;
            self.conn = Some(fresh?);
            self.uses = 1;
        }
        Poll::Ready(Ok(()))
    }

    fn conn(&mut self) -> io::Result<&mut Conn> {
        self.conn
            .as_mut()
            .ok_or_else(|| io::ErrorKind::NotConnected.into())
    }

    fn settle(&mut self) {
        if let Some(retry) = self.retry.as_mut() {
            retry.settled = true;
            retry.start = None;
        }
    }
}

impl Drop for PooledStream {
    fn drop(&mut self) {
        let Some(conn) = self.conn.take() else {
            return;
        };
        if conn.reusable()
            && self.uses < MAX_USES
            && let Some(pool) = self.pool.upgrade()
        {
            pool.put(conn, self.uses);
        }
    }
}

impl AsyncRead for PooledStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            ready!(this.poll_redial(cx))?;
            let before = buf.filled().len();
            let conn = this.conn()?;
            let result = ready!(Pin::new(&mut *conn).poll_read(cx, buf));
            let answered = conn.answered();
            let Some(retry) = this.retry.as_mut().filter(|retry| !retry.settled) else {
                return Poll::Ready(result);
            };
            let got = buf.filled().len() > before;
            let gone = result.as_ref().err().is_some_and(connection_gone);
            if got || answered || !gone {
                this.settle();
                return Poll::Ready(result);
            }
            let Some(start) = retry.start.take() else {
                return Poll::Ready(result);
            };
            retry.settled = true;
            retry.pending = Some(start());
            this.conn = None;
        }
    }
}

impl AsyncWrite for PooledStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        ready!(this.poll_redial(cx))?;
        if !data.is_empty() {
            this.settle();
        }
        Pin::new(this.conn()?).poll_write(cx, data)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_redial(cx))?;
        Pin::new(this.conn()?).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_redial(cx))?;
        Pin::new(this.conn()?).poll_shutdown(cx)
    }
}

impl Stream for PooledStream {}

#[cfg(test)]
mod tests {
    use bytes::BytesMut;
    use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
    use tokio_util::sync::CancellationToken;
    use tokio_util::task::TaskTracker;

    use super::*;
    use crate::snell::frame::{Chunk, Opener, Scheme, Sealer};

    const PSK: &[u8] = b"psk";

    fn tasks() -> Tasks {
        Tasks::current(TaskTracker::new(), CancellationToken::new())
    }

    fn client() -> (Conn, DuplexStream) {
        let (client, server) = tokio::io::duplex(64 * 1024);
        let raw: BoxStream = Box::new(client);
        let mut conn = SnellStream::with_codecs(
            raw,
            Sealer::new(Scheme::V4, PSK),
            Opener::new(Scheme::V4, PSK),
        );
        conn.keep_transport_open();
        (conn, server)
    }

    struct Server {
        io: DuplexStream,
        opener: Opener,
        sealer: Sealer,
        input: BytesMut,
    }

    impl Server {
        fn new(io: DuplexStream) -> Server {
            Server {
                io,
                opener: Opener::new(Scheme::V4, PSK),
                sealer: Sealer::new(Scheme::V4, PSK),
                input: BytesMut::new(),
            }
        }

        /// Reads plaintext until a zero chunk (`true`) or until `want` bytes arrived.
        async fn read(&mut self, want: usize) -> (Vec<u8>, bool) {
            let mut plain = BytesMut::new();
            loop {
                while let Some(chunk) = self.opener.open(&mut self.input, &mut plain).unwrap() {
                    if matches!(chunk, Chunk::Zero) {
                        return (plain.to_vec(), true);
                    }
                }
                if plain.len() >= want {
                    return (plain.to_vec(), false);
                }
                let mut buf = [0u8; 4096];
                let n = self.io.read(&mut buf).await.unwrap();
                assert!(n > 0, "client closed the transport");
                self.input.extend_from_slice(&buf[..n]);
            }
        }

        async fn send(&mut self, data: &[u8], zero: bool) {
            let mut out = Vec::new();
            self.sealer.seal_stream(&mut out, data).unwrap();
            if zero {
                self.sealer.seal_zero(&mut out).unwrap();
            }
            self.io.write_all(&out).await.unwrap();
        }
    }

    async fn one_request(conn: &mut Conn, server: &mut Server, up: &[u8], down: &[u8]) {
        conn.queue(&[1, CONNECT_V2, 0, 1, b'a', 0, 80]).unwrap();
        conn.write_all(up).await.unwrap();
        conn.shutdown().await.unwrap();
        let (got, zero) = server.read(usize::MAX).await;
        assert!(zero);
        assert_eq!(&got[7..], up);
        let mut reply = vec![0u8];
        reply.extend_from_slice(down);
        server.send(&reply, true).await;
        let mut back = Vec::new();
        conn.read_to_end(&mut back).await.unwrap();
        assert_eq!(back, down);
    }

    #[tokio::test]
    async fn a_finished_request_leaves_the_connection_and_cipher_for_the_next() {
        let (mut conn, server) = client();
        let mut server = Server::new(server);
        one_request(&mut conn, &mut server, b"up1", b"down1").await;
        assert!(conn.reusable());
        conn.reset_for_reuse();
        one_request(&mut conn, &mut server, b"up2", b"down2").await;
        assert!(conn.reusable());
    }

    #[tokio::test]
    async fn a_transport_close_is_not_reusable() {
        let (mut conn, server) = client();
        let mut server = Server::new(server);
        conn.queue(&[1, CONNECT_V2, 0, 1, b'a', 0, 80]).unwrap();
        conn.shutdown().await.unwrap();
        server.read(usize::MAX).await;
        server.send(b"\0bye", false).await;
        drop(server);
        let mut back = Vec::new();
        conn.read_to_end(&mut back).await.unwrap();
        assert_eq!(back, b"bye");
        assert!(!conn.reusable());
    }

    #[tokio::test]
    async fn the_warm_up_sends_only_the_ping_and_checks_the_pong() {
        let (mut conn, server) = client();
        let mut server = Server::new(server);
        let serve = tokio::spawn(async move {
            let (ping, _) = server.read(3).await;
            assert_eq!(ping, [1, 0, 0]);
            server.send(&[1], false).await;
            server
        });
        conn.ping().await.unwrap();
        let mut server = serve.await.unwrap();
        one_request(&mut conn, &mut server, b"after", b"warm").await;

        let (mut conn, server) = client();
        let mut server = Server::new(server);
        let serve = tokio::spawn(async move {
            server.read(3).await;
            server.send(&[2], false).await;
            server
        });
        assert!(conn.ping().await.is_err());
        drop(serve.await.unwrap());
    }

    #[tokio::test]
    async fn the_pool_hands_back_a_live_connection_and_drops_a_closed_one() {
        let pool = Pool::new(tasks(), 0);
        let (conn, live) = client();
        pool.put(conn, 1);
        let (conn, closed) = client();
        pool.put(conn, 0);
        drop(closed);
        tokio::task::yield_now().await;
        let (_, uses) = pool.take().await.expect("the live connection");
        assert_eq!(uses, 1);
        assert!(pool.take().await.is_none());
        drop(live);
    }

    #[tokio::test]
    async fn a_connection_at_its_use_limit_is_not_pooled() {
        let pool = Pool::new(tasks(), 0);
        let (conn, _server) = client();
        pool.put(conn, MAX_USES);
        assert_eq!(pool.idle_count(), 0);
        let (conn, _server2) = client();
        pool.put(conn, 0);
        assert_eq!(pool.idle_count(), 1);
        pool.clear();
        assert_eq!(pool.idle_count(), 0);
    }

    #[tokio::test]
    async fn a_dropped_finished_request_returns_to_the_pool() {
        let pool = Pool::new(tasks(), 0);
        let (mut conn, server) = client();
        let mut server = Server::new(server);
        one_request(&mut conn, &mut server, b"x", b"y").await;
        drop(PooledStream::new(conn, &pool, 1, None));
        assert_eq!(pool.idle_count(), 1);
        let (conn, _) = client();
        drop(PooledStream::new(conn, &pool, 1, None));
        assert_eq!(pool.idle_count(), 1, "an unfinished request is not pooled");
    }

    #[tokio::test]
    async fn a_reused_connection_lost_before_the_reply_is_redialed_once() {
        let pool = Pool::new(tasks(), 0);
        let (mut stale, stale_server) = client();
        stale.queue(&[1, CONNECT_V2, 0, 1, b'a', 0, 80]).unwrap();
        stale.flush().await.unwrap();
        drop(stale_server);
        let (fresh, fresh_server) = client();
        let mut fresh_server = Server::new(fresh_server);
        let retry = Retry::new(Box::new(move || {
            Box::pin(async move { Ok::<_, io::Error>(fresh) })
        }));
        let mut stream = PooledStream::new(stale, &pool, 2, Some(retry));
        fresh_server.send(b"\0hello", true).await;
        let mut back = Vec::new();
        stream.read_to_end(&mut back).await.unwrap();
        assert_eq!(back, b"hello");
    }

    #[tokio::test]
    async fn no_redial_after_request_data_was_written() {
        let pool = Pool::new(tasks(), 0);
        let (mut stale, stale_server) = client();
        stale.queue(&[1, CONNECT_V2, 0, 1, b'a', 0, 80]).unwrap();
        stale.flush().await.unwrap();
        let retry = Retry::new(Box::new(|| {
            Box::pin(async { Err::<Conn, _>(io::Error::other("must not redial")) })
        }));
        let mut stream = PooledStream::new(stale, &pool, 2, Some(retry));
        stream.write_all(b"data").await.unwrap();
        drop(stale_server);
        let err = stream.read_to_end(&mut Vec::new()).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
    }
}
