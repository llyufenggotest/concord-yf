//! The dynamic `xhttp` / `Blackstone` node itself (Go `XHttp` in adapter/outbound/xhttp.go:
//! `DialContext`, `ListenPacketContext`, `transportSnapshot`, `dialStream`, `Close`).
//!
//! Building the node dials nothing. The first real connection fetches the control API through
//! the node's own dialer (its `dialer-proxy`, interface and mark), races the leaves and publishes
//! a generation; later connections reuse it for an hour (see `lazy.rs`). Each dial then goes the
//! way the generation's route says: the VLESS or SS delegate, or the Blackstone transport to the
//! leaf's `server:port`. A VLESS delegate's failure is reported only in Go's closed vocabulary.

use std::io;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, UNIX_EPOCH};

use async_trait::async_trait;
use concord_common::{
    Address, BoxStream, CoreError, DialCx, DialEnv, Initiator, Outbound, OutboundInfo, PacketBuf, PacketSession,
};
use concord_config::proxy::{BlackstoneOpts, CommonOpts, ProxyDef};

use super::control::RealConfig;
use super::delegate::{Generation, Parent, Route, prepare};
use super::lazy::{InitFuture, Lazy};
use super::transport::{self, Client};
use super::{api, fetch};
use crate::addr_codec::UOT;
use crate::ctx::{BuildCtx, BuildError};
use crate::dgram::{Encoder, Opener, UdpRelay};
use crate::node::{Egress, resolve_server};

/// Go `dialStream`: the head write is bounded by 10s or the caller's deadline.
const HEAD_WRITE: Duration = Duration::from_secs(10);

/// Go `tcpProbeDelay`: 0 means failed or no history and 65535 an unavailable node, so a probe
/// reports neither.
fn probe_delay(elapsed: Duration) -> u16 {
    u16::try_from(elapsed.as_millis().clamp(1, 65534)).unwrap_or(65534)
}

/// What the node and its fetch share.
pub(crate) struct Shared {
    name: String,
    common: CommonOpts,
    opts: BlackstoneOpts,
    egress: Egress,
    ctx: BuildCtx,
    /// The environment of the first dial, when the node was built outside an engine.
    env: OnceLock<DialEnv>,
}

impl Shared {
    fn env(&self) -> Option<&DialEnv> {
        self.ctx.underlay.env().or_else(|| self.env.get())
    }

    fn bind(&self, env: &DialEnv) {
        if self.env().is_none() {
            let _ = self.env.set(env.clone());
        }
    }

    /// Go `initialize`: fetch, keyword filter, VLESS proofs, race, route.
    async fn initialize(self: Arc<Self>) -> io::Result<Generation> {
        let env = self
            .env()
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotConnected, "blackstone: node has no network environment"))?;
        let cx = DialCx::new(env, Initiator::Proxy, None);
        let (cx, egress) = (&cx, &self.egress);
        let dial = move |addr: Address| async move { egress.dial(cx, &addr).await };
        let device = api::device_pair(Some(self.opts.device_id.as_str()), Some(self.opts.device_name.as_str()));
        let now = (self.ctx.clock)().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
        let request = api::request(&self.opts.node_id, &self.opts.password, device, now);
        let exact = device.is_some().then_some(&self.ctx);
        let all = fetch::fetch(&dial, &self.ctx.trust, &self.ctx.tasks, &request, exact, fetch::BUDGET).await?;
        let parent = Parent { name: &self.name, common: &self.common, device: device.is_some() };
        prepare(all, &parent, &self.ctx, &dial).await
    }

    /// Go `TCPProbe`: one TCP connection to the configured `server:port`, closed at once. It
    /// neither fetches nor waits for a generation, and goes past `dialer-proxy`.
    async fn tcp_probe(&self, cx: &DialCx<'_>) -> io::Result<u16> {
        let start = tokio::time::Instant::now();
        let target = Address::new(&self.opts.server, self.opts.port);
        drop(self.egress.dial_bypassing(cx, &target).await?);
        Ok(probe_delay(start.elapsed()))
    }

    /// Go `dialStream`: the destination is checked before dialing, and the head goes out at once.
    async fn dial_stream(
        &self,
        cx: &DialCx<'_>,
        best: &RealConfig,
        client: &Arc<Client>,
        dst: &Address,
    ) -> io::Result<BoxStream> {
        transport::address(dst)?;
        let raw = self.egress.dial(cx, &server(best)?).await?;
        let limit = cx.remaining().map_or(HEAD_WRITE, |left| left.min(HEAD_WRITE));
        match tokio::time::timeout(limit, client.connect(raw, dst)).await {
            Ok(opened) => opened,
            Err(_) => Err(io::Error::new(io::ErrorKind::TimedOut, "blackstone: head write timed out")),
        }
    }
}

/// Go `net.JoinHostPort(best.Server, best.Port)`.
fn server(best: &RealConfig) -> io::Result<Address> {
    let port = best
        .port
        .parse::<u16>()
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "blackstone: invalid port"))?;
    Ok(Address::new(&best.server, port))
}

/// Go `blackstoneVlessError`: stage and class only, never the endpoint or the cause.
fn vless_failure(stage: &str, err: &io::Error) -> io::Error {
    let class = match err.kind() {
        io::ErrorKind::TimedOut => "deadline",
        _ => "failure",
    };
    io::Error::new(err.kind(), format!("blackstone vless stage={stage} class={class}"))
}

/// Go `PacketConn` of `transport/blackstone`: the auth is the generation's as the session opens.
struct Datagrams {
    client: Arc<Client>,
    auth: Vec<u8>,
}

impl Encoder for Datagrams {
    fn headroom(&self) -> usize {
        0
    }

    fn encode(&self, pkt: &mut PacketBuf, dst: &Address) -> io::Result<()> {
        let sealed = self.client.seal(&self.auth, dst, pkt.as_slice())?;
        pkt.clear();
        pkt.extend_from_slice(&sealed);
        Ok(())
    }
}

impl Opener for Datagrams {
    fn open(&self, pkt: &mut PacketBuf) -> io::Result<Address> {
        let (source, payload) = self.client.open(pkt.as_slice())?;
        pkt.clear();
        pkt.extend_from_slice(&payload);
        Ok(source)
    }
}

pub(crate) struct Blackstone {
    info: OutboundInfo,
    shared: Arc<Shared>,
    lazy: Lazy<Generation>,
}

impl Blackstone {
    /// Waits for a current generation, within the caller's deadline (Go `lazyInit`).
    async fn generation(&self, cx: &DialCx<'_>) -> io::Result<Arc<Generation>> {
        self.shared.bind(cx.env);
        let ensure = self.lazy.ensure();
        match cx.remaining() {
            Some(left) => match tokio::time::timeout(left, ensure).await {
                Ok(done) => done?,
                Err(_) => return Err(io::Error::new(io::ErrorKind::TimedOut, "context deadline exceeded")),
            },
            None => ensure.await?,
        }
        self.lazy.snapshot()
    }

    fn unsupported(&self) -> io::Error {
        CoreError::UdpUnsupported(self.info.name.to_string()).into()
    }
}

fn client_of(generation: &Generation) -> io::Result<Arc<Client>> {
    generation
        .client()
        .unwrap_or_else(|| Err(io::Error::other("blackstone: generation has no transport")))
}

#[async_trait]
impl Outbound for Blackstone {
    fn info(&self) -> &OutboundInfo {
        &self.info
    }

    fn underlay(&self) -> concord_common::Underlay<'_> {
        self.shared.egress.underlay()
    }

    async fn tcp_probe(&self, cx: &DialCx<'_>) -> Option<io::Result<u16>> {
        Some(self.shared.tcp_probe(cx).await)
    }

    async fn connect(&self, cx: &DialCx<'_>, dst: &Address) -> io::Result<BoxStream> {
        let generation = self.generation(cx).await?;
        match &generation.route {
            Route::Vless(vless) => vless.connect(cx, dst).await.map_err(|err| vless_failure("data-tcp", &err)),
            Route::Ss(ss) => ss.connect(cx, dst).await,
            Route::Transport(_) => {
                let client = client_of(&generation)?;
                self.shared.dial_stream(cx, &generation.best, &client, dst).await
            }
        }
    }

    async fn associate(&self, cx: &DialCx<'_>, hint: &Address) -> io::Result<Arc<dyn PacketSession>> {
        let generation = self.generation(cx).await?;
        if let Some(delegate) = generation.delegate() {
            if !delegate.info().udp {
                return Err(self.unsupported());
            }
            return match &generation.route {
                Route::Vless(_) => delegate.associate(cx, hint).await.map_err(|err| vless_failure("data-udp", &err)),
                Route::Ss(_) | Route::Transport(_) => delegate.associate(cx, hint).await,
            };
        }
        let best = &generation.best;
        if !best.udp {
            return Err(self.unsupported());
        }
        let client = client_of(&generation)?;
        if best.udp_over_tcp {
            let version = best.udp_over_tcp_version;
            if version > 2 {
                return Err(io::Error::new(io::ErrorKind::InvalidInput, "blackstone: unsupported UOT version"));
            }
            let stream = self.shared.dial_stream(cx, best, &client, &crate::uot::destination(version)).await?;
            return crate::uot::session_with(stream, version, hint, &self.shared.ctx.tasks, UOT);
        }
        let relay = resolve_server(cx, &server(best)?, self.shared.egress.version()).await?;
        let codec = Datagrams { auth: client.datagram_auth(), client };
        Ok(Arc::new(UdpRelay::open(&self.shared.egress, cx, relay, codec, None).await?))
    }
}

impl Drop for Blackstone {
    /// Go `Close`: the running fetch stops and every generation is let go.
    fn drop(&mut self) {
        drop(self.lazy.close());
    }
}

/// The node with `init` as its fetch.
pub(crate) fn assemble<I, F>(def: &ProxyDef, opts: &BlackstoneOpts, ctx: &BuildCtx, init: I) -> Blackstone
where
    I: FnOnce(Arc<Shared>) -> F,
    F: Fn() -> InitFuture<Generation> + Send + Sync + 'static,
{
    let egress = Egress::new(&def.name, &def.common);
    // Go `NewXHttp` sets `UDP: true`; whether the selected leaf carries UDP shows on associate.
    let info = egress.info(def.kind.outbound_kind(), &opts.server, opts.port, true);
    let shared = Arc::new(Shared {
        name: def.name.clone(),
        common: def.common.clone(),
        opts: opts.clone(),
        egress,
        ctx: ctx.clone(),
        env: OnceLock::new(),
    });
    let lazy = Lazy::new(ctx.tasks.clone(), init(shared.clone()));
    Blackstone { info, shared, lazy }
}

fn production(shared: Arc<Shared>) -> impl Fn() -> InitFuture<Generation> + Send + Sync + 'static {
    move || -> InitFuture<Generation> { Box::pin(shared.clone().initialize()) }
}

/// Go `NewXHttp`: never fails and never dials.
pub(crate) fn build(def: &ProxyDef, opts: &BlackstoneOpts, ctx: &BuildCtx) -> Result<Arc<dyn Outbound>, BuildError> {
    Ok(Arc::new(assemble(def, opts, ctx, production)))
}

#[cfg(test)]
#[path = "node_tests.rs"]
mod tests;
