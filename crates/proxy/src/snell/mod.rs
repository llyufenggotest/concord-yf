mod codec;
mod frame;
mod identity;
mod oix;
mod pool;
mod stream;
mod udp;
mod v6;
mod v6_frame;
mod v6_profile;

#[cfg(test)]
mod tests;
#[cfg(test)]
mod v6_tests;

use std::io;
use std::sync::Arc;

use async_trait::async_trait;
use concord_common::{Address, BoxStream, DialCx, Outbound, OutboundInfo, PacketSession};
use concord_config::proxy::{ProxyDef, SnellOpts};
use concord_transport::{Layer, ObfsMode, ObfsOptions, TransportStack};
use tokio::io::AsyncWriteExt;

#[cfg(feature = "server")]
pub(crate) use self::codec::{Decode, Encode};
#[cfg(feature = "server")]
pub(crate) use self::frame::{Chunk, MAX_CHUNK, Opener};
#[cfg(not(feature = "server"))]
use self::frame::Opener;
pub(crate) use self::frame::{Scheme, Sealer};
use self::stream::SnellStream;
#[cfg(feature = "server")]
pub(crate) use self::stream::{READ_CHUNK, REPLY_ERROR, REPLY_TUNNEL};
pub(crate) use self::udp::SnellPackets;
#[cfg(feature = "server")]
pub(crate) use self::v6_frame::{Mode as V6Mode, Opener as V6Opener, Sealer as V6Sealer};
#[cfg(all(test, feature = "server"))]
pub(crate) use self::v6_profile::Profile as V6Profile;
use crate::ctx::{BuildCtx, BuildError};
use crate::link::shadow_tls_layer;
use crate::node::Link;

pub(crate) const PROTOCOL: u8 = 1;
#[cfg(feature = "server")]
pub(crate) const PING: u8 = 0;
#[cfg(feature = "server")]
pub(crate) const PONG: u8 = 1;
pub(crate) const CONNECT: u8 = 1;
pub(crate) const CONNECT_V2: u8 = 5;
pub(crate) const UDP: u8 = 6;

struct Snell {
    info: OutboundInfo,
    core: Arc<Core>,
    reuse: bool,
    /// FlClashYF Oix v4 reuse: idle connections, preconnect and the reused-connection redial.
    pool: Option<Arc<pool::Pool>>,
}

/// What dials one server connection; shared with the pool's background dials.
struct Core {
    link: Link,
    psk: Vec<u8>,
    version: u32,
    oix: Option<oix::OixDial>,
    /// An identity session answers the warm-up ping and stays open (Go `Warmup`).
    identity_ping: bool,
}

impl Core {
    async fn open(&self, cx: &DialCx<'_>) -> io::Result<(BoxStream, Option<identity::Identity>)> {
        match &self.oix {
            Some(oix) => oix.open(&self.link, cx, &self.psk).await,
            None => Ok((self.link.open(cx).await?, None)),
        }
    }

    fn scheme(&self) -> Scheme {
        match self.version {
            1 => Scheme::Chacha,
            2 | 3 => Scheme::Aes,
            _ => Scheme::V4,
        }
    }

    fn sealer(&self, identity: Option<identity::Identity>) -> Sealer {
        let sealer = Sealer::new(self.scheme(), &self.psk);
        match identity {
            Some(identity) => sealer.with_identity(identity),
            None => sealer,
        }
    }

    async fn fresh(&self, cx: &DialCx<'_>) -> io::Result<SnellStream<BoxStream>> {
        let (raw, identity) = self.open(cx).await?;
        Ok(SnellStream::with_codecs(
            raw,
            self.sealer(identity),
            Opener::new(self.scheme(), &self.psk),
        ))
    }
}

fn request(dst: &Address, command: u8) -> io::Result<Vec<u8>> {
    let host = match dst {
        Address::Domain(host, _) => host.to_string(),
        Address::Socket(addr) => addr.ip().to_string(),
    };
    let len = u8::try_from(host.len()).map_err(|_| io::Error::other("snell host too long"))?;
    let mut head = vec![PROTOCOL, command, 0, len];
    head.extend_from_slice(host.as_bytes());
    head.extend_from_slice(&dst.port().to_be_bytes());
    Ok(head)
}

#[async_trait]
impl Outbound for Snell {
    fn info(&self) -> &OutboundInfo {
        &self.info
    }

    fn underlay(&self) -> concord_common::Underlay<'_> {
        self.core.link.egress.underlay()
    }

    fn reset_sessions(&self) {
        if let Some(pool) = &self.pool {
            pool.clear();
        }
    }

    fn link_changed(&self) {
        self.reset_sessions();
    }

    async fn connect(&self, cx: &DialCx<'_>, dst: &Address) -> io::Result<BoxStream> {
        if let Some(pool) = &self.pool {
            return pool::connect(pool, &self.core, cx, dst).await;
        }
        let mut stream = self.core.fresh(cx).await?;
        let command = if self.core.version == 2 || self.reuse {
            CONNECT_V2
        } else {
            stream.without_end_chunk();
            CONNECT
        };
        stream.queue(&request(dst, command)?)?;
        stream.flush().await?;
        Ok(Box::new(stream))
    }

    async fn associate(
        &self,
        cx: &DialCx<'_>,
        _hint: &Address,
    ) -> io::Result<Arc<dyn PacketSession>> {
        if self.core.version < 3 {
            return Err(io::Error::other("unsupport UDP version"));
        }
        let (mut raw, identity) = self.core.open(cx).await?;
        let scheme = self.core.scheme();
        let mut sealer = self.core.sealer(identity);
        let mut head = Vec::new();
        sealer.seal_chunk(&mut head, &[PROTOCOL, UDP, 0])?;
        raw.write_all(&head).await?;
        raw.flush().await?;
        let session = SnellPackets::new(raw, scheme, &self.core.psk, sealer, self.core.link.tasks());
        if scheme == Scheme::V4 {
            session.read_reply().await?;
        }
        Ok(Arc::new(session))
    }
}

enum Version {
    Legacy(u32),
    V6(v6_frame::Mode),
}

fn validate(opts: &SnellOpts, udp: bool) -> Result<Version, BuildError> {
    if opts.userkey.len() > 255 {
        return Err(BuildError::invalid(
            "snell userkey must be at most 255 bytes",
        ));
    }
    if opts.version != 6 && (!opts.mode.is_empty() || !opts.userkey.is_empty()) {
        return Err(BuildError::invalid(
            "snell mode and userkey are only supported on version 6",
        ));
    }
    let version = match opts.version {
        0 => 1,
        5 => 4,
        other => other,
    };
    match version {
        1 | 2 => {
            if udp {
                return Err(BuildError::invalid(format!(
                    "snell version {version} not support UDP"
                )));
            }
        }
        3 | 4 => {}
        6 => {
            let mode = v6_frame::Mode::new(&opts.psk, &opts.mode)
                .map_err(|err| BuildError::invalid(err.to_string()))?;
            if matches!(opts.obfs_mode.as_str(), "tls" | "http") {
                return Err(BuildError::invalid(format!(
                    "snell version 6 does not support obfs mode {}",
                    opts.obfs_mode
                )));
            }
            return Ok(Version::V6(mode));
        }
        other => {
            return Err(BuildError::invalid(format!("snell version error: {other}")));
        }
    }
    Ok(Version::Legacy(version))
}

pub(crate) fn build(
    def: &ProxyDef,
    opts: &SnellOpts,
    ctx: &BuildCtx,
) -> Result<Arc<dyn Outbound>, BuildError> {
    let version = validate(opts, def.common.udp)?;
    let mut transport_host = opts.server.clone();
    let layers = match opts.obfs_mode.as_str() {
        "" => Vec::new(),
        mode @ ("tls" | "http") => vec![Layer::SimpleObfs(ObfsOptions {
            mode: if mode == "tls" {
                ObfsMode::Tls
            } else {
                ObfsMode::Http
            },
            host: if opts.obfs_host.is_empty() {
                "bing.com".to_string()
            } else {
                opts.obfs_host.clone()
            },
            port: opts.port.to_string(),
            clock: ctx.clock.clone(),
        })],
        "shadow-tls" => {
            let plugin = opts
                .shadow_tls
                .as_ref()
                .ok_or_else(|| BuildError::invalid("snell shadow-tls options are missing"))?;
            transport_host = plugin.host.clone();
            vec![shadow_tls_layer(plugin, &opts.client_fingerprint, ctx)?]
        }
        "jls" => {
            let plugin = opts
                .jls
                .as_ref()
                .ok_or_else(|| BuildError::invalid("snell jls options are missing"))?;
            transport_host = plugin.host.clone();
            vec![crate::link::jls_layer(
                plugin,
                &opts.client_fingerprint,
                ctx,
            )?]
        }
        "ech-tls" => Vec::new(),
        "restls" => {
            return Err(BuildError::unsupported(format!(
                "snell obfs mode {} is not implemented yet",
                opts.obfs_mode
            )));
        }
        other => {
            return Err(BuildError::invalid(format!(
                "snell obfs mode error: {other}"
            )));
        }
    };
    let link = Link {
        stack: TransportStack::new(layers, ctx.tasks.clone()),
        transport_host,
        ..Link::plain(def, &opts.server, opts.port, &ctx.tasks)
    };
    let info = link.egress.info(
        def.kind.outbound_kind(),
        &opts.server,
        opts.port,
        def.common.udp,
    );
    let psk = opts.psk.as_bytes().to_vec();
    Ok(match version {
        Version::V6(mode) => Arc::new(v6::SnellV6 {
            info,
            link,
            psk,
            userkey: opts.userkey.as_bytes().to_vec(),
            mode,
            reuse: opts.reuse,
        }),
        Version::Legacy(version) => {
            let reuse = version == 2 || (version == 4 && opts.reuse);
            let pooled = opts.oix && version == 4 && reuse;
            let preconnect = opts.ech_tls.as_ref().map_or(0, |tls| tls.preconnect);
            Arc::new(Snell {
                info,
                core: Arc::new(Core {
                    link,
                    psk,
                    version,
                    oix: oix::OixDial::build(opts, version, ctx)?,
                    identity_ping: version == 4 && opts.identity == Some(true),
                }),
                reuse,
                pool: pooled.then(|| pool::Pool::new(ctx.tasks.clone(), preconnect)),
            })
        }
    })
}
