//! FlClashYF Oppa: TLS to the server, then `token cmd` (cmd 1 TCP, 2 UDP). TCP appends the
//! SOCKS-format target; UDP carries `[u16 len][src][dst][payload]` frames, addresses in
//! SOCKS format and the source `0.0.0.0:0` on the way out. Matches `transport/oppa` in the
//! FlClashYF Go fork.

use std::io;
use std::sync::Arc;

use async_trait::async_trait;
use concord_common::{
    Address, BoxStream, DialCx, Outbound, OutboundInfo, PacketBuf, PacketSession,
};
use concord_config::proxy::{OppaOpts, ProxyDef};

use crate::addr_codec::{MAX_ADDR_LEN, SOCKS};
use crate::ctx::{BuildCtx, BuildError};
use crate::dgram::{Decoded, Decoder, Encoder, StreamSession};
use crate::lazy::{HeadFirst, Kick};
use crate::link::simple_link;
use crate::node::Link;

const CMD_TCP: u8 = 1;
const CMD_UDP: u8 = 2;
const MAX_TOKEN: usize = 4096;
const MAX_FRAME: usize = 65535;

struct Oppa {
    info: OutboundInfo,
    link: Link,
    token: Vec<u8>,
}

fn session_header(token: &[u8], command: u8) -> Vec<u8> {
    let mut out = Vec::with_capacity(token.len() + 1 + MAX_ADDR_LEN);
    out.extend_from_slice(token);
    out.push(command);
    out
}

fn tcp_header(token: &[u8], dst: &Address) -> io::Result<Vec<u8>> {
    let mut out = session_header(token, CMD_TCP);
    SOCKS.write(dst, &mut out)?;
    Ok(out)
}

#[async_trait]
impl Outbound for Oppa {
    fn info(&self) -> &OutboundInfo {
        &self.info
    }

    fn underlay(&self) -> concord_common::Underlay<'_> {
        self.link.egress.underlay()
    }

    async fn connect(&self, cx: &DialCx<'_>, dst: &Address) -> io::Result<BoxStream> {
        let stream = self.link.open(cx).await?;
        let head = tcp_header(&self.token, dst)?;
        Ok(Box::new(Kick::new(HeadFirst::new(stream, head))))
    }

    async fn associate(
        &self,
        cx: &DialCx<'_>,
        hint: &Address,
    ) -> io::Result<Arc<dyn PacketSession>> {
        let stream = self.link.open(cx).await?;
        let head = session_header(&self.token, CMD_UDP);
        Ok(Arc::new(StreamSession::new(
            Box::new(Kick::new(HeadFirst::new(stream, head))),
            OppaFrames,
            OppaFrames,
            hint.clone(),
            self.link.tasks(),
        )))
    }
}

pub(crate) struct OppaFrames;

const UNSPECIFIED: [u8; 7] = [1, 0, 0, 0, 0, 0, 0];

impl Encoder for OppaFrames {
    fn headroom(&self) -> usize {
        2 + UNSPECIFIED.len() + MAX_ADDR_LEN
    }

    fn encode(&self, pkt: &mut PacketBuf, dst: &Address) -> io::Result<()> {
        let addr_len = SOCKS.len(dst);
        let body = UNSPECIFIED.len() + addr_len + pkt.len();
        if body > MAX_FRAME {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Oppa UDP frame exceeds 65535 bytes",
            ));
        }
        SOCKS.write_into(dst, pkt.prepend(addr_len))?;
        pkt.prepend(UNSPECIFIED.len()).copy_from_slice(&UNSPECIFIED);
        let len = u16::try_from(body).map_err(|_| io::Error::other("frame too long"))?;
        pkt.prepend(2).copy_from_slice(&len.to_be_bytes());
        Ok(())
    }
}

impl Decoder for OppaFrames {
    fn decode(&mut self, input: &mut [u8]) -> io::Result<Decoded> {
        let Some(&[hi, lo]) = input.get(..2) else {
            return Ok(Decoded::NeedMore);
        };
        let len = usize::from(u16::from_be_bytes([hi, lo]));
        let Some(body) = input.get(2..2 + len) else {
            return Ok(Decoded::NeedMore);
        };
        let bad = || io::Error::new(io::ErrorKind::InvalidData, "short Oppa UDP frame");
        let (_, src_len) = SOCKS.parse(body)?.ok_or_else(bad)?;
        let rest = body.get(src_len..).ok_or_else(bad)?;
        let (dst, dst_len) = SOCKS.parse(rest)?.ok_or_else(bad)?;
        let start = 2 + src_len + dst_len;
        Ok(Decoded::Packet {
            addr: Some(dst),
            payload: start..2 + len,
            consumed: 2 + len,
        })
    }
}

pub(crate) fn build(
    def: &ProxyDef,
    opts: &OppaOpts,
    ctx: &BuildCtx,
) -> Result<Arc<dyn Outbound>, BuildError> {
    if opts.password.is_empty() || opts.password.len() > MAX_TOKEN {
        return Err(BuildError::invalid(
            "Oppa password must contain 1-4096 UTF-8 bytes",
        ));
    }
    let mut tls = opts.tls.clone();
    tls.enabled = true;
    let link = simple_link(def, &opts.server, opts.port, &tls, ctx)?;
    Ok(Arc::new(Oppa {
        info: link.egress.info(
            def.kind.outbound_kind(),
            &opts.server,
            opts.port,
            def.common.udp,
        ),
        link,
        token: opts.password.as_bytes().to_vec(),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Expected bytes are the Go `transport/oppa` output (golden/oppa.txt).
    #[test]
    fn headers_match_the_go_wire() {
        assert_eq!(
            hex::encode(tcp_header(b"tok", &Address::new("example.com", 443)).unwrap()),
            "746f6b01030b6578616d706c652e636f6d01bb"
        );
        assert_eq!(
            hex::encode(tcp_header(b"tok", &Address::new("1.2.3.4", 80)).unwrap()),
            "746f6b0101010203040050"
        );
        assert_eq!(
            hex::encode(tcp_header(b"t", &Address::new("::1", 53)).unwrap()),
            "740104000000000000000000000000000000010035"
        );
        assert_eq!(session_header(b"tok", CMD_UDP), b"tok\x02");
    }

    #[test]
    fn udp_frames_round_trip() {
        let dst = Address::new("8.8.8.8", 53);
        let mut pkt = PacketBuf::with_headroom(OppaFrames.headroom());
        pkt.extend_from_slice(b"dns");
        OppaFrames.encode(&mut pkt, &dst).unwrap();
        let mut wire = pkt.as_slice().to_vec();
        assert_eq!(
            hex::encode(&wire),
            "00110100000000000001080808080035646e73"
        );
        let Decoded::Packet {
            addr,
            payload,
            consumed,
        } = OppaFrames.decode(&mut wire).unwrap()
        else {
            panic!("expected a packet");
        };
        assert_eq!(addr, Some(dst));
        assert_eq!(&wire[payload], b"dns");
        assert_eq!(consumed, wire.len());
        assert!(matches!(
            OppaFrames.decode(&mut wire.clone()[..5]),
            Ok(Decoded::NeedMore)
        ));
    }
}
