//! FlClashYF private VLESS wire modes, selected by an exact UUID suffix.
//!
//! Byte-identical to the Go `transport/vless` fork (golden vectors in the tests):
//! - `#x365`: `"X365" 01 cmd uuid [port atyp addr]`, reply `"X365" ?`.
//! - `#juzi` (any case): standard header with `HMAC-SHA256("hello_pidun", 00||uuid)[..8]`
//!   after the UUID.
//! - `#pure` (any case): `a1 uuid 00 01 port atyp addr`, TCP only, no IPv6, reply `a1 00`,
//!   TLS 1.3 + WebSocket `/websocket` + ALPN http/1.1 only.
//! - `#blackstone` (exact lowercase, one `#`): standard header followed by
//!   `[md5(uuid) if e] || H`; the reply may carry a replacement `H`.

use std::io;
use std::pin::Pin;
use std::sync::{Arc, RwLock};
use std::task::{Context, Poll, ready};

use concord_common::Address;
use concord_common::layered::{HeadRead, ReadLayer};
use hmac::{Hmac, Mac};
use sha2::Sha256;
use tokio::io::{AsyncRead, ReadBuf};

use super::{CMD_MUX, CMD_TCP};
use crate::addr_codec::VMESS;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Mode {
    Standard,
    X365,
    Juzi,
    Pure,
    Blackstone(Arc<BlackstoneState>),
}

#[derive(Debug)]
pub(crate) struct BlackstoneState {
    extension: bool,
    h: RwLock<Vec<u8>>,
}

impl PartialEq for BlackstoneState {
    fn eq(&self, other: &Self) -> bool {
        std::ptr::eq(self, other)
    }
}

impl Eq for BlackstoneState {}

impl BlackstoneState {
    fn snapshot(&self) -> Vec<u8> {
        self.h.read().map(|h| h.clone()).unwrap_or_default()
    }

    fn replace(&self, h: Vec<u8>) {
        if let Ok(mut slot) = self.h.write() {
            *slot = h;
        }
    }
}

pub(crate) struct Parsed {
    pub(crate) id: String,
    pub(crate) mode: Mode,
}

fn err(text: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, text.to_string())
}

fn canonical_uuid(value: &str) -> bool {
    let b = value.as_bytes();
    b.len() == 36
        && [8, 13, 18, 23].iter().all(|i| b.get(*i) == Some(&b'-'))
        && value.chars().filter(|c| *c != '-').all(|c| c.is_ascii_hexdigit())
        && value.chars().filter(|c| *c == '-').count() == 4
}

fn compact_uuid(value: &str) -> bool {
    value.len() == 32 && value.chars().all(|c| c.is_ascii_hexdigit())
}

fn ends_with_ignore_case(value: &str, suffix: &str) -> bool {
    value.len() >= suffix.len()
        && value
            .get(value.len() - suffix.len()..)
            .is_some_and(|tail| tail.eq_ignore_ascii_case(suffix))
}

/// The Go `parsePrivateUUID` plus the E/H requirements of `NewClientWithBlackstoneOptions`.
pub(crate) fn parse(value: &str, e: bool, h: &str) -> io::Result<Parsed> {
    let lower = value.to_ascii_lowercase();
    if lower.contains("#blackstone") {
        let Some(id) = value.strip_suffix("#blackstone").filter(|_| value.matches('#').count() == 1)
        else {
            return Err(err("Blackstone: one exact lowercase suffix required"));
        };
        if !canonical_uuid(id) && !compact_uuid(id) {
            return Err(err("Blackstone: canonical or 32-hex UUID required"));
        }
        if h.is_empty() {
            return Err(err("Blackstone: H is required"));
        }
        let h = hex::decode(h).map_err(|_| err("Blackstone: H must be valid hexadecimal"))?;
        return Ok(Parsed {
            id: id.to_string(),
            mode: Mode::Blackstone(Arc::new(BlackstoneState {
                extension: e,
                h: RwLock::new(h),
            })),
        });
    }
    if lower.contains("#pure") {
        let head = value.get(..value.len().saturating_sub(5)).unwrap_or_default();
        if !lower.ends_with("#pure") || head.to_ascii_lowercase().contains("#juzi") || head.contains("#x365")
        {
            return Err(err("private protocol markers must be one exact suffix"));
        }
        if !canonical_uuid(head) {
            return Err(err("Pure: canonical UUID required"));
        }
        return Ok(Parsed {
            id: head.to_string(),
            mode: Mode::Pure,
        });
    }
    let mut matched = None;
    if lower.contains("#juzi") {
        if !ends_with_ignore_case(value, "#juzi") {
            return Err(err("private protocol markers must be one exact suffix"));
        }
        matched = Some((5, Mode::Juzi));
    }
    if value.contains("#x365") {
        if matched.is_some() || !value.ends_with("#x365") {
            return Err(err("private protocol markers must be one exact suffix"));
        }
        matched = Some((5, Mode::X365));
    }
    Ok(match matched {
        Some((len, mode)) => Parsed {
            id: value.get(..value.len() - len).unwrap_or_default().to_string(),
            mode,
        },
        None => Parsed {
            id: value.to_string(),
            mode: Mode::Standard,
        },
    })
}

pub(crate) fn pure_uuid(id: &str) -> [u8; 16] {
    let mut out = [0u8; 16];
    if let Ok(raw) = hex::decode(id.replace('-', "")) {
        out.iter_mut().zip(raw).for_each(|(slot, byte)| *slot = byte);
    }
    out
}

fn write_target(out: &mut Vec<u8>, command: u8, dst: &Address) -> io::Result<()> {
    if command != CMD_MUX {
        VMESS.write(dst, out)?;
    }
    Ok(())
}

pub(crate) fn x365_header(user: &[u8; 16], command: u8, dst: &Address) -> io::Result<Vec<u8>> {
    let mut out = Vec::with_capacity(64);
    out.extend_from_slice(b"X365\x01");
    out.push(command);
    out.extend_from_slice(user);
    write_target(&mut out, command, dst)?;
    Ok(out)
}

pub(crate) fn juzi_tag(user: &[u8; 16]) -> [u8; 8] {
    let mut tag = [0u8; 8];
    let Ok(mut mac) = <Hmac<Sha256> as hmac::digest::KeyInit>::new_from_slice(b"hello_pidun") else {
        return tag;
    };
    mac.update(&[0]);
    mac.update(user);
    tag.copy_from_slice(mac.finalize().into_bytes().get(..8).unwrap_or(&[0; 8]));
    tag
}

/// Inserts the juzi tag after the version byte and UUID of a standard header.
pub(crate) fn juzi_header(standard: Vec<u8>, user: &[u8; 16]) -> Vec<u8> {
    let mut out = Vec::with_capacity(standard.len() + 8);
    out.extend_from_slice(standard.get(..17).unwrap_or_default());
    out.extend_from_slice(&juzi_tag(user));
    out.extend_from_slice(standard.get(17..).unwrap_or_default());
    out
}

pub(crate) fn pure_header(user: &[u8; 16], command: u8, dst: &Address) -> io::Result<Vec<u8>> {
    if command != CMD_TCP {
        return Err(err("Pure: TCP-only destination required"));
    }
    if let Address::Socket(addr) = dst
        && addr.is_ipv6()
    {
        return Err(err("Pure: IPv6 destination unsupported"));
    }
    if dst.port() == 0 {
        return Err(err("Pure: TCP-only destination required"));
    }
    let mut out = Vec::with_capacity(64);
    out.push(0xa1);
    out.extend_from_slice(user);
    out.extend_from_slice(&[0, CMD_TCP]);
    VMESS.write(dst, &mut out)?;
    Ok(out)
}

/// Appends the Blackstone private header captured at the first write.
pub(crate) fn blackstone_header(
    mut standard: Vec<u8>,
    user: &[u8; 16],
    state: &BlackstoneState,
) -> Vec<u8> {
    if state.extension {
        standard.extend_from_slice(&<md5::Md5 as md5::Digest>::digest(user));
    }
    standard.extend_from_slice(&state.snapshot());
    standard
}

/// Reads the X365 or Pure fixed reply.
pub(crate) fn fixed_reply<S>(inner: S, mode: &Mode) -> HeadRead<S, FixedReply> {
    let expect: &'static [u8] = match mode {
        Mode::X365 => b"X365",
        _ => &[0xa1, 0],
    };
    let len = if matches!(mode, Mode::X365) { 5 } else { 2 };
    HeadRead::new(
        inner,
        FixedReply {
            buf: [0; 5],
            have: 0,
            len,
            expect,
            done: false,
        },
    )
}

pub(crate) struct FixedReply {
    buf: [u8; 5],
    have: usize,
    len: usize,
    expect: &'static [u8],
    done: bool,
}

impl ReadLayer for FixedReply {
    fn poll_read<R: AsyncRead + Unpin + ?Sized>(
        &mut self,
        io: &mut R,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        while !self.done {
            let rest = self.buf.get_mut(self.have..self.len).unwrap_or_default();
            let mut read = ReadBuf::new(rest);
            ready!(Pin::new(&mut *io).poll_read(cx, &mut read))?;
            let n = read.filled().len();
            if n == 0 {
                return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
            }
            self.have += n;
            if self.have == self.len {
                if self.buf.get(..self.expect.len()) != Some(self.expect) {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        if self.len == 5 {
                            "invalid x365 response header"
                        } else {
                            "Pure response prefix invalid"
                        },
                    )));
                }
                self.done = true;
            }
        }
        Pin::new(io).poll_read(cx, out)
    }
}

/// The VLESS reply `[0][len][addons]`, then for Blackstone with a nonempty H a
/// `[n][n bytes]` replacement published only when complete.
pub(crate) fn blackstone_reply<S>(inner: S, state: Arc<BlackstoneState>) -> HeadRead<S, BlackstoneReply> {
    let expects_update = !state.snapshot().is_empty();
    HeadRead::new(
        inner,
        BlackstoneReply {
            state,
            phase: Phase::Head,
            head: [0; 2],
            have: 0,
            skip: 0,
            update: Vec::new(),
            want: 0,
            expects_update,
        },
    )
}

enum Phase {
    Head,
    Skip,
    Size,
    Update,
    Done,
}

pub(crate) struct BlackstoneReply {
    state: Arc<BlackstoneState>,
    phase: Phase,
    head: [u8; 2],
    have: usize,
    skip: usize,
    update: Vec<u8>,
    want: usize,
    expects_update: bool,
}

fn poll_some<R: AsyncRead + Unpin + ?Sized>(
    io: &mut R,
    cx: &mut Context<'_>,
    out: &mut [u8],
) -> Poll<io::Result<usize>> {
    let mut read = ReadBuf::new(out);
    ready!(Pin::new(io).poll_read(cx, &mut read))?;
    match read.filled().len() {
        0 => Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into())),
        n => Poll::Ready(Ok(n)),
    }
}

impl ReadLayer for BlackstoneReply {
    fn poll_read<R: AsyncRead + Unpin + ?Sized>(
        &mut self,
        io: &mut R,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        loop {
            match self.phase {
                Phase::Done => return Pin::new(io).poll_read(cx, out),
                Phase::Head => {
                    let rest = self.head.get_mut(self.have..).unwrap_or_default();
                    self.have += ready!(poll_some(io, cx, rest))?;
                    if self.have < 2 {
                        continue;
                    }
                    if self.head[0] != 0 {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "unexpected response version",
                        )));
                    }
                    self.skip = usize::from(self.head[1]);
                    self.phase = Phase::Skip;
                }
                Phase::Skip => {
                    if self.skip == 0 {
                        self.phase = if self.expects_update {
                            Phase::Size
                        } else {
                            Phase::Done
                        };
                        continue;
                    }
                    let mut scratch = [0u8; 256];
                    let take = self.skip.min(scratch.len());
                    self.skip -= ready!(poll_some(io, cx, scratch.get_mut(..take).unwrap_or_default()))?;
                }
                Phase::Size => {
                    let mut size = [0u8; 1];
                    ready!(poll_some(io, cx, &mut size))?;
                    if size[0] == 0 {
                        self.phase = Phase::Done;
                    } else {
                        self.want = 1 + usize::from(size[0]);
                        self.update = Vec::with_capacity(self.want);
                        self.update.push(size[0]);
                        self.phase = Phase::Update;
                    }
                }
                Phase::Update => {
                    let mut scratch = [0u8; 256];
                    let take = (self.want - self.update.len()).min(scratch.len());
                    let chunk = scratch.get_mut(..take).unwrap_or_default();
                    let n = ready!(poll_some(io, cx, chunk))?;
                    self.update.extend_from_slice(chunk.get(..n).unwrap_or_default());
                    if self.update.len() == self.want {
                        self.state.replace(std::mem::take(&mut self.update));
                        self.phase = Phase::Done;
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};

    use super::*;
    use crate::v2ray::user_id;
    use crate::vless::request_header;

    const U: &str = "b831381d-6324-4d53-ad4f-8cda48b30811";

    fn dom() -> Address {
        Address::new("example.com", 443)
    }

    fn v4() -> Address {
        Address::new("1.2.3.4", 80)
    }

    fn with_payload(mut head: Vec<u8>) -> String {
        head.extend_from_slice(b"hi");
        hex::encode(head)
    }

    fn header_for(id: &str, e: bool, h: &str, command: u8, dst: &Address) -> io::Result<String> {
        let parsed = parse(id, e, h)?;
        let user = match parsed.mode {
            Mode::Pure => pure_uuid(&parsed.id),
            _ => user_id(&parsed.id),
        };
        let standard = || request_header(&user, None, command, dst);
        Ok(with_payload(match &parsed.mode {
            Mode::Standard => standard()?,
            Mode::X365 => x365_header(&user, command, dst)?,
            Mode::Juzi => juzi_header(standard()?, &user),
            Mode::Pure => pure_header(&user, command, dst)?,
            Mode::Blackstone(state) => blackstone_header(standard()?, &user, state),
        }))
    }

    #[test]
    fn headers_match_the_go_golden_vectors() {
        let cases = [
            (U.to_string(), false, "", CMD_TCP, dom(), "00b831381d63244d53ad4f8cda48b30811000101bb020b6578616d706c652e636f6d6869"),
            ("hello".to_string(), false, "", CMD_TCP, dom(), "00b7502f40115259f2ba1069aeed522cdf000101bb020b6578616d706c652e636f6d6869"),
            (format!("{U}#x365"), false, "", CMD_TCP, dom(), "583336350101b831381d63244d53ad4f8cda48b3081101bb020b6578616d706c652e636f6d6869"),
            (format!("{U}#x365"), false, "", CMD_MUX, dom(), "583336350103b831381d63244d53ad4f8cda48b308116869"),
            (format!("{U}#JUZI"), false, "", CMD_TCP, dom(), "00b831381d63244d53ad4f8cda48b30811748697b99b677588000101bb020b6578616d706c652e636f6d6869"),
            (format!("{U}#Pure"), false, "", CMD_TCP, dom(), "a1b831381d63244d53ad4f8cda48b30811000101bb020b6578616d706c652e636f6d6869"),
            (format!("{U}#pure"), false, "", CMD_TCP, v4(), "a1b831381d63244d53ad4f8cda48b308110001005001010203046869"),
            (format!("{U}#blackstone"), true, "0a0b0c", CMD_TCP, dom(), "00b831381d63244d53ad4f8cda48b30811000101bb020b6578616d706c652e636f6d71a3929d84e6f4e8bcc7be5d839016bd0a0b0c6869"),
            ("b831381d63244d53ad4f8cda48b30811#blackstone".to_string(), false, "ff", CMD_TCP, v4(), "00b831381d63244d53ad4f8cda48b30811000100500101020304ff6869"),
        ];
        for (id, e, h, command, dst, want) in cases {
            assert_eq!(header_for(&id, e, h, command, &dst).unwrap(), want, "{id}");
        }
    }

    #[test]
    fn invalid_markers_fail_like_go() {
        let cases = [
            (format!("{U}#BLACKSTONE"), true, "0a", "Blackstone: one exact lowercase suffix required"),
            (format!("{U}#blackstone"), true, "", "Blackstone: H is required"),
            (format!("{U}#blackstone"), true, "zz", "Blackstone: H must be valid hexadecimal"),
            (format!("{U}#x365#juzi"), false, "", "private protocol markers must be one exact suffix"),
            (format!("{U}#x365x"), false, "", "private protocol markers must be one exact suffix"),
            ("hello#pure".to_string(), false, "", "Pure: canonical UUID required"),
        ];
        for (id, e, h, want) in cases {
            let got = parse(&id, e, h).err().map(|e| e.to_string());
            assert_eq!(got.as_deref(), Some(want), "{id}");
        }
        assert!(pure_header(&[0; 16], CMD_TCP, &Address::new("::1", 80)).is_err());
        assert!(pure_header(&[0; 16], CMD_MUX, &dom()).is_err());
    }

    #[tokio::test]
    async fn x365_and_pure_replies_are_checked_then_passed_through() {
        for (mode, reply) in [(Mode::X365, &b"X365\x00ok"[..]), (Mode::Pure, &b"\xa1\x00ok"[..])] {
            let (client, mut server) = duplex(64);
            let mut conn = fixed_reply(client, &mode);
            server.write_all(reply).await.unwrap();
            let mut got = [0u8; 2];
            conn.read_exact(&mut got).await.unwrap();
            assert_eq!(&got, b"ok");
        }
        let (client, mut server) = duplex(64);
        let mut conn = fixed_reply(client, &Mode::Pure);
        server.write_all(b"\x00\x00ok").await.unwrap();
        assert!(conn.read_exact(&mut [0u8; 2]).await.is_err());
    }

    #[tokio::test]
    async fn blackstone_publishes_only_a_complete_replacement() {
        let state = Arc::new(BlackstoneState {
            extension: false,
            h: RwLock::new(vec![1]),
        });
        let (client, mut server) = duplex(64);
        let mut conn = blackstone_reply(client, state.clone());
        server.write_all(&[0, 1, 9, 2, 0xaa, 0xbb, b'o', b'k']).await.unwrap();
        let mut got = [0u8; 2];
        conn.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"ok");
        assert_eq!(state.snapshot(), vec![2, 0xaa, 0xbb]);

        let (client, mut server) = duplex(64);
        let mut conn = blackstone_reply(client, state.clone());
        server.write_all(&[0, 0, 3, 0xcc]).await.unwrap();
        drop(server);
        assert!(conn.read_exact(&mut [0u8; 1]).await.is_err());
        assert_eq!(state.snapshot(), vec![2, 0xaa, 0xbb]);
    }
}
