//! ViewTurbo framing over a Shadowsocks stream (FlClashYF private wire).
//!
//! Wire (byte-identical to the Go `viewTurboConn` in sing-shadowsocks2):
//! the first write of at least 32 bytes becomes
//! `letters{20..=25} "\r\n\r\n"`, a 60-byte token block (token, then `:`, padded with
//! letters, byte 1 inverted), the 32-byte salt with byte 0 inverted, a 50..=79 byte
//! slice of the rest and then the remainder. The first read strips everything up to and
//! including the first `"\r\n\r\n"`, failing past 4096 bytes.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};

use concord_common::BoxStream;
use concord_common::layered::{Layered, ReadLayer, WriteLayer};
use rand::{Rng, RngExt};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

const TOKEN_BLOCK: usize = 60;
const SALT: usize = 32;
const HEAD_LIMIT: usize = 4096;
const LETTERS: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";
const HEAD_END: &[u8] = b"\r\n\r\n";

/// The token and whether the password carries the ViewTurbo marker: a case-insensitive
/// `#VT` suffix, or a 34-byte password ending in `VT`.
pub(crate) fn parse_password(password: &str) -> Option<&str> {
    let bytes = password.as_bytes();
    let ends_with = |suffix: &[u8]| {
        bytes.len() >= suffix.len()
            && bytes
                .get(bytes.len() - suffix.len()..)
                .is_some_and(|tail| tail.eq_ignore_ascii_case(suffix))
    };
    if ends_with(b"#VT") {
        return password.get(..password.len() - 3);
    }
    if bytes.len() == 34 && ends_with(b"VT") {
        return password.get(..password.len() - 2);
    }
    None
}

/// The password the upstream cipher derives its key from on a ViewTurbo node.
pub(crate) const CIPHER_PASSWORD: &str = "password";

pub(crate) fn wrap(io: BoxStream, token: &str) -> BoxStream {
    Box::new(Layered::new(
        io,
        StripHead::default(),
        FirstFrame::new(token.as_bytes().to_vec()),
    ))
}

fn letters(rng: &mut impl Rng, out: &mut Vec<u8>, len: usize) {
    out.extend((0..len).filter_map(|_| LETTERS.get(rng.random_range(0..LETTERS.len())).copied()));
}

/// Encodes the first record and returns the lengths of the writes Go issues for it: the fake
/// head, the token block, the salt, a 50..=79 byte address slice and the rest.
pub(crate) fn encode_first(
    rng: &mut impl Rng,
    token: &[u8],
    chunk: &[u8],
    out: &mut Vec<u8>,
) -> Vec<usize> {
    let head_len = rng.random_range(20..=25);
    out.reserve(head_len + HEAD_END.len() + TOKEN_BLOCK + chunk.len());
    letters(rng, out, head_len);
    out.extend_from_slice(HEAD_END);

    let block_start = out.len();
    letters(rng, out, TOKEN_BLOCK);
    let take = token.len().min(TOKEN_BLOCK);
    if let (Some(dst), Some(src)) = (
        out.get_mut(block_start..block_start + take),
        token.get(..take),
    ) {
        dst.copy_from_slice(src);
    }
    if token.len() < TOKEN_BLOCK
        && let Some(byte) = out.get_mut(block_start + token.len())
    {
        *byte = b':';
    }
    if let Some(byte) = out.get_mut(block_start + 1) {
        *byte = !*byte;
    }

    let salt_start = out.len();
    out.extend_from_slice(chunk);
    if let Some(byte) = out.get_mut(salt_start) {
        *byte = !*byte;
    }
    let rest = chunk.len().saturating_sub(SALT);
    let split = rng.random_range(50..80).min(rest);
    let mut writes = vec![head_len + HEAD_END.len(), TOKEN_BLOCK, SALT.min(chunk.len())];
    writes.extend([split, rest - split].into_iter().filter(|len| *len > 0));
    writes
}

/// Writes the first record as Go's separate writes, then passes everything through.
struct FirstFrame {
    token: Option<Vec<u8>>,
    pending: Vec<u8>,
    record: Vec<u8>,
    off: usize,
    ends: Vec<usize>,
}

impl FirstFrame {
    fn new(token: Vec<u8>) -> Self {
        FirstFrame {
            token: Some(token),
            pending: Vec::new(),
            record: Vec::new(),
            off: 0,
            ends: Vec::new(),
        }
    }

    /// A flush before the salt is complete sends the held bytes unframed, as Go writes a
    /// short first write straight through; framing still waits for a full salt.
    fn release_short(&mut self) {
        if self.record.is_empty() && !self.pending.is_empty() {
            self.record = std::mem::take(&mut self.pending);
            self.ends = vec![self.record.len()];
        }
    }

    fn poll_send<W: AsyncWrite + Unpin + ?Sized>(
        &mut self,
        io: &mut W,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        while self.off < self.record.len() {
            let end = self
                .ends
                .iter()
                .copied()
                .find(|end| *end > self.off)
                .unwrap_or(self.record.len());
            let chunk = self.record.get(self.off..end).unwrap_or_default();
            match ready!(Pin::new(&mut *io).poll_write(cx, chunk)) {
                Ok(0) => return Poll::Ready(Err(io::ErrorKind::WriteZero.into())),
                Ok(n) => self.off += n,
                Err(err) => return Poll::Ready(Err(err)),
            }
        }
        if !self.record.is_empty() {
            self.record = Vec::new();
            self.ends = Vec::new();
            self.off = 0;
        }
        Poll::Ready(Ok(()))
    }
}

impl WriteLayer for FirstFrame {
    fn poll_write<W: AsyncWrite + Unpin + ?Sized>(
        &mut self,
        io: &mut W,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        ready!(self.poll_send(io, cx))?;
        let Some(token) = self.token.as_ref() else {
            return Pin::new(io).poll_write(cx, data);
        };
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        // The upstream cipher may hand the salt over in pieces; the marker frame needs the
        // first SALT bytes together, so short leading writes are held until it has them.
        self.pending.extend_from_slice(data);
        if self.pending.len() < SALT {
            return Poll::Ready(Ok(data.len()));
        }
        let chunk = std::mem::take(&mut self.pending);
        let lens = encode_first(&mut rand::rng(), token, &chunk, &mut self.record);
        self.token = None;
        self.ends = lens
            .iter()
            .scan(0, |at, len| {
                *at += len;
                Some(*at)
            })
            .collect();
        if let Poll::Ready(Err(err)) = self.poll_send(io, cx) {
            return Poll::Ready(Err(err));
        }
        Poll::Ready(Ok(data.len()))
    }

    fn poll_flush<W: AsyncWrite + Unpin + ?Sized>(
        &mut self,
        io: &mut W,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        self.release_short();
        ready!(self.poll_send(io, cx))?;
        Pin::new(io).poll_flush(cx)
    }

    fn poll_shutdown<W: AsyncWrite + Unpin + ?Sized>(
        &mut self,
        io: &mut W,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        self.release_short();
        ready!(self.poll_send(io, cx))?;
        Pin::new(io).poll_shutdown(cx)
    }

    fn passes_owned(&self) -> bool {
        self.token.is_none() && self.record.is_empty() && self.pending.is_empty()
    }
}

#[derive(Default)]
struct StripHead {
    done: bool,
    head: Vec<u8>,
    rest_off: usize,
}

impl ReadLayer for StripHead {
    fn poll_read<R: AsyncRead + Unpin + ?Sized>(
        &mut self,
        io: &mut R,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        while !self.done {
            let mut chunk = [0u8; 1024];
            let mut read = ReadBuf::new(&mut chunk);
            ready!(Pin::new(&mut *io).poll_read(cx, &mut read))?;
            let got = read.filled();
            if got.is_empty() {
                return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
            }
            let search_from = self.head.len().saturating_sub(HEAD_END.len() - 1);
            self.head.extend_from_slice(got);
            if let Some(pos) = self
                .head
                .get(search_from..)
                .and_then(|tail| tail.windows(HEAD_END.len()).position(|w| w == HEAD_END))
            {
                self.rest_off = search_from + pos + HEAD_END.len();
                self.done = true;
            } else if self.head.len() > HEAD_LIMIT {
                return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
            }
        }
        if let Some(pending) = self.head.get(self.rest_off..).filter(|p| !p.is_empty()) {
            let take = pending.len().min(buf.remaining());
            if let Some(chunk) = pending.get(..take) {
                buf.put_slice(chunk);
            }
            self.rest_off += take;
            if self.rest_off >= self.head.len() {
                self.head = Vec::new();
                self.rest_off = 0;
            }
            return Poll::Ready(Ok(()));
        }
        Pin::new(io).poll_read(cx, buf)
    }
}

#[cfg(test)]
mod tests {
    use rand::SeedableRng;
    use rand::rngs::StdRng;
    use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};

    use super::*;

    #[test]
    fn markers_follow_the_go_parser() {
        assert_eq!(parse_password("abc#VT"), Some("abc"));
        assert_eq!(parse_password("abc#vt"), Some("abc"));
        let long = format!("{}VT", "x".repeat(32));
        assert_eq!(parse_password(&long), Some("x".repeat(32).as_str()));
        assert_eq!(parse_password(&format!("{}VT", "x".repeat(31))), None);
        assert_eq!(parse_password("ordinary"), None);
        assert_eq!(parse_password(""), None);
    }

    #[test]
    fn first_record_matches_the_go_wire_layout() {
        let input: Vec<u8> = (0..100u8).collect();
        let mut out = Vec::new();
        let lens = encode_first(&mut StdRng::seed_from_u64(1), b"test-token", &input, &mut out);
        let head = out.windows(4).position(|w| w == HEAD_END).unwrap();
        assert!((20..=25).contains(&head), "{head}");
        assert!(out[..head].iter().all(u8::is_ascii_alphabetic));
        let block = &out[head + 4..head + 4 + 60];
        for (i, want) in b"test-token".iter().enumerate() {
            let want = if i == 1 { !*want } else { *want };
            assert_eq!(block[i], want, "token byte {i}");
        }
        assert_eq!(block[10], b':');
        assert!(block[11..].iter().all(u8::is_ascii_alphabetic));
        let salt = &out[head + 64..head + 64 + 32];
        assert_eq!(salt[0], !input[0]);
        assert_eq!(&salt[1..], &input[1..32]);
        assert_eq!(&out[head + 96..], &input[32..]);
        assert_eq!(lens.iter().sum::<usize>(), out.len());
        assert_eq!(&lens[..3], &[head + 4, 60, 32]);
        assert!((50..80).contains(&lens[3]), "{lens:?}");
    }

    #[test]
    fn a_long_token_fills_the_block_without_a_terminator() {
        let token = vec![b'k'; 70];
        let mut out = Vec::new();
        encode_first(&mut StdRng::seed_from_u64(2), &token, &[0u8; 40], &mut out);
        let head = out.windows(4).position(|w| w == HEAD_END).unwrap() + 4;
        let block = &out[head..head + 60];
        assert_eq!(block[0], b'k');
        assert_eq!(block[1], !b'k');
        assert!(block[2..].iter().all(|b| *b == b'k'));
    }

    #[tokio::test]
    async fn the_stream_frames_once_and_strips_the_response_head() {
        let (client, mut server) = duplex(1 << 16);
        let mut conn = wrap(Box::new(client), "tok");
        let first: Vec<u8> = (0..120u8).collect();
        conn.write_all(&first).await.unwrap();
        conn.write_all(b"second").await.unwrap();
        conn.flush().await.unwrap();
        let mut wire = vec![0u8; 4096];
        let mut got = 0;
        while got < 30 + 60 + first.len() + 6 {
            let n = server.read(&mut wire[got..]).await.unwrap();
            assert_ne!(n, 0);
            got += n;
            if wire[..got].ends_with(b"second") {
                break;
            }
        }
        let wire = &wire[..got];
        let head = wire.windows(4).position(|w| w == HEAD_END).unwrap() + 4;
        assert_eq!(&wire[head..head + 3], &[b't', !b'o', b'k']);
        assert_eq!(wire[head + 60], !first[0]);
        assert_eq!(&wire[head + 61..head + 60 + first.len()], &first[1..]);
        assert_eq!(&wire[head + 60 + first.len()..], b"second");

        server.write_all(b"fake\r\n\r\npayload").await.unwrap();
        let mut back = [0u8; 7];
        conn.read_exact(&mut back).await.unwrap();
        assert_eq!(&back, b"payload");
    }

    #[tokio::test]
    async fn an_overlong_response_head_fails() {
        let (client, mut server) = duplex(1 << 16);
        let mut conn = wrap(Box::new(client), "tok");
        server.write_all(&[b'x'; 4097]).await.unwrap();
        let mut buf = [0u8; 1];
        let err = conn.read(&mut buf).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
    }
}
