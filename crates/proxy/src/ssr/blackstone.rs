//! FlClashYF `#BLACKSTONE` over a Shadowsocks stream cipher (Go sing-shadowsocks2
//! `shadowstream` fork).
//!
//! - Request: `01 00 md5(password "_onesocks") 10 salt[..16]` (35 bytes, in the clear), then the
//!   stream-encrypted target address and payload under `salt`.
//! - Response: `01 pad_len pad[pad_len] token[17] iv[iv_len]`, then the stream-encrypted data.
//!
//! UDP keeps the standard wire.

use std::io;

use bytes::BytesMut;
use concord_common::BoxStream;
use md5::{Digest as _, Md5};

use super::cipher::{KeyStream, SsrCipher, StreamKind};
use super::stream::{Decode, Encode, codec};

const HEADER: usize = 35;
const TOKEN_SKIP: usize = 17;
const MAGIC: u8 = 0x01;

fn header(password: &str, salt: &[u8]) -> [u8; HEADER] {
    let token = Md5::digest(format!("{password}_onesocks").as_bytes());
    let mut header = [0u8; HEADER];
    let (head, rest) = header.split_at_mut(2);
    head.copy_from_slice(&[MAGIC, 0]);
    let (token_slot, rest) = rest.split_at_mut(16);
    token_slot.copy_from_slice(&token);
    let (marker, salt_slot) = rest.split_at_mut(1);
    marker.copy_from_slice(&[0x10]);
    let take = salt.len().min(salt_slot.len());
    if let (Some(slot), Some(src)) = (salt_slot.get_mut(..take), salt.get(..take)) {
        slot.copy_from_slice(src);
    }
    header
}

struct Encrypting {
    header: Option<[u8; HEADER]>,
    keys: KeyStream,
}

impl Encode for Encrypting {
    fn encode(&mut self, out: &mut Vec<u8>, data: &[u8]) -> io::Result<()> {
        if let Some(header) = self.header.take() {
            out.extend_from_slice(&header);
        }
        let start = out.len();
        out.extend_from_slice(data);
        self.keys
            .apply(out.get_mut(start..).unwrap_or_default(), true)
    }
}

#[allow(
    clippy::large_enum_variant,
    reason = "one per connection, and it is the larger variant from its first bytes on"
)]
enum Decrypting {
    Head { kind: StreamKind, key: Vec<u8> },
    Keyed(KeyStream),
}

impl Decode for Decrypting {
    fn decode(&mut self, input: &mut BytesMut, decoded: &mut BytesMut) -> io::Result<()> {
        if let Decrypting::Head { kind, key } = self {
            let Some(&magic) = input.first() else {
                return Ok(());
            };
            if magic != MAGIC {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("invalid BLACKSTONE response magic: {magic}"),
                ));
            }
            let Some(&pad) = input.get(1) else {
                return Ok(());
            };
            let iv_at = 2 + usize::from(pad) + TOKEN_SKIP;
            let need = iv_at + kind.iv_len();
            if input.len() < need {
                return Ok(());
            }
            let head = input.split_to(need);
            let iv = head.get(iv_at..).unwrap_or_default();
            *self = Decrypting::Keyed(KeyStream::new(*kind, key, iv)?);
        }
        let mut chunk = input.split();
        if let Decrypting::Keyed(keys) = self {
            keys.apply(&mut chunk, false)?;
        }
        decoded.unsplit(chunk);
        Ok(())
    }
}

fn wrap(io: BoxStream, cipher: &SsrCipher, password: &str, salt: &[u8]) -> io::Result<BoxStream> {
    let kind = cipher
        .kind()
        .ok_or_else(|| io::Error::other("blackstone needs a stream cipher"))?;
    let encrypting = Encrypting {
        header: Some(header(password, salt)),
        keys: KeyStream::new(kind, &cipher.key, salt)?,
    };
    let decrypting = Decrypting::Head {
        kind,
        key: cipher.key.clone(),
    };
    Ok(Box::new(codec(io, encrypting, decrypting)))
}

/// `io` under the Blackstone stream wire; the first write must carry the target address.
pub(crate) fn stream(io: BoxStream, cipher: &SsrCipher, password: &str) -> io::Result<BoxStream> {
    let mut salt = vec![0u8; cipher.iv_len()];
    rand::fill(&mut salt[..]);
    wrap(io, cipher, password, &salt)
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;

    /// Go `shadowstream` output for password `secret#BLACKSTONE`, salt 00..0f, target
    /// 192.0.2.1:443, writes "hello" and " world"; the response carries pad aabbcc, IV 0f..00
    /// and "server payload" (golden/ss_blackstone_stream.json).
    const GOLDEN: &str = include_str!("../../testdata/yf/ss_blackstone_stream.json");

    fn golden(name: &str, field: &str) -> Vec<u8> {
        let all: serde_json::Value = serde_json::from_str(GOLDEN).unwrap();
        hex::decode(all[name][field].as_str().unwrap()).unwrap()
    }

    #[tokio::test]
    async fn matches_the_go_stream_wire_both_ways() {
        let salt: Vec<u8> = (0u8..16).collect();
        for name in ["aes-128-ctr", "aes-256-cfb", "rc4-md5"] {
            let cipher = SsrCipher::stream(name, "secret").unwrap();
            let (client, mut server) = tokio::io::duplex(64 * 1024);
            let mut stream = wrap(Box::new(client), &cipher, "secret", &salt).unwrap();
            let mut first = vec![0x01, 192, 0, 2, 1, 0x01, 0xbb];
            first.extend_from_slice(b"hello");
            stream.write_all(&first).await.unwrap();
            stream.write_all(b" world").await.unwrap();
            stream.flush().await.unwrap();
            let want = golden(name, "request");
            let mut got = vec![0u8; want.len()];
            server.read_exact(&mut got).await.unwrap();
            assert_eq!(got, want, "{name} request");

            server.write_all(&golden(name, "response")).await.unwrap();
            let mut back = vec![0u8; b"server payload".len()];
            stream.read_exact(&mut back).await.unwrap();
            assert_eq!(back, b"server payload", "{name} response");
        }
    }

    #[tokio::test]
    async fn a_wrong_response_magic_fails() {
        let cipher = SsrCipher::stream("aes-128-ctr", "secret").unwrap();
        let (client, mut server) = tokio::io::duplex(1024);
        let mut stream = stream(Box::new(client), &cipher, "secret").unwrap();
        let mut response = golden("aes-128-ctr", "response");
        response[0] = 0x02;
        server.write_all(&response).await.unwrap();
        let err = stream.read(&mut [0u8; 16]).await.unwrap_err();
        assert!(err.to_string().contains("BLACKSTONE response magic"));
    }

    #[test]
    fn a_short_iv_fills_the_header_like_go() {
        let header = header("p", &[7u8; 12]);
        assert_eq!(&header[19..31], &[7u8; 12]);
        assert_eq!(&header[31..], &[0u8; 4]);
    }
}
