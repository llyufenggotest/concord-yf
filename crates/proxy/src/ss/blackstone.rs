//! FlClashYF `#BLACKSTONE` Shadowsocks password marker (Go sing-shadowsocks2 fork): an exact,
//! case-insensitive `#BLACKSTONE` suffix on a stream-cipher or AEAD-2022 node. The cipher keys
//! come from the password without it; other ciphers keep the password as written.

use base64::Engine as _;
use md5::{Digest as _, Md5};

use super::crypto::{SsKey, parse_method};
use crate::ctx::BuildError;
use crate::ssr::SsrCipher;

const SUFFIX: &str = "#BLACKSTONE";

pub(super) enum Blackstone {
    Stream { cipher: SsrCipher, password: String },
    Aead2022 { magic: [u8; 16] },
}

fn strip(password: &str) -> Option<&str> {
    let cut = password.len().checked_sub(SUFFIX.len())?;
    password
        .get(cut..)
        .filter(|tail| tail.eq_ignore_ascii_case(SUFFIX))
        .and_then(|_| password.get(..cut))
}

/// The password the cipher keys from, and the Blackstone mode it selects.
pub(super) fn resolve<'a>(
    cipher: &str,
    password: &'a str,
) -> Result<(&'a str, Option<Blackstone>), BuildError> {
    let Some(clean) = strip(password) else {
        return Ok((password, None));
    };
    if let Some(stream) = SsrCipher::stream(cipher, clean) {
        let mode = Blackstone::Stream {
            cipher: stream,
            password: clean.to_string(),
        };
        return Ok((clean, Some(mode)));
    }
    let Ok(kind) = parse_method(cipher) else {
        return Ok((password, None));
    };
    if !kind.is_aead_2022() {
        return Ok((password, None));
    }
    let key = SsKey::new(kind, clean)?;
    Ok((clean, Some(Blackstone::Aead2022 { magic: magic(key.key()) })))
}

/// `md5(base64(user key))`, the last PSK of the list.
fn magic(user_key: &[u8]) -> [u8; 16] {
    Md5::digest(base64::engine::general_purpose::STANDARD.encode(user_key).as_bytes()).into()
}

#[cfg(test)]
mod tests {
    use shadowsocks::crypto::CipherKind;
    use shadowsocks::crypto::v2::tcp::TcpCipher;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;
    use crate::ss::crypto::{ClientStream, client_context};

    const KEY_B64: &str = "AAECAwQFBgcICQoLDA0ODw==";
    /// Go `shadowaead_2022` request for `AAEC..Dw==#BLACKSTONE`, target 192.0.2.1:443, "hello"
    /// (golden/ss2022_blackstone_request.hex).
    const GOLDEN_2022: &str = include_str!("../../testdata/yf/ss2022_blackstone_request.hex");

    /// Opens a client AEAD-2022 request: the fixed header (with `magic_len` extra bytes) and
    /// the variable header. Returns the magic and the variable header plaintext.
    fn open_request(wire: &[u8], key: &[u8], magic_len: usize) -> (Vec<u8>, Vec<u8>) {
        let kind = CipherKind::AEAD2022_BLAKE3_AES_128_GCM;
        let (salt, rest) = wire.split_at(16);
        let mut cipher = TcpCipher::new(kind, key, salt);
        let fixed_len = 1 + 8 + 2 + magic_len + 16;
        let mut fixed = rest[..fixed_len].to_vec();
        assert!(cipher.decrypt_packet(&mut fixed), "fixed header opens");
        assert_eq!(fixed[0], 0, "client header type");
        let len = usize::from(u16::from_be_bytes([fixed[9], fixed[10]]));
        let magic = fixed[11..11 + magic_len].to_vec();
        let mut variable = rest[fixed_len..fixed_len + len + 16].to_vec();
        assert!(cipher.decrypt_packet(&mut variable), "variable header opens");
        variable.truncate(len);
        (magic, variable)
    }

    fn payload_of(variable: &[u8]) -> &[u8] {
        let addr = 7;
        let pad = usize::from(u16::from_be_bytes([variable[addr], variable[addr + 1]]));
        &variable[addr + 2 + pad..]
    }

    #[test]
    fn the_suffix_is_exact_and_case_insensitive() {
        assert_eq!(strip("k#BLACKSTONE"), Some("k"));
        assert_eq!(strip("k#blackstone"), Some("k"));
        assert_eq!(strip("k#BLACKSTONEx"), None);
        assert_eq!(strip("#BLACKSTON"), None);
        let (password, mode) = resolve("aes-128-gcm", "k#BLACKSTONE").unwrap();
        assert_eq!(password, "k#BLACKSTONE");
        assert!(mode.is_none(), "a classic AEAD cipher keeps the password");
        let (password, mode) = resolve("aes-128-ctr", "k#BLACKSTONE").unwrap();
        assert_eq!(password, "k");
        assert!(matches!(mode, Some(Blackstone::Stream { .. })));
    }

    #[test]
    fn the_go_2022_request_carries_the_magic_after_the_length() {
        let key = base64::engine::general_purpose::STANDARD.decode(KEY_B64).unwrap();
        let wire = hex::decode(GOLDEN_2022.trim()).unwrap();
        let (got, variable) = open_request(&wire, &key, 16);
        assert_eq!(got, magic(&key));
        assert_eq!(&variable[..7], &[0x01, 192, 0, 2, 1, 0x01, 0xbb]);
        assert_eq!(payload_of(&variable), b"hello");
    }

    #[tokio::test]
    async fn the_rust_2022_request_matches_the_go_layout() {
        let password = format!("{KEY_B64}#BLACKSTONE");
        let (clean, mode) = resolve("2022-blake3-aes-128-gcm", &password).unwrap();
        let Some(Blackstone::Aead2022 { magic: want }) = mode else {
            panic!("AEAD-2022 Blackstone");
        };
        let kind = CipherKind::AEAD2022_BLAKE3_AES_128_GCM;
        let key = SsKey::new(kind, clean).unwrap();
        let (client, mut server) = tokio::io::duplex(64 * 1024);
        let target = concord_common::Address::Socket("192.0.2.1:443".parse().unwrap());
        let mut stream = ClientStream::new(client, client_context(kind), &key, &target)
            .with_blackstone(want);
        stream.write_all(b"hello").await.unwrap();
        stream.flush().await.unwrap();
        let mut wire = vec![0u8; 4096];
        let n = server.read(&mut wire).await.unwrap();
        let (got, variable) = open_request(&wire[..n], key.key(), 16);
        assert_eq!(got, want);
        assert_eq!(payload_of(&variable), b"hello");
    }
}
