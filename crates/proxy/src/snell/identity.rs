//! FlClashYF Oix Snell identity headers (Go `transport/snell/identity.go`, `snell.go`).
//!
//! v1 `"DLSNID01" || blake3(psk)[..16]`; v2, bound to the TLS exporter
//! `EXPORTER-Dler-Snell-Identity-v2` (32 bytes) and the v4 salt,
//! `"DLSNID02" || id || HMAC(auth, magic||exporter||salt||id)[..16]`, both following the salt.

use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};

pub(crate) const HEADER_LEN: usize = 16;
pub(crate) const TAG_LEN: usize = 16;
pub(crate) const EXPORTER_LEN: usize = 32;
pub(crate) const EXPORTER_LABEL: &[u8] = b"EXPORTER-Dler-Snell-Identity-v2";
const SALT_LEN: usize = 16;
const ROOT_LABEL: &[u8] = b"oix/snell-ech/2/auth-root";
const MAGIC_V1: &[u8] = b"DLSNID01";
const MAGIC_V2: &[u8] = b"DLSNID02";

type HmacSha256 = Hmac<Sha256>;

fn hmac(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut out = [0u8; 32];
    let Ok(mut mac) = <HmacSha256 as hmac::digest::KeyInit>::new_from_slice(key) else {
        return out;
    };
    for part in parts {
        mac.update(part);
    }
    out.copy_from_slice(&mac.finalize().into_bytes());
    out
}

fn root(psk: &[u8]) -> [u8; 32] {
    hmac(&Sha256::digest(ROOT_LABEL), &[psk])
}

fn expand(root: &[u8; 32], info: &[u8]) -> [u8; 32] {
    hmac(root, &[info, &[1]])
}

/// Go's `blake3.Sum512` is the 64-byte XOF output, whose first 32 bytes are the default hash.
pub(crate) fn v1_header(psk: &[u8]) -> [u8; HEADER_LEN] {
    let mut out = [0u8; HEADER_LEN];
    out.copy_from_slice(blake3::hash(psk).as_bytes().get(..HEADER_LEN).unwrap_or(&[0; 16]));
    out
}

pub(crate) fn v2_header(psk: &[u8]) -> [u8; HEADER_LEN] {
    let mut out = [0u8; HEADER_LEN];
    out.copy_from_slice(expand(&root(psk), b"identity").get(..HEADER_LEN).unwrap_or(&[0; 16]));
    out
}

pub(crate) fn v2_tag(psk: &[u8], exporter: &[u8; EXPORTER_LEN], salt: &[u8; SALT_LEN]) -> [u8; TAG_LEN] {
    let auth = expand(&root(psk), b"authentication");
    let id = v2_header(psk);
    let mut out = [0u8; TAG_LEN];
    out.copy_from_slice(
        hmac(&auth, &[MAGIC_V2, exporter, salt, &id])
            .get(..TAG_LEN)
            .unwrap_or(&[0; 16]),
    );
    out
}

/// What follows the salt on the first v4 frame.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Identity {
    V1([u8; HEADER_LEN]),
    V2 { exporter: [u8; EXPORTER_LEN] },
}

impl Identity {
    pub(crate) fn wire_len(&self) -> usize {
        match self {
            Identity::V1(_) => MAGIC_V1.len() + HEADER_LEN,
            Identity::V2 { .. } => MAGIC_V2.len() + HEADER_LEN + TAG_LEN,
        }
    }

    pub(crate) fn write(&self, psk: &[u8], salt: &[u8; SALT_LEN], out: &mut Vec<u8>) {
        match self {
            Identity::V1(id) => {
                out.extend_from_slice(MAGIC_V1);
                out.extend_from_slice(id);
            }
            Identity::V2 { exporter } => {
                out.extend_from_slice(MAGIC_V2);
                out.extend_from_slice(&v2_header(psk));
                out.extend_from_slice(&v2_tag(psk, exporter, salt));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Go `IdentityHeaderFromPSK("password")` (golden/snell_v1.txt).
    const V1_PASSWORD: &str = "7f2611ba158b6dcea4a69c229c303358";

    #[test]
    fn v2_matches_the_go_vectors() {
        let psk = b"test-snell-ech-identity-v2";
        let mut exporter = [0u8; 32];
        exporter.iter_mut().enumerate().for_each(|(i, b)| *b = i as u8);
        let mut salt = [0u8; 16];
        salt.iter_mut().enumerate().for_each(|(i, b)| *b = 0xf0 + i as u8);
        assert_eq!(hex::encode(v2_header(psk)), "39644b63122b8057a8f9149f1d9c805c");
        assert_eq!(hex::encode(v2_tag(psk, &exporter, &salt)), "babe8bba8b99279b4951627c506d2d9d");
        let mut other = salt;
        other[0] ^= 0xff;
        assert_ne!(v2_tag(psk, &exporter, &other), v2_tag(psk, &exporter, &salt));
    }

    #[test]
    fn the_first_v4_frame_carries_the_identity_after_the_salt() {
        use crate::snell::frame::{Scheme, Sealer};
        let psk = b"password";
        let exporter = [9u8; 32];
        let mut sealer = Sealer::new(Scheme::V4, psk).with_identity(Identity::V2 { exporter });
        let mut out = Vec::new();
        sealer.seal_chunk(&mut out, b"x").unwrap();
        let salt: [u8; 16] = out[..16].try_into().unwrap();
        assert_eq!(&out[16..24], b"DLSNID02");
        assert_eq!(&out[24..40], &v2_header(psk));
        assert_eq!(&out[40..56], &v2_tag(psk, &exporter, &salt));
        let mut later = Vec::new();
        sealer.seal_chunk(&mut later, b"y").unwrap();
        assert!(!later.windows(8).any(|w| w == b"DLSNID02"));
    }

    #[test]
    fn wire_layout() {
        let psk = b"password";
        let mut out = Vec::new();
        Identity::V2 { exporter: [0; 32] }.write(psk, &[7; 16], &mut out);
        assert_eq!(out.len(), 40);
        assert_eq!(&out[..8], b"DLSNID02");
        assert_eq!(&out[24..], &v2_tag(psk, &[0; 32], &[7; 16]));
        let mut out = Vec::new();
        Identity::V1(v1_header(psk)).write(psk, &[7; 16], &mut out);
        assert_eq!(out.len(), 24);
        assert_eq!(&out[..8], b"DLSNID01");
        assert_eq!(hex::encode(v1_header(psk)), V1_PASSWORD);
    }
}
