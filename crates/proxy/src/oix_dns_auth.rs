//! FlClashYF Oix DNS-Auth (Go `component/oixdnsauth`): a managed host is replaced with
//! `base32(sig[..32]).base32(sig[32..]).host`, `sig` the Ed25519 signature of
//! `host|unix/300` under a private seed. Other hosts pass through unchanged.
//!
//! The seed is never in source: release builds set `OIX_DNS_AUTH_SEED` (base64 of 32 bytes)
//! at compile time from a CI secret.

use std::io;

use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair as _};
use base64::Engine as _;

pub(crate) const MANAGED_SUFFIXES: &[&str] = &["cloud-nodes.com"];

pub(crate) fn build_seed() -> &'static str {
    option_env!("OIX_DNS_AUTH_SEED").unwrap_or("")
}

const BASE32: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";

fn symbol(value: u64) -> char {
    // The mask keeps the index below 32.
    char::from(BASE32.get((value & 31) as usize).copied().unwrap_or(b'a'))
}

fn base32_lower(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(5) * 8);
    let mut buffer: u64 = 0;
    let mut bits = 0u32;
    for byte in data {
        buffer = (buffer << 8) | u64::from(*byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(symbol(buffer >> bits));
        }
    }
    if bits > 0 {
        out.push(symbol(buffer << (5 - bits)));
    }
    out
}

pub(crate) fn host(host: &str, seed: &str, suffixes: &[&str], unix_seconds: i64) -> io::Result<String> {
    let normalized = host.strip_suffix('.').unwrap_or(host).to_ascii_lowercase();
    let managed = suffixes
        .iter()
        .any(|suffix| normalized == *suffix || normalized.ends_with(&format!(".{suffix}")));
    if host.is_empty() || !managed {
        return Ok(host.to_string());
    }
    let invalid = || io::Error::other("Oix DNS-Auth requires a valid private 32-byte seed");
    let raw = base64::engine::general_purpose::STANDARD
        .decode(seed.trim())
        .map_err(|_| invalid())?;
    let pair = Ed25519KeyPair::from_seed_unchecked(&raw).map_err(|_| invalid())?;
    if raw.len() != 32 || pair.public_key().as_ref().len() != 32 {
        return Err(invalid());
    }
    let message = format!("{normalized}|{}", unix_seconds.div_euclid(300));
    let signature = pair.sign(message.as_bytes());
    let sig = signature.as_ref();
    Ok(format!(
        "{}.{}.{normalized}",
        base32_lower(sig.get(..32).unwrap_or_default()),
        base32_lower(sig.get(32..).unwrap_or_default()),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Public bytes 00..1f, not a release seed; GOLDEN is the Go `Host` output
    /// (golden/oix_dns_auth.txt).
    const TEST_SEED: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";
    const GOLDEN: &str = "xbz7ww7kvqymof5xiqdudifcf3q4psxnakp3posdql6zys5sk3pa.zycydzkfr55vooj4fca7dqt3f6pqzrmancigua3iwf37et7h3abq.node.cloud-nodes.com";

    #[test]
    fn signs_like_go() {
        let got = host("Node.Cloud-Nodes.com.", TEST_SEED, MANAGED_SUFFIXES, 1_766_736_000).unwrap();
        assert_eq!(got, GOLDEN);
    }

    #[test]
    fn unmanaged_and_bad_seeds() {
        assert_eq!(host("example.com", "", MANAGED_SUFFIXES, 0).unwrap(), "example.com");
        assert_eq!(host("1.2.3.4", "", MANAGED_SUFFIXES, 0).unwrap(), "1.2.3.4");
        assert!(host("a.cloud-nodes.com", "", MANAGED_SUFFIXES, 0).is_err());
        assert!(host("a.cloud-nodes.com", "AAEC", MANAGED_SUFFIXES, 0).is_err());
    }

    #[test]
    fn base32_matches_rfc4648() {
        assert_eq!(base32_lower(b"foobar"), "mzxw6ytboi");
        assert_eq!(base32_lower(b""), "");
    }
}
