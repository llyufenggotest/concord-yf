//! The Blackstone private transport (Go `transport/blackstone`), the data plane of a dynamic
//! `xhttp`/`Blackstone` node whose selected leaf is a Blackstone endpoint. Not VLESS XHTTP: the
//! wire is AES-CTR, unauthenticated; the token only matches the password.
//!
//! - Uplink head: `fake prefix || random up to 128 || token[16] || auth || 16 || iv[16]`, then
//!   CTR(iv) of the destination address (stream) or address and payload (datagram).
//! - Downlink head: `128 opaque || token[16] || len || auth[len] || 16 || iv[16]`; a complete
//!   head publishes `len || auth` as the auth of every later connection of the generation.

use std::io;
use std::sync::{Arc, Mutex};

use bytes::BytesMut;
use concord_common::{Address, BoxStream};
use md5::{Digest as _, Md5};
use tokio::io::AsyncWriteExt as _;
use shadowsocks::crypto::CipherKind;
use shadowsocks::crypto::v1::Cipher;

use crate::addr_codec::SOCKS;
use crate::util::lock;

const RANDOM_END: usize = 128;
const TOKEN_END: usize = 144;
const IV: usize = 16;
const AUTH_LIMIT: usize = 512;
const FAKE_LIMIT: usize = 128;
const UDP_LIMIT: usize = 65507;

/// One selected node generation; never reused across a refresh.
pub(crate) struct Client {
    kind: CipherKind,
    key: Vec<u8>,
    token: [u8; 16],
    tcp_fake: Vec<u8>,
    udp_fake: Vec<u8>,
    auth: Mutex<Vec<u8>>,
}

fn invalid(text: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, format!("blackstone: {text}"))
}

impl Client {
    pub(crate) fn new(
        password: &str,
        cipher: &str,
        tcp_fake: &str,
        udp_fake: &str,
    ) -> io::Result<Arc<Client>> {
        let mut parts = password.split(':');
        let secret = parts.next().unwrap_or_default();
        let auth_hex = parts
            .next()
            .ok_or_else(|| invalid("password requires auth hex"))?;
        if auth_hex.len() > AUTH_LIMIT {
            return Err(invalid("auth blob too large"));
        }
        let auth = hex::decode(auth_hex).map_err(|_| invalid("malformed auth hex"))?;
        let tcp_fake = hex::decode(tcp_fake)
            .ok()
            .filter(|fake| fake.len() <= FAKE_LIMIT)
            .ok_or_else(|| invalid("invalid TCP fake prefix"))?;
        let udp_fake = hex::decode(udp_fake)
            .ok()
            .filter(|fake| fake.len() <= FAKE_LIMIT)
            .ok_or_else(|| invalid("invalid UDP fake prefix"))?;
        let kind = match cipher.to_ascii_uppercase().as_str() {
            "" | "AES-128-CTR" => CipherKind::AES_128_CTR,
            "AES-192-CTR" => CipherKind::AES_192_CTR,
            "AES-256-CTR" => CipherKind::AES_256_CTR,
            "DUMMY" => {
                return Err(invalid(
                    "DUMMY destination serialization unverified; unsupported",
                ));
            }
            _ => return Err(invalid("unsupported cipher")),
        };
        let mut key = Vec::with_capacity(48);
        let mut last: Vec<u8> = Vec::new();
        while key.len() < kind.key_len() {
            let mut hasher = Md5::new();
            hasher.update(&last);
            hasher.update(secret.as_bytes());
            last = hasher.finalize().to_vec();
            key.extend_from_slice(&last);
        }
        key.truncate(kind.key_len());
        let token = Md5::digest(format!("{secret}do not hack this protocol please").as_bytes());
        Ok(Arc::new(Client {
            kind,
            key,
            token: token.into(),
            tcp_fake,
            udp_fake,
            auth: Mutex::new(auth),
        }))
    }

    fn snapshot(&self) -> Vec<u8> {
        lock(&self.auth).clone()
    }

    fn publish(&self, auth: Vec<u8>) {
        *lock(&self.auth) = auth;
    }

    fn ctr(&self, iv: &[u8]) -> Cipher {
        Cipher::new(self.kind, &self.key, iv)
    }

    /// The uplink head and its cipher; `fill` supplies the random bytes.
    fn uplink(&self, auth: &[u8], prefix: &[u8], fill: &mut dyn FnMut(&mut [u8])) -> (Vec<u8>, Cipher) {
        let mut head = vec![0u8; TOKEN_END + auth.len() + 1 + IV];
        let take = prefix.len().min(RANDOM_END);
        if let (Some(slot), Some(src)) = (head.get_mut(..take), prefix.get(..take)) {
            slot.copy_from_slice(src);
        }
        if let Some(random) = head.get_mut(take..RANDOM_END) {
            fill(random);
        }
        if let Some(slot) = head.get_mut(RANDOM_END..TOKEN_END) {
            slot.copy_from_slice(&self.token);
        }
        let at = TOKEN_END + auth.len();
        if let Some(slot) = head.get_mut(TOKEN_END..at) {
            slot.copy_from_slice(auth);
        }
        if let Some(len) = head.get_mut(at) {
            *len = IV as u8;
        }
        let iv_at = at + 1;
        if let Some(iv) = head.get_mut(iv_at..) {
            fill(iv);
        }
        let cipher = self.ctr(head.get(iv_at..).unwrap_or_default());
        (head, cipher)
    }

    /// Parses a downlink head from the front of `input`: `None` until it is complete, then
    /// the cipher, the auth to publish and the head length.
    fn downlink(&self, input: &[u8]) -> io::Result<Option<(Cipher, Vec<u8>, usize)>> {
        let Some(fixed) = input.get(..=TOKEN_END) else {
            return Ok(None);
        };
        let token = fixed.get(RANDOM_END..TOKEN_END).unwrap_or_default();
        let diff = token
            .iter()
            .zip(self.token.iter())
            .fold(u8::from(token.len() != self.token.len()), |acc, (a, b)| acc | (a ^ b));
        if diff != 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "blackstone: token mismatch",
            ));
        }
        let len = usize::from(fixed.last().copied().unwrap_or(0));
        let auth_end = TOKEN_END + 1 + len;
        let Some(&iv_len) = input.get(auth_end) else {
            return Ok(None);
        };
        if usize::from(iv_len) != IV {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "blackstone: invalid IV length",
            ));
        }
        let end = auth_end + 1 + IV;
        let Some(iv) = input.get(auth_end + 1..end) else {
            return Ok(None);
        };
        let auth = input.get(TOKEN_END..auth_end).unwrap_or_default().to_vec();
        Ok(Some((self.ctr(iv), auth, end)))
    }
}

/// The leaf's side of the key schedule, for the fake leaf of the end-to-end tests.
#[cfg(test)]
impl Client {
    pub(crate) fn token_for_tests(&self) -> [u8; 16] {
        self.token
    }

    pub(crate) fn ctr_for_tests(&self, iv: &[u8]) -> Cipher {
        self.ctr(iv)
    }
}

fn random(buf: &mut [u8]) {
    rand::fill(buf);
}

/// The Blackstone address: SOCKS form, or with sing's UoT type bytes for a UoT stream.
pub(crate) fn address(addr: &Address) -> io::Result<Vec<u8>> {
    if let Address::Domain(host, _) = addr
        && (host.is_empty() || host.len() > 255)
    {
        return Err(invalid("invalid domain length"));
    }
    let mut out = Vec::new();
    SOCKS.write(addr, &mut out)?;
    Ok(out)
}

struct Up {
    head: Option<Vec<u8>>,
    cipher: Option<Cipher>,
}

impl crate::ssr::StreamEncode for Up {
    fn encode(&mut self, out: &mut Vec<u8>, data: &[u8]) -> io::Result<()> {
        if let Some(head) = self.head.take() {
            out.extend_from_slice(&head);
        }
        let start = out.len();
        out.extend_from_slice(data);
        if let Some(cipher) = self.cipher.as_mut() {
            cipher.encrypt_packet(out.get_mut(start..).unwrap_or_default());
        }
        Ok(())
    }
}

struct Down {
    client: Arc<Client>,
    cipher: Option<Cipher>,
}

impl crate::ssr::StreamDecode for Down {
    fn decode(&mut self, input: &mut BytesMut, decoded: &mut BytesMut) -> io::Result<()> {
        if self.cipher.is_none() {
            let Some((cipher, auth, used)) = self.client.downlink(input)? else {
                return Ok(());
            };
            let _ = input.split_to(used);
            self.client.publish(auth);
            self.cipher = Some(cipher);
        }
        let mut chunk = input.split();
        if let Some(cipher) = self.cipher.as_mut()
            && !cipher.decrypt_packet(&mut chunk)
        {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "blackstone: bad stream"));
        }
        decoded.unsplit(chunk);
        Ok(())
    }
}

impl Client {
    /// The uplink head with the destination under its cipher, and the cipher to go on with.
    fn stream_head(&self, destination: &Address, fill: &mut dyn FnMut(&mut [u8])) -> io::Result<(Vec<u8>, Cipher)> {
        let dest = address(destination)?;
        let (mut head, mut cipher) = self.uplink(&self.snapshot(), &self.tcp_fake, fill);
        let at = head.len();
        head.extend_from_slice(&dest);
        cipher.encrypt_packet(head.get_mut(at..).unwrap_or_default());
        Ok((head, cipher))
    }

    fn codec(self: &Arc<Self>, io: BoxStream, head: Option<Vec<u8>>, cipher: Cipher) -> BoxStream {
        let up = Up {
            head,
            cipher: Some(cipher),
        };
        let down = Down {
            client: self.clone(),
            cipher: None,
        };
        crate::ssr::stream_codec(io, up, down)
    }

    fn stream_with(
        self: &Arc<Self>,
        io: BoxStream,
        destination: &Address,
        fill: &mut dyn FnMut(&mut [u8]),
    ) -> io::Result<BoxStream> {
        let (head, cipher) = self.stream_head(destination, fill)?;
        Ok(self.codec(io, Some(head), cipher))
    }

    async fn open_with(
        self: &Arc<Self>,
        mut io: BoxStream,
        head: io::Result<(Vec<u8>, Cipher)>,
    ) -> io::Result<BoxStream> {
        let (head, cipher) = head?;
        io.write_all(&head).await?;
        io.flush().await?;
        Ok(self.codec(io, None, cipher))
    }

    /// Go `Conn.Write(nil)` right after dialing (`dialStream`): the head is on the wire before
    /// this returns, as its own write; the bytes are those of [`Client::stream`].
    pub(crate) async fn connect(self: &Arc<Self>, io: BoxStream, destination: &Address) -> io::Result<BoxStream> {
        let head = self.stream_head(destination, &mut random);
        self.open_with(io, head).await
    }

    /// A TCP stream to `destination`; the head goes out with the first write or flush.
    pub(crate) fn stream(self: &Arc<Self>, io: BoxStream, destination: &Address) -> io::Result<BoxStream> {
        self.stream_with(io, destination, &mut random)
    }

    fn seal_with(
        &self,
        auth: &[u8],
        dst: &Address,
        payload: &[u8],
        fill: &mut dyn FnMut(&mut [u8]),
    ) -> io::Result<Vec<u8>> {
        let addr = address(dst)?;
        if TOKEN_END + 1 + IV + auth.len() + addr.len() + payload.len() > UDP_LIMIT {
            return Err(invalid("UDP datagram too large"));
        }
        let (mut packet, mut cipher) = self.uplink(auth, &self.udp_fake, fill);
        let at = packet.len();
        packet.extend_from_slice(&addr);
        packet.extend_from_slice(payload);
        cipher.encrypt_packet(packet.get_mut(at..).unwrap_or_default());
        Ok(packet)
    }

    /// One datagram to `dst` under the generation's auth as `auth` captured it.
    pub(crate) fn seal(&self, auth: &[u8], dst: &Address, payload: &[u8]) -> io::Result<Vec<u8>> {
        self.seal_with(auth, dst, payload, &mut random)
    }

    /// The source and payload of one datagram; publishes its auth once it fully parses.
    pub(crate) fn open(&self, packet: &[u8]) -> io::Result<(Address, Vec<u8>)> {
        let short = || io::Error::new(io::ErrorKind::UnexpectedEof, "blackstone: short packet");
        let (mut cipher, auth, used) = self.downlink(packet)?.ok_or_else(short)?;
        let mut plain = packet.get(used..).unwrap_or_default().to_vec();
        if !cipher.decrypt_packet(&mut plain) {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "blackstone: bad packet"));
        }
        let (source, at) = SOCKS.parse(&plain)?.ok_or_else(short)?;
        self.publish(auth);
        Ok((source, plain.split_off(at)))
    }

    /// The auth a new datagram session starts from.
    pub(crate) fn datagram_auth(&self) -> Vec<u8> {
        self.snapshot()
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;

    /// Go `transport/blackstone` output for password `synthetic:0a0b0c`, random bytes counting
    /// up from 01 (TCP) and 40 (UDP), UDP fake `abcd` (testdata/yf/blackstone_transport.json).
    const GOLDEN: &str = include_str!("../../testdata/yf/blackstone_transport.json");

    fn golden(name: &str) -> Vec<u8> {
        let all: serde_json::Value = serde_json::from_str(GOLDEN).unwrap();
        hex::decode(all[name].as_str().unwrap()).unwrap()
    }

    fn counting(start: u8) -> impl FnMut(&mut [u8]) {
        let mut next = start;
        move |buf: &mut [u8]| {
            for byte in buf {
                *byte = next;
                next = next.wrapping_add(1);
            }
        }
    }

    fn client(cipher: &str, fake: &str) -> Arc<Client> {
        Client::new("synthetic:0a0b0c", cipher, fake, "abcd").unwrap()
    }

    #[tokio::test]
    async fn the_stream_head_matches_go() {
        for (name, cipher, fake) in [("ctr128", "aes-128-ctr", ""), ("ctr256_fake", "AES-256-CTR", "16030100")] {
            let client = client(cipher, fake);
            let (io, mut server) = tokio::io::duplex(64 * 1024);
            let dest = Address::Domain("example.com".into(), 443);
            let mut stream = client
                .stream_with(Box::new(io), &dest, &mut counting(1))
                .unwrap();
            stream.flush().await.unwrap();
            stream.write_all(b"GET / HTTP/1.1\r\n").await.unwrap();
            stream.flush().await.unwrap();
            let want = golden(&format!("{name}_tcp"));
            let mut got = vec![0u8; want.len()];
            server.read_exact(&mut got).await.unwrap();
            assert_eq!(got, want, "{name}");
        }
    }

    #[tokio::test]
    async fn an_opened_stream_sends_the_same_bytes_with_the_head_first() {
        let client = client("aes-128-ctr", "");
        let (io, mut server) = tokio::io::duplex(64 * 1024);
        let dest = Address::Domain("example.com".into(), 443);
        let head = client.stream_head(&dest, &mut counting(1));
        let mut stream = client.open_with(Box::new(io), head).await.unwrap();
        let want = golden("ctr128_tcp");
        let head_len = want.len() - b"GET / HTTP/1.1\r\n".len();
        let mut head = vec![0u8; head_len];
        server.read_exact(&mut head).await.unwrap();
        assert_eq!(Some(&head[..]), want.get(..head_len));
        stream.write_all(b"GET / HTTP/1.1\r\n").await.unwrap();
        stream.flush().await.unwrap();
        let mut rest = vec![0u8; want.len() - head_len];
        server.read_exact(&mut rest).await.unwrap();
        assert_eq!(Some(&rest[..]), want.get(head_len..));
    }

    #[test]
    fn the_datagram_matches_go() {
        for (name, cipher, fake) in [("ctr128", "aes-128-ctr", ""), ("ctr256_fake", "AES-256-CTR", "16030100")] {
            let client = client(cipher, fake);
            let dst = Address::Socket("8.8.8.8:53".parse().unwrap());
            let got = client
                .seal_with(&client.datagram_auth(), &dst, b"dns-query", &mut counting(0x40))
                .unwrap();
            assert_eq!(got, golden(&format!("{name}_udp")), "{name}");
        }
    }

    fn server_head(client: &Client, auth: &[u8], iv: &[u8; 16]) -> Vec<u8> {
        let mut head = vec![0x33u8; RANDOM_END];
        head.extend_from_slice(&client.token);
        head.push(auth.len() as u8);
        head.extend_from_slice(auth);
        head.push(16);
        head.extend_from_slice(iv);
        head
    }

    #[tokio::test]
    async fn the_downlink_publishes_auth_only_after_a_full_head() {
        let client = client("aes-128-ctr", "");
        let (io, mut server) = tokio::io::duplex(64 * 1024);
        let mut stream = client
            .stream(Box::new(io), &Address::Domain("a.b".into(), 80))
            .unwrap();
        let iv = [7u8; 16];
        let mut wire = server_head(&client, &[9, 9, 9], &iv);
        let mut body = b"reply".to_vec();
        client.ctr(&iv).encrypt_packet(&mut body);
        wire.extend_from_slice(&body);
        server.write_all(&wire[..150]).await.unwrap();
        tokio::task::yield_now().await;
        assert_eq!(client.snapshot(), vec![0x0a, 0x0b, 0x0c]);
        server.write_all(&wire[150..]).await.unwrap();
        let mut got = [0u8; 5];
        stream.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"reply");
        assert_eq!(client.snapshot(), vec![3, 9, 9, 9]);
    }

    #[test]
    fn a_datagram_round_trips_and_a_bad_token_fails() {
        let client = client("aes-192-ctr", "");
        let iv = [5u8; 16];
        let mut packet = server_head(&client, &[1], &iv);
        let mut plain = Vec::new();
        SOCKS
            .write(&Address::Socket("1.1.1.1:53".parse().unwrap()), &mut plain)
            .unwrap();
        plain.extend_from_slice(b"answer");
        client.ctr(&iv).encrypt_packet(&mut plain);
        packet.extend_from_slice(&plain);
        let (source, payload) = client.open(&packet).unwrap();
        assert_eq!(source, Address::Socket("1.1.1.1:53".parse().unwrap()));
        assert_eq!(payload, b"answer");
        assert_eq!(client.snapshot(), vec![1, 1]);
        packet[RANDOM_END] ^= 1;
        assert!(client.open(&packet).is_err());
    }

    async fn uot_wire(version: u8) -> Vec<u8> {
        use concord_common::{PacketBuf, PacketSessionExt as _};
        let tasks = concord_common::Tasks::current(
            tokio_util::task::TaskTracker::new(),
            tokio_util::sync::CancellationToken::new(),
        );
        let (io, mut server) = tokio::io::duplex(64 * 1024);
        let hint = Address::Socket("1.1.1.1:53".parse().unwrap());
        let session = crate::uot::session_with(
            Box::new(io),
            version,
            &hint,
            &tasks,
            crate::addr_codec::UOT,
        )
        .unwrap();
        session.send(&mut PacketBuf::from_slice(b"q1"), &hint).await.unwrap();
        let v6 = Address::Socket("[2001:db8::1]:53".parse().unwrap());
        session.send(&mut PacketBuf::from_slice(b"q2"), &v6).await.unwrap();
        let want = golden(&format!("uot_v{version}")).len();
        let mut got = vec![0u8; want];
        server.read_exact(&mut got).await.unwrap();
        got
    }

    #[tokio::test]
    async fn the_uot_frames_match_go() {
        for version in [1u8, 2] {
            assert_eq!(uot_wire(version).await, golden(&format!("uot_v{version}")));
        }
        assert_eq!(
            crate::uot::destination(2),
            Address::Domain("sp.v2.udp-over-tcp.arpa".into(), 0)
        );
        assert_eq!(
            crate::uot::destination(1),
            Address::Domain("sp.udp-over-tcp.arpa".into(), 0)
        );
    }

    #[test]
    fn the_constructor_checks_match_go() {
        assert!(Client::new("nohex", "", "", "").is_err());
        assert!(Client::new("a:zz", "", "", "").is_err());
        assert!(Client::new("a:00", "dummy", "", "").is_err());
        assert!(Client::new("a:00", "aes-128-gcm", "", "").is_err());
        assert!(Client::new("a:00", "", &"00".repeat(129), "").is_err());
        assert!(Client::new(&format!("a:{}", "0".repeat(514)), "", "", "").is_err());
        assert!(Client::new("a:", "", "", "").is_ok());
    }
}
