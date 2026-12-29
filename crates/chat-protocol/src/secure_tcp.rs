use crate::binary::{BinaryCodecError, BinaryPacket};
use ring::aead::{Aad, CHACHA20_POLY1305, LessSafeKey, Nonce, UnboundKey};
use ring::agreement::{EphemeralPrivateKey, UnparsedPublicKey, X25519, agree_ephemeral};
use ring::hkdf::{HKDF_SHA256, KeyType, Salt};
use ring::rand::{SecureRandom, SystemRandom};
use ring::signature::{ED25519, Ed25519KeyPair, KeyPair, UnparsedPublicKey as SigPublicKey};
use sha2::{Digest, Sha256};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use thiserror::Error;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};

const HANDSHAKE_MAGIC: &[u8; 4] = b"CPT1";
const TRANSCRIPT_DOMAIN: &[u8] = b"chat-p2p-tcp-v1-handshake";
const INFO_C2S: &[u8] = b"chat-p2p-tcp-v1-c2s";
const INFO_S2C: &[u8] = b"chat-p2p-tcp-v1-s2c";

const CLIENT_HELLO_LEN: usize = 4 + 32 + 16; // 52 bytes
const SERVER_HELLO_LEN: usize = 4 + 32 + 16 + 32 + 64; // 148 bytes
const AEAD_TAG_LEN: usize = 16;

const FLAG_RAW: u8 = 0x00;
const FLAG_DEFLATE: u8 = 0x01;
const COMPRESS_THRESHOLD: usize = 256;
const MAX_FRAME_CIPHERTEXT_LEN: usize = 8 * 1024 * 1024;
const MAX_DECOMPRESSED_LEN: usize = 16 * 1024 * 1024;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

pub const DEFAULT_TCP_PORT: u16 = 9000;

#[derive(Debug, Error)]
pub enum SecureTcpError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("binary codec error: {0}")]
    Codec(#[from] BinaryCodecError),
    #[error("handshake timed out")]
    HandshakeTimeout,
    #[error("invalid protocol header (expected encrypted ChatP2P TCP v1)")]
    InvalidProtocolMagic,
    #[error("server identity signature verification failed")]
    InvalidServerSignature,
    #[error("server public key fingerprint mismatch (expected {expected}, got {actual})")]
    FingerprintMismatch { expected: String, actual: String },
    #[error("cryptographic failure: {0}")]
    Crypto(&'static str),
    #[error("encrypted frame authentication failed (tampered or corrupted stream)")]
    AuthenticationFailed,
    #[error("frame length invalid or exceeds limit: {0}")]
    InvalidFrameLength(usize),
    #[error("unsupported frame flag: 0x{0:02x}")]
    UnsupportedFlag(u8),
    #[error("decompression failed")]
    DecompressionFailed,
    #[error("invalid server endpoint: {0}")]
    InvalidEndpoint(String),
    #[error("session sequence counter exhausted")]
    SequenceExhausted,
}

pub type Result<T> = std::result::Result<T, SecureTcpError>;

/// Persistent Ed25519 server identity used to authenticate every 1-RTT X25519 handshake
/// without requiring external TLS certificates or domain setup.
#[derive(Clone)]
pub struct ServerIdentity {
    key_pair: Arc<Ed25519KeyPair>,
    public_key: [u8; 32],
    fingerprint_sha256: String,
}

impl ServerIdentity {
    /// Load an existing Ed25519 identity key from `path`, or generate and persist a new one.
    pub fn load_or_generate(path: &Path) -> Result<Self> {
        if path.exists() {
            let pkcs8 = std::fs::read(path)?;
            return Self::from_pkcs8(&pkcs8);
        }

        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let rng = SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng)
            .map_err(|_| SecureTcpError::Crypto("generate Ed25519 server identity"))?;
        std::fs::write(path, pkcs8.as_ref())?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
        }
        Self::from_pkcs8(pkcs8.as_ref())
    }

    /// Generate an ephemeral in-memory server identity (primarily for unit tests).
    pub fn generate_ephemeral() -> Result<Self> {
        let rng = SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng)
            .map_err(|_| SecureTcpError::Crypto("generate Ed25519 server identity"))?;
        Self::from_pkcs8(pkcs8.as_ref())
    }

    fn from_pkcs8(pkcs8: &[u8]) -> Result<Self> {
        let key_pair = Ed25519KeyPair::from_pkcs8(pkcs8)
            .map_err(|_| SecureTcpError::Crypto("parse Ed25519 PKCS#8 server identity"))?;
        let public_key: [u8; 32] = key_pair
            .public_key()
            .as_ref()
            .try_into()
            .map_err(|_| SecureTcpError::Crypto("invalid Ed25519 public key length"))?;
        let fingerprint_sha256 = pubkey_fingerprint_hex(&public_key);
        Ok(Self {
            key_pair: Arc::new(key_pair),
            public_key,
            fingerprint_sha256,
        })
    }

    pub fn public_key_bytes(&self) -> &[u8; 32] {
        &self.public_key
    }

    pub fn fingerprint_sha256(&self) -> &str {
        &self.fingerprint_sha256
    }
}

/// Parsed server connection target (supports `host:port`, `tcp://host:port`, `[::1]:port`,
/// optional `#<64-hex-sha256>` server public-key pin, and gracefully accepts legacy `ws://.../ws`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerEndpoint {
    pub host: String,
    pub port: u16,
    pub pinned_pubkey_sha256: Option<[u8; 32]>,
}

impl ServerEndpoint {
    pub fn parse(raw: &str) -> Result<Self> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(SecureTcpError::InvalidEndpoint("地址不能为空".to_string()));
        }

        let (addr_part, pinned_pubkey_sha256) = match trimmed.split_once('#') {
            Some((left, frag)) => {
                let fp = frag.trim().to_ascii_lowercase();
                let decoded = hex::decode(&fp).map_err(|_| {
                    SecureTcpError::InvalidEndpoint(
                        "服务器公钥指纹格式错误，需为 64 位十六进制 SHA-256".to_string(),
                    )
                })?;
                let pin: [u8; 32] = decoded.try_into().map_err(|_| {
                    SecureTcpError::InvalidEndpoint(
                        "服务器公钥指纹长度错误，需为 64 位十六进制 SHA-256".to_string(),
                    )
                })?;
                (left.trim(), Some(pin))
            }
            None => (trimmed, None),
        };

        let without_scheme = addr_part
            .strip_prefix("tcp://")
            .or_else(|| addr_part.strip_prefix("cpt://"))
            .or_else(|| addr_part.strip_prefix("ws://"))
            .or_else(|| addr_part.strip_prefix("wss://"))
            .or_else(|| addr_part.strip_prefix("http://"))
            .or_else(|| addr_part.strip_prefix("https://"))
            .unwrap_or(addr_part);

        let authority = without_scheme
            .split('/')
            .next()
            .unwrap_or("")
            .trim();
        if authority.is_empty() {
            return Err(SecureTcpError::InvalidEndpoint(format!("无效地址: {raw}")));
        }

        let (host, port) = if let Some(rest) = authority.strip_prefix('[') {
            let Some((ipv6_host, after_bracket)) = rest.split_once(']') else {
                return Err(SecureTcpError::InvalidEndpoint(format!(
                    "IPv6 地址缺少右括号: {raw}"
                )));
            };
            let port = if let Some(port_str) = after_bracket.strip_prefix(':') {
                port_str.parse::<u16>().map_err(|_| {
                    SecureTcpError::InvalidEndpoint(format!("无效端口号: {port_str}"))
                })?
            } else if after_bracket.is_empty() {
                DEFAULT_TCP_PORT
            } else {
                return Err(SecureTcpError::InvalidEndpoint(format!("无效地址: {raw}")));
            };
            (ipv6_host.to_string(), port)
        } else if let Some((h, port_str)) = authority.rsplit_once(':') {
            if h.contains(':') {
                // Bare IPv6 address without brackets or port.
                (authority.to_string(), DEFAULT_TCP_PORT)
            } else {
                let port = port_str.parse::<u16>().map_err(|_| {
                    SecureTcpError::InvalidEndpoint(format!("无效端口号: {port_str}"))
                })?;
                (h.to_string(), port)
            }
        } else {
            (authority.to_string(), DEFAULT_TCP_PORT)
        };

        if host.is_empty() {
            return Err(SecureTcpError::InvalidEndpoint(format!("缺少主机名: {raw}")));
        }

        Ok(Self {
            host,
            port,
            pinned_pubkey_sha256,
        })
    }

    pub fn host_port(&self) -> (&str, u16) {
        (&self.host, self.port)
    }
}

/// Encrypted full-duplex reader half of a `CPT1` session.
pub struct SecureTcpReader {
    stream: OwnedReadHalf,
    key: LessSafeKey,
    seq: u64,
}

/// Encrypted full-duplex writer half of a `CPT1` session.
pub struct SecureTcpWriter {
    stream: OwnedWriteHalf,
    key: LessSafeKey,
    seq: u64,
}

/// Paired encrypted TCP connection with authenticated server public-key fingerprint.
pub struct SecureTcpConnection {
    pub reader: SecureTcpReader,
    pub writer: SecureTcpWriter,
    pub server_fingerprint_sha256: String,
}

impl SecureTcpConnection {
    /// Connect to a server endpoint, disable Nagle (`TCP_NODELAY`), and complete the 1-RTT
    /// X25519 + Ed25519 handshake to establish ChaCha20-Poly1305 bidirectional encryption.
    pub async fn connect_client(endpoint_str: &str) -> Result<Self> {
        let endpoint = ServerEndpoint::parse(endpoint_str)?;
        let stream = tokio::time::timeout(
            HANDSHAKE_TIMEOUT,
            TcpStream::connect(endpoint.host_port()),
        )
        .await
        .map_err(|_| SecureTcpError::HandshakeTimeout)??;
        Self::handshake_client(stream, endpoint.pinned_pubkey_sha256).await
    }

    /// Perform the client side of the 1-RTT `CPT1` handshake over an established `TcpStream`.
    pub async fn handshake_client(
        mut stream: TcpStream,
        pinned_pubkey_sha256: Option<[u8; 32]>,
    ) -> Result<Self> {
        let _ = stream.set_nodelay(true);
        tokio::time::timeout(HANDSHAKE_TIMEOUT, async move {
            let rng = SystemRandom::new();
            let client_priv = EphemeralPrivateKey::generate(&X25519, &rng)
                .map_err(|_| SecureTcpError::Crypto("generate client X25519 key"))?;
            let client_pub_bytes: [u8; 32] = client_priv
                .compute_public_key()
                .map_err(|_| SecureTcpError::Crypto("compute client X25519 pubkey"))?
                .as_ref()
                .try_into()
                .map_err(|_| SecureTcpError::Crypto("invalid client pubkey length"))?;
            let mut client_nonce = [0u8; 16];
            rng.fill(&mut client_nonce)
                .map_err(|_| SecureTcpError::Crypto("generate client nonce"))?;

            let mut client_hello = [0u8; CLIENT_HELLO_LEN];
            client_hello[0..4].copy_from_slice(HANDSHAKE_MAGIC);
            client_hello[4..36].copy_from_slice(&client_pub_bytes);
            client_hello[36..52].copy_from_slice(&client_nonce);
            stream.write_all(&client_hello).await?;

            let mut server_hello = [0u8; SERVER_HELLO_LEN];
            stream.read_exact(&mut server_hello).await?;
            if &server_hello[0..4] != HANDSHAKE_MAGIC {
                return Err(SecureTcpError::InvalidProtocolMagic);
            }

            let server_eph_pub: [u8; 32] = server_hello[4..36].try_into().unwrap();
            let server_nonce: [u8; 16] = server_hello[36..52].try_into().unwrap();
            let server_static_pub: [u8; 32] = server_hello[52..84].try_into().unwrap();
            let server_sig = &server_hello[84..148];

            let actual_fp_bytes = pubkey_fingerprint_bytes(&server_static_pub);
            let actual_fp_hex = hex::encode(actual_fp_bytes);
            if let Some(expected_fp) = pinned_pubkey_sha256 {
                if actual_fp_bytes != expected_fp {
                    return Err(SecureTcpError::FingerprintMismatch {
                        expected: hex::encode(expected_fp),
                        actual: actual_fp_hex,
                    });
                }
            }

            let transcript = compute_transcript(
                &client_pub_bytes,
                &client_nonce,
                &server_eph_pub,
                &server_nonce,
                &server_static_pub,
            );
            SigPublicKey::new(&ED25519, &server_static_pub)
                .verify(&transcript, server_sig)
                .map_err(|_| SecureTcpError::InvalidServerSignature)?;

            let (c2s_key, s2c_key) = agree_and_derive_keys(client_priv, &server_eph_pub, &transcript)?;
            let (read_half, write_half) = stream.into_split();
            Ok(Self {
                reader: SecureTcpReader {
                    stream: read_half,
                    key: s2c_key,
                    seq: 0,
                },
                writer: SecureTcpWriter {
                    stream: write_half,
                    key: c2s_key,
                    seq: 0,
                },
                server_fingerprint_sha256: actual_fp_hex,
            })
        })
        .await
        .map_err(|_| SecureTcpError::HandshakeTimeout)?
    }

    /// Perform the server side of the 1-RTT `CPT1` handshake over an accepted `TcpStream`.
    pub async fn accept_server(mut stream: TcpStream, identity: &ServerIdentity) -> Result<Self> {
        let _ = stream.set_nodelay(true);
        tokio::time::timeout(HANDSHAKE_TIMEOUT, async move {
            let mut client_hello = [0u8; CLIENT_HELLO_LEN];
            stream.read_exact(&mut client_hello).await?;
            if &client_hello[0..4] != HANDSHAKE_MAGIC {
                return Err(SecureTcpError::InvalidProtocolMagic);
            }

            let client_eph_pub: [u8; 32] = client_hello[4..36].try_into().unwrap();
            let client_nonce: [u8; 16] = client_hello[36..52].try_into().unwrap();

            let rng = SystemRandom::new();
            let server_priv = EphemeralPrivateKey::generate(&X25519, &rng)
                .map_err(|_| SecureTcpError::Crypto("generate server X25519 key"))?;
            let server_eph_pub: [u8; 32] = server_priv
                .compute_public_key()
                .map_err(|_| SecureTcpError::Crypto("compute server X25519 pubkey"))?
                .as_ref()
                .try_into()
                .map_err(|_| SecureTcpError::Crypto("invalid server pubkey length"))?;
            let mut server_nonce = [0u8; 16];
            rng.fill(&mut server_nonce)
                .map_err(|_| SecureTcpError::Crypto("generate server nonce"))?;

            let transcript = compute_transcript(
                &client_eph_pub,
                &client_nonce,
                &server_eph_pub,
                &server_nonce,
                identity.public_key_bytes(),
            );
            let signature = identity.key_pair.sign(&transcript);

            let mut server_hello = [0u8; SERVER_HELLO_LEN];
            server_hello[0..4].copy_from_slice(HANDSHAKE_MAGIC);
            server_hello[4..36].copy_from_slice(&server_eph_pub);
            server_hello[36..52].copy_from_slice(&server_nonce);
            server_hello[52..84].copy_from_slice(identity.public_key_bytes());
            server_hello[84..148].copy_from_slice(signature.as_ref());
            stream.write_all(&server_hello).await?;

            let (c2s_key, s2c_key) = agree_and_derive_keys(server_priv, &client_eph_pub, &transcript)?;
            let (read_half, write_half) = stream.into_split();
            Ok(Self {
                reader: SecureTcpReader {
                    stream: read_half,
                    key: c2s_key,
                    seq: 0,
                },
                writer: SecureTcpWriter {
                    stream: write_half,
                    key: s2c_key,
                    seq: 0,
                },
                server_fingerprint_sha256: identity.fingerprint_sha256().to_string(),
            })
        })
        .await
        .map_err(|_| SecureTcpError::HandshakeTimeout)?
    }
}

impl SecureTcpWriter {
    /// Encode, optionally deflate-compress (when >= 256B and beneficial), authenticate + encrypt
    /// with ChaCha20-Poly1305, and write as a single contiguous TCP frame.
    pub async fn send_packet<P: BinaryPacket>(&mut self, pkt: &P) -> Result<()> {
        let raw = pkt.encode_binary();
        let compressed;
        let (flag, payload): (u8, &[u8]) = if raw.len() >= COMPRESS_THRESHOLD {
            compressed = miniz_oxide::deflate::compress_to_vec(&raw, 6);
            if compressed.len() + 4 < raw.len() {
                (FLAG_DEFLATE, &compressed)
            } else {
                (FLAG_RAW, &raw)
            }
        } else {
            (FLAG_RAW, &raw)
        };

        let ciphertext_len = 1usize
            .checked_add(payload.len())
            .and_then(|v| v.checked_add(AEAD_TAG_LEN))
            .ok_or(SecureTcpError::InvalidFrameLength(usize::MAX))?;
        if ciphertext_len > MAX_FRAME_CIPHERTEXT_LEN {
            return Err(SecureTcpError::InvalidFrameLength(ciphertext_len));
        }

        let seq = self.seq;
        self.seq = self
            .seq
            .checked_add(1)
            .ok_or(SecureTcpError::SequenceExhausted)?;

        let len_be = (ciphertext_len as u32).to_be_bytes();
        let mut frame = Vec::with_capacity(4 + ciphertext_len);
        frame.extend_from_slice(&len_be);
        frame.push(flag);
        frame.extend_from_slice(payload);

        let tag = self
            .key
            .seal_in_place_separate_tag(
                make_nonce(seq),
                Aad::from(&len_be),
                &mut frame[4..],
            )
            .map_err(|_| SecureTcpError::Crypto("ChaCha20-Poly1305 seal"))?;
        frame.extend_from_slice(tag.as_ref());

        self.stream.write_all(&frame).await?;
        Ok(())
    }

    pub async fn shutdown(&mut self) {
        let _ = self.stream.shutdown().await;
    }
}

impl SecureTcpReader {
    /// Read, decrypt + verify ChaCha20-Poly1305, decompress if flagged, and decode the next packet.
    /// Returns `Ok(None)` when the peer closes the connection cleanly on a frame boundary.
    pub async fn recv_packet<P: BinaryPacket>(&mut self) -> Result<Option<P>> {
        let mut len_be = [0u8; 4];
        let n = self.stream.read(&mut len_be[..1]).await?;
        if n == 0 {
            return Ok(None);
        }
        self.stream.read_exact(&mut len_be[1..]).await?;

        let ciphertext_len = u32::from_be_bytes(len_be) as usize;
        if ciphertext_len < 1 + AEAD_TAG_LEN || ciphertext_len > MAX_FRAME_CIPHERTEXT_LEN {
            return Err(SecureTcpError::InvalidFrameLength(ciphertext_len));
        }

        let mut buf = vec![0u8; ciphertext_len];
        self.stream.read_exact(&mut buf).await?;

        let seq = self.seq;
        self.seq = self
            .seq
            .checked_add(1)
            .ok_or(SecureTcpError::SequenceExhausted)?;

        let plaintext = self
            .key
            .open_in_place(make_nonce(seq), Aad::from(&len_be), &mut buf)
            .map_err(|_| SecureTcpError::AuthenticationFailed)?;

        let flag = plaintext[0];
        let body = &plaintext[1..];
        let pkt = match flag {
            FLAG_RAW => P::decode_binary(body)?,
            FLAG_DEFLATE => {
                let decompressed =
                    miniz_oxide::inflate::decompress_to_vec_with_limit(body, MAX_DECOMPRESSED_LEN)
                        .map_err(|_| SecureTcpError::DecompressionFailed)?;
                P::decode_binary(&decompressed)?
            }
            other => return Err(SecureTcpError::UnsupportedFlag(other)),
        };
        Ok(Some(pkt))
    }
}

// ---------------------------------------------------------------------------
// Internal cryptographic helpers
// ---------------------------------------------------------------------------

struct KeyLen32;

impl KeyType for KeyLen32 {
    fn len(&self) -> usize {
        32
    }
}

fn make_nonce(seq: u64) -> Nonce {
    let mut raw = [0u8; 12];
    raw[4..12].copy_from_slice(&seq.to_be_bytes());
    Nonce::assume_unique_for_key(raw)
}

fn pubkey_fingerprint_bytes(pubkey: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(pubkey);
    h.finalize().into()
}

fn pubkey_fingerprint_hex(pubkey: &[u8; 32]) -> String {
    hex::encode(pubkey_fingerprint_bytes(pubkey))
}

fn compute_transcript(
    client_eph_pub: &[u8; 32],
    client_nonce: &[u8; 16],
    server_eph_pub: &[u8; 32],
    server_nonce: &[u8; 16],
    server_static_pub: &[u8; 32],
) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(TRANSCRIPT_DOMAIN);
    hasher.update(client_eph_pub);
    hasher.update(client_nonce);
    hasher.update(server_eph_pub);
    hasher.update(server_nonce);
    hasher.update(server_static_pub);
    hasher.finalize().into()
}

fn agree_and_derive_keys(
    my_priv: EphemeralPrivateKey,
    peer_pub: &[u8; 32],
    transcript: &[u8; 32],
) -> Result<(LessSafeKey, LessSafeKey)> {
    let peer_key = UnparsedPublicKey::new(&X25519, peer_pub);
    agree_ephemeral(my_priv, &peer_key, |shared_secret| {
        let salt = Salt::new(HKDF_SHA256, transcript);
        let prk = salt.extract(shared_secret);

        let mut c2s_bytes = [0u8; 32];
        prk.expand(&[INFO_C2S], KeyLen32)
            .map_err(|_| SecureTcpError::Crypto("HKDF expand c2s"))?
            .fill(&mut c2s_bytes)
            .map_err(|_| SecureTcpError::Crypto("HKDF fill c2s"))?;

        let mut s2c_bytes = [0u8; 32];
        prk.expand(&[INFO_S2C], KeyLen32)
            .map_err(|_| SecureTcpError::Crypto("HKDF expand s2c"))?
            .fill(&mut s2c_bytes)
            .map_err(|_| SecureTcpError::Crypto("HKDF fill s2c"))?;

        let c2s_key = UnboundKey::new(&CHACHA20_POLY1305, &c2s_bytes)
            .map(LessSafeKey::new)
            .map_err(|_| SecureTcpError::Crypto("init c2s ChaCha20-Poly1305 key"))?;
        let s2c_key = UnboundKey::new(&CHACHA20_POLY1305, &s2c_bytes)
            .map(LessSafeKey::new)
            .map_err(|_| SecureTcpError::Crypto("init s2c ChaCha20-Poly1305 key"))?;
        Ok((c2s_key, s2c_key))
    })
    .map_err(|_| SecureTcpError::Crypto("X25519 key agreement"))?
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::ChatMessage;
    use crate::ws::{ClientPacket, ServerPacket};
    use tokio::net::TcpListener;
    use uuid::Uuid;

    #[test]
    fn parse_server_endpoint_variants() {
        let e1 = ServerEndpoint::parse("127.0.0.1:9000").unwrap();
        assert_eq!(e1.host, "127.0.0.1");
        assert_eq!(e1.port, 9000);
        assert_eq!(e1.pinned_pubkey_sha256, None);

        let e2 = ServerEndpoint::parse("ws://chat.example.com:9100/ws").unwrap();
        assert_eq!(e2.host, "chat.example.com");
        assert_eq!(e2.port, 9100);

        let e3 = ServerEndpoint::parse("tcp://[::1]:9005").unwrap();
        assert_eq!(e3.host, "::1");
        assert_eq!(e3.port, 9005);

        let e4 = ServerEndpoint::parse("example.com").unwrap();
        assert_eq!(e4.host, "example.com");
        assert_eq!(e4.port, DEFAULT_TCP_PORT);

        let pin = "ab".repeat(32);
        let e5 = ServerEndpoint::parse(&format!("10.0.0.1:9000#{pin}")).unwrap();
        assert_eq!(e5.host, "10.0.0.1");
        assert_eq!(e5.port, 9000);
        assert_eq!(e5.pinned_pubkey_sha256, Some([0xab; 32]));
    }

    #[tokio::test]
    async fn encrypted_tcp_handshake_compression_pinning_and_tamper_rejection() {
        let identity = ServerIdentity::generate_ephemeral().unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        // 1. Valid connection with exact server fingerprint pin + small & large compressed packets.
        let id_srv = identity.clone();
        let server_task = tokio::spawn(async move {
            let (sock, _) = listener.accept().await.unwrap();
            let mut conn = SecureTcpConnection::accept_server(sock, &id_srv)
                .await
                .unwrap();

            let pkt1: ClientPacket = conn.reader.recv_packet().await.unwrap().unwrap();
            assert!(matches!(pkt1, ClientPacket::Ping));
            conn.writer.send_packet(&ServerPacket::Pong).await.unwrap();

            // Send a large repetitive HistoryLoaded packet to trigger automatic deflate compression.
            let peer_id = Uuid::new_v4().to_string();
            let msgs: Vec<ChatMessage> = (0..40)
                .map(|i| ChatMessage {
                    id: Uuid::new_v4().to_string(),
                    from_user_id: peer_id.clone(),
                    to_user_id: peer_id.clone(),
                    content: format!("这是第 {i} 条用于验证加密二进制TCP自动压缩的测试消息内容。"),
                    created_at_ms: 1_798_505_000_000 + i,
                })
                .collect();
            conn.writer
                .send_packet(&ServerPacket::HistoryLoaded {
                    peer_user_id: peer_id,
                    messages: msgs,
                })
                .await
                .unwrap();
            conn.writer.shutdown().await;
            listener
        });

        let pinned_target = format!("{}#{}", addr, identity.fingerprint_sha256());
        let mut client = SecureTcpConnection::connect_client(&pinned_target)
            .await
            .unwrap();
        assert_eq!(client.server_fingerprint_sha256, identity.fingerprint_sha256());

        client.writer.send_packet(&ClientPacket::Ping).await.unwrap();
        let pong: ServerPacket = client.reader.recv_packet().await.unwrap().unwrap();
        assert!(matches!(pong, ServerPacket::Pong));

        let hist: ServerPacket = client.reader.recv_packet().await.unwrap().unwrap();
        match hist {
            ServerPacket::HistoryLoaded { messages, .. } => assert_eq!(messages.len(), 40),
            other => panic!("expected HistoryLoaded, got {other:?}"),
        }
        assert!(client.reader.recv_packet::<ServerPacket>().await.unwrap().is_none());

        let listener = server_task.await.unwrap();

        // 2. Wrong fingerprint pin MUST be rejected!
        let id_srv2 = identity.clone();
        let srv2 = tokio::spawn(async move {
            let (sock, _) = listener.accept().await.unwrap();
            let _ = SecureTcpConnection::accept_server(sock, &id_srv2).await;
            listener
        });
        let wrong_pin = format!("{}#{}", addr, "00".repeat(32));
        let err = SecureTcpConnection::connect_client(&wrong_pin)
            .await
            .err()
            .expect("wrong server fingerprint pin must fail");
        assert!(matches!(err, SecureTcpError::FingerprintMismatch { .. }));
        let listener = srv2.await.unwrap();

        // 3. Corrupted / tampered ciphertext MUST fail AEAD authentication!
        let id_srv3 = identity.clone();
        let srv3 = tokio::spawn(async move {
            let (sock, _) = listener.accept().await.unwrap();
            let mut conn = SecureTcpConnection::accept_server(sock, &id_srv3)
                .await
                .unwrap();
            let res = conn.reader.recv_packet::<ClientPacket>().await;
            assert!(
                matches!(res, Err(SecureTcpError::AuthenticationFailed)),
                "expected AuthenticationFailed, got {res:?}"
            );
        });

        let mut client3 = SecureTcpConnection::connect_client(&addr.to_string())
            .await
            .unwrap();
        // Write a forged encrypted frame (valid length, bogus ciphertext/tag).
        let mut forged = Vec::new();
        forged.extend_from_slice(&(20u32).to_be_bytes());
        forged.extend_from_slice(&[0x55u8; 20]);
        client3.writer.stream.write_all(&forged).await.unwrap();
        srv3.await.unwrap();
    }
}
