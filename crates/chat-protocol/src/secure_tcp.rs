use crate::binary::{BinaryCodecError, BinaryPacket};
use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::{CertificateError, DigitallySignedStruct, Error as TlsError, SignatureScheme};
use sha2::{Digest, Sha256};
use std::fmt;
use std::net::IpAddr;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use thiserror::Error;
use tokio::io::{AsyncReadExt, AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::net::TcpStream;
use tokio_rustls::{TlsAcceptor, TlsConnector, TlsStream};

const TLS_ALPN: &[u8] = b"chat-p2p/1";
const DEFAULT_SNI_HOST: &str = "chat-p2p.local";

const FLAG_RAW: u8 = 0x00;
const FLAG_DEFLATE: u8 = 0x01;
const COMPRESS_THRESHOLD: usize = 256;
const MAX_FRAME_LEN: usize = 8 * 1024 * 1024;
const MAX_DECOMPRESSED_LEN: usize = 16 * 1024 * 1024;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

pub const DEFAULT_TCP_PORT: u16 = 9000;

#[derive(Debug, Error)]
pub enum SecureTcpError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("binary codec error: {0}")]
    Codec(#[from] BinaryCodecError),
    #[error("TCP connect timed out")]
    ConnectTimeout,
    #[error("TLS 1.3 handshake timed out")]
    HandshakeTimeout,
    #[error("TLS 1.3 error: {0}")]
    Tls(String),
    #[error("server certificate fingerprint mismatch (expected {expected}, got {actual})")]
    FingerprintMismatch { expected: String, actual: String },
    #[error("cryptographic failure: {0}")]
    Crypto(&'static str),
    #[error("frame length invalid or exceeds limit: {0}")]
    InvalidFrameLength(usize),
    #[error("unsupported frame flag: 0x{0:02x}")]
    UnsupportedFlag(u8),
    #[error("decompression failed")]
    DecompressionFailed,
    #[error("invalid server endpoint: {0}")]
    InvalidEndpoint(String),
}

pub type Result<T> = std::result::Result<T, SecureTcpError>;

/// Persistent Ed25519 server identity + deterministic self-signed X.509 v3 certificate
/// powering standard RFC 8446 TLS 1.3 without external CA certificates or domain setup.
#[derive(Clone)]
pub struct ServerIdentity {
    acceptor: TlsAcceptor,
    fingerprint_sha256: String,
}

impl ServerIdentity {
    /// Load an existing Ed25519 PKCS#8 identity key from `path`, or generate and persist a new one.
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
        let cert_bytes = build_deterministic_ed25519_cert(&key_pair);
        let fingerprint_sha256 = hex::encode(Sha256::digest(&cert_bytes));

        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let cert_der = CertificateDer::from(cert_bytes);
        let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pkcs8.to_vec()));

        let mut tls_cfg = rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|e| SecureTcpError::Tls(format!("configure TLS 1.3 versions: {e}")))?
            .with_no_client_auth()
            .with_single_cert(vec![cert_der], key_der)
            .map_err(|e| SecureTcpError::Tls(format!("configure server cert: {e}")))?;
        tls_cfg.alpn_protocols = vec![TLS_ALPN.to_vec()];

        Ok(Self {
            acceptor: TlsAcceptor::from(Arc::new(tls_cfg)),
            fingerprint_sha256,
        })
    }

    /// SHA-256 hex fingerprint of the server's deterministic X.509 certificate.
    pub fn fingerprint_sha256(&self) -> &str {
        &self.fingerprint_sha256
    }
}

/// Parsed server connection target (supports `host:port`, `tcp://host:port`, `tls://host:port`,
/// `[::1]:port`, optional `#<64-hex-sha256>` server cert fingerprint pin, and legacy `ws://.../ws`).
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
                        "服务器证书指纹格式错误，需为 64 位十六进制 SHA-256".to_string(),
                    )
                })?;
                let pin: [u8; 32] = decoded.try_into().map_err(|_| {
                    SecureTcpError::InvalidEndpoint(
                        "服务器证书指纹长度错误，需为 64 位十六进制 SHA-256".to_string(),
                    )
                })?;
                (left.trim(), Some(pin))
            }
            None => (trimmed, None),
        };

        let without_scheme = addr_part
            .strip_prefix("tls://")
            .or_else(|| addr_part.strip_prefix("tcp://"))
            .or_else(|| addr_part.strip_prefix("cpt://"))
            .or_else(|| addr_part.strip_prefix("ws://"))
            .or_else(|| addr_part.strip_prefix("wss://"))
            .or_else(|| addr_part.strip_prefix("http://"))
            .or_else(|| addr_part.strip_prefix("https://"))
            .unwrap_or(addr_part);

        let authority = without_scheme.split('/').next().unwrap_or("").trim();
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

    fn tls_server_name(&self) -> ServerName<'static> {
        if let Ok(ip) = self.host.parse::<IpAddr>() {
            return ServerName::from(ip);
        }
        if let Ok(name) = ServerName::try_from(self.host.clone()) {
            return name;
        }
        ServerName::try_from(DEFAULT_SNI_HOST.to_string()).expect("valid default SNI host")
    }
}

/// Full-duplex reader half of a standard TLS 1.3 encrypted binary TCP session.
pub struct SecureTcpReader {
    stream: ReadHalf<TlsStream<TcpStream>>,
}

/// Full-duplex writer half of a standard TLS 1.3 encrypted binary TCP session.
pub struct SecureTcpWriter {
    stream: WriteHalf<TlsStream<TcpStream>>,
}

/// Paired standard TLS 1.3 connection with authenticated server certificate SHA-256 fingerprint.
pub struct SecureTcpConnection {
    pub reader: SecureTcpReader,
    pub writer: SecureTcpWriter,
    pub server_fingerprint_sha256: String,
}

impl SecureTcpConnection {
    /// Connect to a server endpoint, disable Nagle (`TCP_NODELAY`), and complete a standard
    /// RFC 8446 TLS 1.3 handshake (with optional SHA-256 certificate fingerprint pinning).
    pub async fn connect_client(endpoint_str: &str) -> Result<Self> {
        let endpoint = ServerEndpoint::parse(endpoint_str)?;
        let stream = tokio::time::timeout(
            CONNECT_TIMEOUT,
            TcpStream::connect(endpoint.host_port()),
        )
        .await
        .map_err(|_| SecureTcpError::ConnectTimeout)??;
        let sni = endpoint.tls_server_name();
        Self::handshake_client(stream, sni, endpoint.pinned_pubkey_sha256).await
    }

    /// Perform the client side of a standard TLS 1.3 handshake over an established `TcpStream`.
    pub async fn handshake_client(
        stream: TcpStream,
        server_name: ServerName<'static>,
        pinned_cert_sha256: Option<[u8; 32]>,
    ) -> Result<Self> {
        let _ = stream.set_nodelay(true);
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let observed_fp: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
        let mismatch: Arc<Mutex<Option<(String, String)>>> = Arc::new(Mutex::new(None));

        let verifier = Arc::new(ChatServerCertVerifier {
            expected_sha256: pinned_cert_sha256.map(hex::encode),
            observed_fp: observed_fp.clone(),
            mismatch: mismatch.clone(),
            provider: provider.clone(),
        });

        let mut tls_cfg = rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|e| SecureTcpError::Tls(format!("configure TLS 1.3 client versions: {e}")))?
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_no_client_auth();
        tls_cfg.alpn_protocols = vec![TLS_ALPN.to_vec()];
        // Per RFC 6066 Section 3, omit DNS SNI when connecting by literal IP address
        // (prevents unfiled-domain SNI TCP RSTs on domestic IDC / cloud gateways).
        tls_cfg.enable_sni = matches!(server_name, ServerName::DnsName(_));

        let connector = TlsConnector::from(Arc::new(tls_cfg));
        let tls_stream = match tokio::time::timeout(
            HANDSHAKE_TIMEOUT,
            connector.connect(server_name, stream),
        )
        .await
        {
            Ok(Ok(s)) => s,
            Ok(Err(e)) => {
                if let Some((expected, actual)) = mismatch.lock().unwrap().take() {
                    return Err(SecureTcpError::FingerprintMismatch { expected, actual });
                }
                return Err(SecureTcpError::Tls(e.to_string()));
            }
            Err(_) => return Err(SecureTcpError::HandshakeTimeout),
        };

        let server_fingerprint_sha256 = observed_fp
            .lock()
            .unwrap()
            .clone()
            .unwrap_or_default();
        let (read_half, write_half) = tokio::io::split(TlsStream::Client(tls_stream));
        Ok(Self {
            reader: SecureTcpReader { stream: read_half },
            writer: SecureTcpWriter { stream: write_half },
            server_fingerprint_sha256,
        })
    }

    /// Perform the server side of a standard TLS 1.3 handshake over an accepted `TcpStream`.
    pub async fn accept_server(stream: TcpStream, identity: &ServerIdentity) -> Result<Self> {
        let _ = stream.set_nodelay(true);
        let tls_stream = tokio::time::timeout(HANDSHAKE_TIMEOUT, identity.acceptor.accept(stream))
            .await
            .map_err(|_| SecureTcpError::HandshakeTimeout)?
            .map_err(|e| SecureTcpError::Tls(e.to_string()))?;

        let (read_half, write_half) = tokio::io::split(TlsStream::Server(tls_stream));
        Ok(Self {
            reader: SecureTcpReader { stream: read_half },
            writer: SecureTcpWriter { stream: write_half },
            server_fingerprint_sha256: identity.fingerprint_sha256().to_string(),
        })
    }
}

impl SecureTcpWriter {
    /// Encode as compact binary, optionally deflate-compress (>= 256B when smaller),
    /// and send immediately over the TLS 1.3 encrypted stream.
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

        let body_len = 1usize
            .checked_add(payload.len())
            .ok_or(SecureTcpError::InvalidFrameLength(usize::MAX))?;
        if body_len > MAX_FRAME_LEN {
            return Err(SecureTcpError::InvalidFrameLength(body_len));
        }

        let mut frame = Vec::with_capacity(4 + body_len);
        frame.extend_from_slice(&(body_len as u32).to_be_bytes());
        frame.push(flag);
        frame.extend_from_slice(payload);

        self.stream.write_all(&frame).await?;
        self.stream.flush().await?;
        Ok(())
    }

    pub async fn shutdown(&mut self) {
        let _ = self.stream.shutdown().await;
    }
}

impl SecureTcpReader {
    /// Read, decompress if flagged, and decode the next compact binary packet from the TLS 1.3 stream.
    /// Returns `Ok(None)` when the peer closes cleanly on a frame boundary.
    pub async fn recv_packet<P: BinaryPacket>(&mut self) -> Result<Option<P>> {
        let mut len_be = [0u8; 4];
        let n = self.stream.read(&mut len_be[..1]).await?;
        if n == 0 {
            return Ok(None);
        }
        self.stream.read_exact(&mut len_be[1..]).await?;

        let body_len = u32::from_be_bytes(len_be) as usize;
        if body_len == 0 || body_len > MAX_FRAME_LEN {
            return Err(SecureTcpError::InvalidFrameLength(body_len));
        }

        let mut buf = vec![0u8; body_len];
        self.stream.read_exact(&mut buf).await?;

        let flag = buf[0];
        let body = &buf[1..];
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
// Custom rustls ServerCertVerifier (enforces TLS 1.3 key proof + optional SHA-256 pin)
// ---------------------------------------------------------------------------

struct ChatServerCertVerifier {
    expected_sha256: Option<String>,
    observed_fp: Arc<Mutex<Option<String>>>,
    mismatch: Arc<Mutex<Option<(String, String)>>>,
    provider: Arc<CryptoProvider>,
}

impl fmt::Debug for ChatServerCertVerifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ChatServerCertVerifier")
            .field("pinned", &self.expected_sha256.is_some())
            .finish()
    }
}

impl ServerCertVerifier for ChatServerCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, TlsError> {
        let actual = hex::encode(Sha256::digest(end_entity.as_ref()));
        *self.observed_fp.lock().unwrap() = Some(actual.clone());
        if let Some(expected) = self.expected_sha256.as_ref() {
            if &actual != expected {
                *self.mismatch.lock().unwrap() = Some((expected.clone(), actual));
                return Err(TlsError::InvalidCertificate(CertificateError::UnknownIssuer));
            }
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, TlsError> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, TlsError> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

// ---------------------------------------------------------------------------
// Deterministic RFC 5280 / RFC 8410 DER self-signed Ed25519 X.509 v3 cert
// (same Ed25519 private key => byte-identical cert & stable SHA-256 across restarts!)
// ---------------------------------------------------------------------------

fn build_deterministic_ed25519_cert(key_pair: &Ed25519KeyPair) -> Vec<u8> {
    // OID 1.3.101.112 (id-Ed25519)
    let ed25519_alg_id = der_sequence(&der_oid(&[0x2B, 0x65, 0x70]));

    // Version: [0] EXPLICIT INTEGER 2 (X.509 v3)
    let version = der_explicit(0, &der_integer(&[0x02]));

    // Deterministic positive 8-byte serial derived from SHA-256(public_key).
    let pub_hash = Sha256::digest(key_pair.public_key().as_ref());
    let mut serial_bytes = [0u8; 8];
    serial_bytes.copy_from_slice(&pub_hash[..8]);
    serial_bytes[0] &= 0x7F;
    if serial_bytes[0] == 0 {
        serial_bytes[0] = 1;
    }
    let serial = der_integer(&serial_bytes);

    // Subject & Issuer: CN=chat-p2p.local
    let cn_attr = der_sequence(&concat_slices(&[
        &der_oid(&[0x55, 0x04, 0x03]),
        &der_utf8_string(DEFAULT_SNI_HOST),
    ]));
    let name = der_sequence(&der_set(&cn_attr));

    // Validity: 2025-01-01 to 2045-01-01 (UTCTime)
    let validity = der_sequence(&concat_slices(&[
        &der_utc_time("250101000000Z"),
        &der_utc_time("450101000000Z"),
    ]));

    let spki = der_sequence(&concat_slices(&[
        &ed25519_alg_id,
        &der_bit_string(key_pair.public_key().as_ref()),
    ]));

    // SubjectAlternativeName: DNS:chat-p2p.local
    let san_dns = der_tlv(0x82, DEFAULT_SNI_HOST.as_bytes());
    let san_seq = der_sequence(&san_dns);
    let san_ext = der_sequence(&concat_slices(&[
        &der_oid(&[0x55, 0x1D, 0x11]),
        &der_octet_string(&san_seq),
    ]));
    let extensions = der_explicit(3, &der_sequence(&san_ext));

    let tbs = der_sequence(&concat_slices(&[
        &version,
        &serial,
        &ed25519_alg_id,
        &name,
        &validity,
        &name,
        &spki,
        &extensions,
    ]));

    let signature = key_pair.sign(&tbs);
    der_sequence(&concat_slices(&[
        &tbs,
        &ed25519_alg_id,
        &der_bit_string(signature.as_ref()),
    ]))
}

fn concat_slices(slices: &[&[u8]]) -> Vec<u8> {
    let total: usize = slices.iter().map(|s| s.len()).sum();
    let mut out = Vec::with_capacity(total);
    for s in slices {
        out.extend_from_slice(s);
    }
    out
}

fn der_tlv(tag: u8, value: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + 4 + value.len());
    out.push(tag);
    let len = value.len();
    if len < 0x80 {
        out.push(len as u8);
    } else if len <= 0xFF {
        out.push(0x81);
        out.push(len as u8);
    } else {
        out.push(0x82);
        out.push((len >> 8) as u8);
        out.push((len & 0xFF) as u8);
    }
    out.extend_from_slice(value);
    out
}

fn der_sequence(inner: &[u8]) -> Vec<u8> {
    der_tlv(0x30, inner)
}

fn der_set(inner: &[u8]) -> Vec<u8> {
    der_tlv(0x31, inner)
}

fn der_oid(encoded: &[u8]) -> Vec<u8> {
    der_tlv(0x06, encoded)
}

fn der_integer(bytes: &[u8]) -> Vec<u8> {
    der_tlv(0x02, bytes)
}

fn der_utf8_string(s: &str) -> Vec<u8> {
    der_tlv(0x0C, s.as_bytes())
}

fn der_utc_time(s: &str) -> Vec<u8> {
    der_tlv(0x17, s.as_bytes())
}

fn der_octet_string(bytes: &[u8]) -> Vec<u8> {
    der_tlv(0x04, bytes)
}

fn der_bit_string(bytes: &[u8]) -> Vec<u8> {
    let mut inner = Vec::with_capacity(1 + bytes.len());
    inner.push(0x00);
    inner.extend_from_slice(bytes);
    der_tlv(0x03, &inner)
}

fn der_explicit(tag_num: u8, inner: &[u8]) -> Vec<u8> {
    der_tlv(0xA0 | tag_num, inner)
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
        assert!(matches!(e1.tls_server_name(), ServerName::IpAddress(_)));

        let e2 = ServerEndpoint::parse("ws://chat.example.com:9100/ws").unwrap();
        assert_eq!(e2.host, "chat.example.com");
        assert_eq!(e2.port, 9100);
        assert!(matches!(e2.tls_server_name(), ServerName::DnsName(_)));

        let e3 = ServerEndpoint::parse("tls://[::1]:9005").unwrap();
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

    #[test]
    fn persisted_server_identity_produces_stable_tls_cert_fingerprint() {
        let tmp = std::env::temp_dir().join(format!("chat_tls_id_{}", Uuid::new_v4()));
        let key_path = tmp.join("server.identity.pkcs8");
        let id1 = ServerIdentity::load_or_generate(&key_path).unwrap();
        let id2 = ServerIdentity::load_or_generate(&key_path).unwrap();
        assert_eq!(id1.fingerprint_sha256(), id2.fingerprint_sha256());
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[tokio::test]
    async fn tls13_handshake_compression_pinning_and_invalid_client_rejection() {
        let identity = ServerIdentity::generate_ephemeral().unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        // 1. Valid TLS 1.3 connection with exact cert fingerprint pin + small & large compressed packets.
        let id_srv = identity.clone();
        let server_task = tokio::spawn(async move {
            let (sock, _) = listener.accept().await.unwrap();
            let mut conn = SecureTcpConnection::accept_server(sock, &id_srv)
                .await
                .unwrap();

            let pkt1: ClientPacket = conn.reader.recv_packet().await.unwrap().unwrap();
            assert!(matches!(pkt1, ClientPacket::Ping));
            conn.writer.send_packet(&ServerPacket::Pong).await.unwrap();

            let peer_id = Uuid::new_v4().to_string();
            let msgs: Vec<ChatMessage> = (0..40)
                .map(|i| ChatMessage {
                    id: Uuid::new_v4().to_string(),
                    from_user_id: peer_id.clone(),
                    to_user_id: peer_id.clone(),
                    content: format!("这是第 {i} 条用于验证 TLS 1.3 二进制自动压缩的测试消息。"),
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
            .expect("wrong server certificate fingerprint pin must fail");
        assert!(matches!(err, SecureTcpError::FingerprintMismatch { .. }));
        let listener = srv2.await.unwrap();

        // 3. Plaintext / non-TLS garbage MUST fail TLS handshake on server!
        let id_srv3 = identity.clone();
        let srv3 = tokio::spawn(async move {
            let (sock, _) = listener.accept().await.unwrap();
            let res = SecureTcpConnection::accept_server(sock, &id_srv3).await;
            assert!(res.is_err(), "non-TLS client must be rejected");
        });
        let mut raw = TcpStream::connect(addr).await.unwrap();
        raw.write_all(b"GET / HTTP/1.1\r\nHost: test\r\n\r\n")
            .await
            .unwrap();
        let _ = raw.shutdown().await;
        srv3.await.unwrap();
    }
}
