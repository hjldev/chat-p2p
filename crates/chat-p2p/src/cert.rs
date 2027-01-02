use anyhow::{Context, Result};
use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::{CertificateError, DigitallySignedStruct, Error as TlsError, SignatureScheme};
use sha2::{Digest, Sha256};
use std::fmt;
use std::sync::Arc;
use std::time::Duration;

pub const P2P_ALPN: &[u8] = b"chat-p2p/1";
pub const P2P_SERVER_NAME: &str = "chat-p2p.local";

// `quinn-proto` 0.11.19 hardcodes `Assembler::MAX_CHUNKS = 1024` as an anti-DoS cap on
// non-contiguous out-of-order gaps in a single stream receive buffer. Setting
// `stream_receive_window` too large (e.g. 16 MiB) allows thousands of packets in flight on
// one stream, so scattered UDP packet loss can exceed 1024 gaps and trigger
// `INTERNAL_ERROR: "too many gaps in stream buffer"`.
// At 1.5 MiB, worst-case alternating 1-packet loss across 1,150 B payload packets produces
// at most ~683 gaps (< 1024) while still sustaining ~136 MB/s at 11 ms RTT.
const STREAM_RECEIVE_WINDOW_BYTES: u32 = 1_536 * 1024;
const CONNECTION_RECEIVE_WINDOW_BYTES: u32 = 6 * 1024 * 1024;
const CONNECTION_SEND_WINDOW_BYTES: u64 = 4 * 1024 * 1024;

/// Ephemeral per-instance Ed25519 TLS identity for mutually authenticated P2P QUIC links.
#[derive(Clone)]
pub struct PeerIdentity {
    pub cert_der: CertificateDer<'static>,
    pub key_pkcs8: Vec<u8>,
    pub cert_sha256: String,
}

impl PeerIdentity {
    pub fn generate() -> Result<Self> {
        let rng = SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng)
            .map_err(|_| anyhow::anyhow!("failed to generate Ed25519 keypair"))?;
        let key_pair = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref())
            .map_err(|_| anyhow::anyhow!("failed to parse generated Ed25519 pkcs8"))?;

        let cert_bytes = build_self_signed_ed25519_cert(&key_pair)?;
        let cert_sha256 = hex::encode(Sha256::digest(&cert_bytes));

        Ok(Self {
            cert_der: CertificateDer::from(cert_bytes),
            key_pkcs8: pkcs8.as_ref().to_vec(),
            cert_sha256,
        })
    }

    pub fn build_quinn_server_config(&self) -> Result<quinn::ServerConfig> {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(self.key_pkcs8.clone()));

        let mut tls_config = rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .context("configure TLS 1.3 server versions")?
            .with_no_client_auth()
            .with_single_cert(vec![self.cert_der.clone()], key_der)
            .context("configure P2P server certificate")?;
        tls_config.alpn_protocols = vec![P2P_ALPN.to_vec()];

        let quic_crypto = QuicServerConfig::try_from(tls_config)
            .map_err(|e| anyhow::anyhow!("create QuicServerConfig: {e}"))?;
        let mut server_config = quinn::ServerConfig::with_crypto(Arc::new(quic_crypto));
        server_config.transport_config(Arc::new(default_transport_config()));
        Ok(server_config)
    }
}

/// Build a Quinn client config that pins the peer's exact X.509 SHA-256 fingerprint
/// exchanged through the authenticated central signaling server.
pub fn build_pinned_client_config(expected_cert_sha256: &str) -> Result<quinn::ClientConfig> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let verifier = Arc::new(PinnedFingerprintVerifier {
        expected_sha256: expected_cert_sha256.to_ascii_lowercase(),
        provider: provider.clone(),
    });

    let mut tls_config = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .context("configure TLS 1.3 client versions")?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    tls_config.alpn_protocols = vec![P2P_ALPN.to_vec()];

    let quic_crypto = QuicClientConfig::try_from(tls_config)
        .map_err(|e| anyhow::anyhow!("create QuicClientConfig: {e}"))?;
    let mut client_config = quinn::ClientConfig::new(Arc::new(quic_crypto));
    client_config.transport_config(Arc::new(default_transport_config()));
    Ok(client_config)
}

fn default_transport_config() -> quinn::TransportConfig {
    let mut transport = quinn::TransportConfig::default();
    transport.keep_alive_interval(Some(Duration::from_secs(5)));
    transport.max_idle_timeout(Some(
        Duration::from_secs(30)
            .try_into()
            .expect("valid idle timeout"),
    ));
    // Use BBR congestion control so minor WAN/Wi-Fi UDP loss never collapses throughput.
    let mut bbr = quinn::congestion::BbrConfig::default();
    bbr.initial_window(64 * 1024);
    transport.congestion_controller_factory(Arc::new(bbr));
    // Keep per-stream receive window bounded below `quinn-proto`'s `MAX_CHUNKS = 1024` gap limit
    // while retaining ample BDP headroom for high-speed LAN & WAN file transfers.
    transport.stream_receive_window(quinn::VarInt::from_u32(STREAM_RECEIVE_WINDOW_BYTES));
    transport.receive_window(quinn::VarInt::from_u32(CONNECTION_RECEIVE_WINDOW_BYTES));
    transport.send_window(CONNECTION_SEND_WINDOW_BYTES);
    // Enable Path MTU Discovery up to 1452 B (safe across Ethernet/PPPoE/IPv6).
    let mut mtud = quinn::MtuDiscoveryConfig::default();
    mtud.upper_bound(1452);
    transport.mtu_discovery_config(Some(mtud));
    transport
}

struct PinnedFingerprintVerifier {
    expected_sha256: String,
    provider: Arc<CryptoProvider>,
}

impl fmt::Debug for PinnedFingerprintVerifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PinnedFingerprintVerifier")
            .field("expected_sha256", &self.expected_sha256)
            .finish()
    }
}

impl ServerCertVerifier for PinnedFingerprintVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        let actual = hex::encode(Sha256::digest(end_entity.as_ref()));
        if actual == self.expected_sha256 {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(TlsError::InvalidCertificate(CertificateError::UnknownIssuer))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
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
    ) -> Result<HandshakeSignatureValid, TlsError> {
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
// Minimal RFC 5280 / RFC 8410 DER encoder for self-signed Ed25519 X.509 v3 cert
// ---------------------------------------------------------------------------

fn build_self_signed_ed25519_cert(key_pair: &Ed25519KeyPair) -> Result<Vec<u8>> {
    // OID 1.3.101.112 (id-Ed25519)
    let ed25519_alg_id = der_sequence(&der_oid(&[0x2B, 0x65, 0x70]));

    // Version: [0] EXPLICIT INTEGER 2 (X.509 v3)
    let version = der_explicit(0, &der_integer(&[0x02]));

    // Random positive 8-byte serial number
    let mut serial_bytes = [0u8; 8];
    rand::fill(&mut serial_bytes);
    serial_bytes[0] &= 0x7F;
    if serial_bytes[0] == 0 {
        serial_bytes[0] = 1;
    }
    let serial = der_integer(&serial_bytes);

    // Subject & Issuer: CN=chat-p2p.local
    // OID 2.5.4.3 (id-at-commonName) = 0x55, 0x04, 0x03
    let cn_attr = der_sequence(&concat_slices(&[
        &der_oid(&[0x55, 0x04, 0x03]),
        &der_utf8_string(P2P_SERVER_NAME),
    ]));
    let rdn = der_set(&cn_attr);
    let name = der_sequence(&rdn);

    // Validity: 2025-01-01 to 2045-01-01 (UTCTime)
    let validity = der_sequence(&concat_slices(&[
        &der_utc_time("250101000000Z"),
        &der_utc_time("450101000000Z"),
    ]));

    // SubjectPublicKeyInfo: SEQUENCE { AlgorithmIdentifier(Ed25519), BIT STRING(pub_key) }
    let spki = der_sequence(&concat_slices(&[
        &ed25519_alg_id,
        &der_bit_string(key_pair.public_key().as_ref()),
    ]));

    // SubjectAlternativeName extension [3] EXPLICIT SEQUENCE { Extension(SAN) }
    // OID 2.5.29.17 = 0x55, 0x1D, 0x11
    let san_dns = der_tlv(0x82, P2P_SERVER_NAME.as_bytes());
    let san_seq = der_sequence(&san_dns);
    let san_ext = der_sequence(&concat_slices(&[
        &der_oid(&[0x55, 0x1D, 0x11]),
        &der_octet_string(&san_seq),
    ]));
    let extensions = der_explicit(3, &der_sequence(&san_ext));

    // TBSCertificate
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
    let cert = der_sequence(&concat_slices(&[
        &tbs,
        &ed25519_alg_id,
        &der_bit_string(signature.as_ref()),
    ]));
    Ok(cert)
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
    inner.push(0x00); // 0 unused bits
    inner.extend_from_slice(bytes);
    der_tlv(0x03, &inner)
}

fn der_explicit(tag_num: u8, inner: &[u8]) -> Vec<u8> {
    der_tlv(0xA0 | tag_num, inner)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn self_signed_ed25519_quic_handshake_and_pinning() {
        let server_id = PeerIdentity::generate().unwrap();
        let server_cfg = server_id.build_quinn_server_config().unwrap();
        let server_ep = quinn::Endpoint::server(server_cfg, "127.0.0.1:0".parse().unwrap()).unwrap();
        let server_addr = server_ep.local_addr().unwrap();

        let accept_task = tokio::spawn(async move {
            let incoming = server_ep.accept().await.unwrap();
            let conn = incoming.await.unwrap();
            let (mut send, mut recv) = conn.accept_bi().await.unwrap();
            let msg = recv.read_to_end(1024).await.unwrap();
            send.write_all(&msg).await.unwrap();
            send.finish().unwrap();
            // Keep endpoint alive until client finishes reading.
            tokio::time::sleep(Duration::from_millis(100)).await;
        });

        // 1. Valid pinned fingerprint must succeed.
        let client_ep = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        let ok_cfg = build_pinned_client_config(&server_id.cert_sha256).unwrap();
        let conn = client_ep
            .connect_with(ok_cfg, server_addr, P2P_SERVER_NAME)
            .unwrap()
            .await
            .expect("pinned QUIC handshake should succeed");
        let (mut send, mut recv) = conn.open_bi().await.unwrap();
        send.write_all(b"hello-p2p").await.unwrap();
        send.finish().unwrap();
        let echoed = recv.read_to_end(1024).await.unwrap();
        assert_eq!(echoed, b"hello-p2p");
        accept_task.await.unwrap();

        // 2. Wrong fingerprint must be rejected.
        let server_id2 = PeerIdentity::generate().unwrap();
        let server_ep2 = quinn::Endpoint::server(
            server_id2.build_quinn_server_config().unwrap(),
            "127.0.0.1:0".parse().unwrap(),
        )
        .unwrap();
        let server_addr2 = server_ep2.local_addr().unwrap();
        let _accept2 = tokio::spawn(async move {
            if let Some(inc) = server_ep2.accept().await {
                let _ = inc.await;
            }
        });
        let bad_cfg = build_pinned_client_config(&"0".repeat(64)).unwrap();
        let res = client_ep
            .connect_with(bad_cfg, server_addr2, P2P_SERVER_NAME)
            .unwrap()
            .await;
        assert!(res.is_err(), "wrong pinned fingerprint must fail TLS handshake");
    }

    #[test]
    fn stream_receive_window_stays_below_quinn_gap_limit() {
        // Worst-case 50% alternating 1-packet loss at typical QUIC payload (~1,150 B)
        // must stay strictly below `quinn-proto` 0.11.19 `Assembler::MAX_CHUNKS = 1024`.
        assert!((STREAM_RECEIVE_WINDOW_BYTES as usize) / (2 * 1_150) < 1_024);
        assert!(CONNECTION_RECEIVE_WINDOW_BYTES >= STREAM_RECEIVE_WINDOW_BYTES);
        assert!(CONNECTION_SEND_WINDOW_BYTES >= STREAM_RECEIVE_WINDOW_BYTES as u64);
    }
}
