use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use thiserror::Error;

/// 5-byte magic prefix for non-QUIC UDP control datagrams (STUN discovery + NAT hole-punching).
///
/// Crucially, byte 0 is `0x00` (bit 0x40 = 0). Per RFC 9000 Section 17, every valid QUIC
/// packet has the fixed bit `0x40` set to `1`, so this prefix can NEVER collide with QUIC
/// traffic sharing the exact same OS `UdpSocket`.
pub const UDP_CTRL_MAGIC: [u8; 5] = [0x00, b'C', b'P', b'2', b'P'];

const KIND_STUN_REQ: u8 = 1;
const KIND_STUN_RESP: u8 = 2;
const KIND_PUNCH_PING: u8 = 3;
const KIND_PUNCH_PONG: u8 = 4;

#[derive(Debug, Error)]
pub enum UdpCodecError {
    #[error("packet too short or missing magic prefix")]
    InvalidMagic,
    #[error("unknown UDP control packet kind: {0}")]
    UnknownKind(u8),
    #[error("truncated UDP control packet")]
    Truncated,
}

/// Control datagrams multiplexed on the same UDP socket as QUIC.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UdpControlPacket {
    /// Client -> STUN server: ask server what external IP:port it observes.
    StunRequest { transaction_id: u64 },
    /// STUN server -> Client: echo back the client's reflexive SocketAddr.
    StunResponse {
        transaction_id: u64,
        observed_addr: SocketAddr,
    },
    /// Peer A -> Peer B: NAT hole-punch probe.
    PunchPing {
        session_id: [u8; 16],
        nonce: u64,
    },
    /// Peer B -> Peer A: NAT hole-punch acknowledgement carrying observed sender addr.
    PunchPong {
        session_id: [u8; 16],
        nonce: u64,
        observed_addr: SocketAddr,
    },
}

impl UdpControlPacket {
    pub fn is_control_packet(data: &[u8]) -> bool {
        data.len() >= UDP_CTRL_MAGIC.len() && data[..UDP_CTRL_MAGIC.len()] == UDP_CTRL_MAGIC
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(64);
        buf.extend_from_slice(&UDP_CTRL_MAGIC);
        match self {
            Self::StunRequest { transaction_id } => {
                buf.push(KIND_STUN_REQ);
                buf.extend_from_slice(&transaction_id.to_be_bytes());
            }
            Self::StunResponse {
                transaction_id,
                observed_addr,
            } => {
                buf.push(KIND_STUN_RESP);
                buf.extend_from_slice(&transaction_id.to_be_bytes());
                encode_socket_addr(&mut buf, *observed_addr);
            }
            Self::PunchPing { session_id, nonce } => {
                buf.push(KIND_PUNCH_PING);
                buf.extend_from_slice(session_id);
                buf.extend_from_slice(&nonce.to_be_bytes());
            }
            Self::PunchPong {
                session_id,
                nonce,
                observed_addr,
            } => {
                buf.push(KIND_PUNCH_PONG);
                buf.extend_from_slice(session_id);
                buf.extend_from_slice(&nonce.to_be_bytes());
                encode_socket_addr(&mut buf, *observed_addr);
            }
        }
        buf
    }

    pub fn decode(data: &[u8]) -> Result<Self, UdpCodecError> {
        if !Self::is_control_packet(data) || data.len() < 6 {
            return Err(UdpCodecError::InvalidMagic);
        }
        let kind = data[5];
        let payload = &data[6..];
        match kind {
            KIND_STUN_REQ => {
                if payload.len() < 8 {
                    return Err(UdpCodecError::Truncated);
                }
                let transaction_id = u64::from_be_bytes(payload[0..8].try_into().unwrap());
                Ok(Self::StunRequest { transaction_id })
            }
            KIND_STUN_RESP => {
                if payload.len() < 8 {
                    return Err(UdpCodecError::Truncated);
                }
                let transaction_id = u64::from_be_bytes(payload[0..8].try_into().unwrap());
                let (observed_addr, _) = decode_socket_addr(&payload[8..])?;
                Ok(Self::StunResponse {
                    transaction_id,
                    observed_addr,
                })
            }
            KIND_PUNCH_PING => {
                if payload.len() < 24 {
                    return Err(UdpCodecError::Truncated);
                }
                let mut session_id = [0u8; 16];
                session_id.copy_from_slice(&payload[0..16]);
                let nonce = u64::from_be_bytes(payload[16..24].try_into().unwrap());
                Ok(Self::PunchPing { session_id, nonce })
            }
            KIND_PUNCH_PONG => {
                if payload.len() < 24 {
                    return Err(UdpCodecError::Truncated);
                }
                let mut session_id = [0u8; 16];
                session_id.copy_from_slice(&payload[0..16]);
                let nonce = u64::from_be_bytes(payload[16..24].try_into().unwrap());
                let (observed_addr, _) = decode_socket_addr(&payload[24..])?;
                Ok(Self::PunchPong {
                    session_id,
                    nonce,
                    observed_addr,
                })
            }
            other => Err(UdpCodecError::UnknownKind(other)),
        }
    }
}

fn encode_socket_addr(buf: &mut Vec<u8>, addr: SocketAddr) {
    match addr.ip() {
        IpAddr::V4(v4) => {
            buf.push(4);
            buf.extend_from_slice(&v4.octets());
        }
        IpAddr::V6(v6) => {
            buf.push(6);
            buf.extend_from_slice(&v6.octets());
        }
    }
    buf.extend_from_slice(&addr.port().to_be_bytes());
}

fn decode_socket_addr(data: &[u8]) -> Result<(SocketAddr, usize), UdpCodecError> {
    if data.is_empty() {
        return Err(UdpCodecError::Truncated);
    }
    match data[0] {
        4 => {
            if data.len() < 1 + 4 + 2 {
                return Err(UdpCodecError::Truncated);
            }
            let ip = Ipv4Addr::new(data[1], data[2], data[3], data[4]);
            let port = u16::from_be_bytes([data[5], data[6]]);
            Ok((SocketAddr::new(IpAddr::V4(ip), port), 7))
        }
        6 => {
            if data.len() < 1 + 16 + 2 {
                return Err(UdpCodecError::Truncated);
            }
            let octets: [u8; 16] = data[1..17].try_into().unwrap();
            let ip = Ipv6Addr::from(octets);
            let port = u16::from_be_bytes([data[17], data[18]]);
            Ok((SocketAddr::new(IpAddr::V6(ip), port), 19))
        }
        _ => Err(UdpCodecError::Truncated),
    }
}

/// RFC 5389 STUN magic cookie (`0x2112A442`).
/// Note: RFC 5389 STUN Binding packets always have top two bits `00` (so byte 0 never has
/// RFC 9000 QUIC fixed bit `0x40` set) and can safely share the exact same UDP socket with QUIC!
pub const STUN_RFC5389_MAGIC: [u8; 4] = [0x21, 0x12, 0xA4, 0x42];

/// Check whether a raw UDP payload is an RFC 5389 STUN packet.
pub fn is_rfc5389_stun_packet(data: &[u8]) -> bool {
    data.len() >= 20 && (data[0] & 0xC0) == 0 && data[4..8] == STUN_RFC5389_MAGIC
}

/// Build a 20-byte RFC 5389 STUN Binding Request.
pub fn encode_rfc5389_stun_request(tx_id: [u8; 12]) -> [u8; 20] {
    let mut pkt = [0u8; 20];
    // Message Type: Binding Request (0x0001), Message Length: 0x0000
    pkt[0] = 0x00;
    pkt[1] = 0x01;
    pkt[2] = 0x00;
    pkt[3] = 0x00;
    pkt[4..8].copy_from_slice(&STUN_RFC5389_MAGIC);
    pkt[8..20].copy_from_slice(&tx_id);
    pkt
}

/// Decode an RFC 5389 STUN Binding Success Response (`0x0101`), extracting `XOR-MAPPED-ADDRESS`
/// (0x0020) or fallback `MAPPED-ADDRESS` (0x0001).
pub fn decode_rfc5389_stun_response(data: &[u8]) -> Option<([u8; 12], SocketAddr)> {
    if !is_rfc5389_stun_packet(data) {
        return None;
    }
    let msg_type = u16::from_be_bytes([data[0], data[1]]);
    if msg_type != 0x0101 {
        return None;
    }
    let msg_len = u16::from_be_bytes([data[2], data[3]]) as usize;
    if data.len() < 20 + msg_len {
        return None;
    }
    let mut tx_id = [0u8; 12];
    tx_id.copy_from_slice(&data[8..20]);

    let mut pos = 20;
    let end = 20 + msg_len;
    let mut mapped_fallback: Option<SocketAddr> = None;

    while pos + 4 <= end {
        let attr_type = u16::from_be_bytes([data[pos], data[pos + 1]]);
        let attr_len = u16::from_be_bytes([data[pos + 2], data[pos + 3]]) as usize;
        pos += 4;
        if pos + attr_len > end {
            break;
        }
        let val = &data[pos..pos + attr_len];
        // 0x0020 = XOR-MAPPED-ADDRESS, 0x0001 = MAPPED-ADDRESS
        if (attr_type == 0x0020 || attr_type == 0x0001) && val.len() >= 8 {
            let family = val[1];
            let raw_port = u16::from_be_bytes([val[2], val[3]]);
            let port = if attr_type == 0x0020 {
                raw_port ^ 0x2112
            } else {
                raw_port
            };
            if family == 0x01 && val.len() >= 8 {
                let mut ip_bytes = [val[4], val[5], val[6], val[7]];
                if attr_type == 0x0020 {
                    for i in 0..4 {
                        ip_bytes[i] ^= STUN_RFC5389_MAGIC[i];
                    }
                }
                let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::from(ip_bytes)), port);
                if attr_type == 0x0020 {
                    return Some((tx_id, addr));
                }
                mapped_fallback = Some(addr);
            } else if family == 0x02 && val.len() >= 20 {
                let mut ip_bytes = [0u8; 16];
                ip_bytes.copy_from_slice(&val[4..20]);
                if attr_type == 0x0020 {
                    for i in 0..4 {
                        ip_bytes[i] ^= STUN_RFC5389_MAGIC[i];
                    }
                    for i in 0..12 {
                        ip_bytes[4 + i] ^= tx_id[i];
                    }
                }
                let addr = SocketAddr::new(IpAddr::V6(Ipv6Addr::from(ip_bytes)), port);
                if attr_type == 0x0020 {
                    return Some((tx_id, addr));
                }
                mapped_fallback = Some(addr);
            }
        }
        // STUN attributes are padded to 4-byte boundaries.
        let padded = (attr_len + 3) & !3;
        pos += padded;
    }

    mapped_fallback.map(|addr| (tx_id, addr))
}

/// Returns true if a UDP packet is ANY non-QUIC control datagram (custom CP2P or RFC 5389 STUN).
pub fn is_non_quic_control_packet(data: &[u8]) -> bool {
    UdpControlPacket::is_control_packet(data) || is_rfc5389_stun_packet(data)
}

/// Parse a UUID string into its 16-byte representation for compact UDP hole-punch frames.
pub fn session_id_to_bytes(session_id: &str) -> [u8; 16] {
    if let Ok(u) = uuid::Uuid::parse_str(session_id) {
        *u.as_bytes()
    } else {
        let mut out = [0u8; 16];
        let bytes = session_id.as_bytes();
        let len = bytes.len().min(16);
        out[..len].copy_from_slice(&bytes[..len]);
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_udp_control_packets() {
        let addr: SocketAddr = "203.0.113.42:54321".parse().unwrap();
        let sid = *uuid::Uuid::new_v4().as_bytes();
        let cases = vec![
            UdpControlPacket::StunRequest { transaction_id: 99 },
            UdpControlPacket::StunResponse {
                transaction_id: 99,
                observed_addr: addr,
            },
            UdpControlPacket::PunchPing {
                session_id: sid,
                nonce: 123456,
            },
            UdpControlPacket::PunchPong {
                session_id: sid,
                nonce: 123456,
                observed_addr: addr,
            },
        ];

        for pkt in cases {
            let raw = pkt.encode();
            assert!(UdpControlPacket::is_control_packet(&raw));
            assert_eq!(raw[0] & 0x40, 0, "must never set QUIC fixed bit");
            let decoded = UdpControlPacket::decode(&raw).unwrap();
            assert_eq!(decoded, pkt);
        }
    }

    #[test]
    fn decode_rfc5389_xor_mapped_address_ipv4() {
        let tx_id = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12];
        let req = encode_rfc5389_stun_request(tx_id);
        assert!(is_rfc5389_stun_packet(&req));
        assert_eq!(req[0] & 0x40, 0, "RFC 5389 STUN must never set QUIC fixed bit");

        // Build synthetic Binding Success Response with XOR-MAPPED-ADDRESS for 27.215.119.62:33936
        let expected: SocketAddr = "27.215.119.62:33936".parse().unwrap();
        let xor_port = 33936u16 ^ 0x2112;
        let ip = [27u8, 215, 119, 62];
        let xor_ip = [
            ip[0] ^ STUN_RFC5389_MAGIC[0],
            ip[1] ^ STUN_RFC5389_MAGIC[1],
            ip[2] ^ STUN_RFC5389_MAGIC[2],
            ip[3] ^ STUN_RFC5389_MAGIC[3],
        ];
        let mut resp = Vec::new();
        resp.extend_from_slice(&[0x01, 0x01, 0x00, 0x0C]); // Success Response, len=12
        resp.extend_from_slice(&STUN_RFC5389_MAGIC);
        resp.extend_from_slice(&tx_id);
        resp.extend_from_slice(&[0x00, 0x20, 0x00, 0x08]); // XOR-MAPPED-ADDRESS, len=8
        resp.extend_from_slice(&[0x00, 0x01]); // IPv4
        resp.extend_from_slice(&xor_port.to_be_bytes());
        resp.extend_from_slice(&xor_ip);

        assert!(is_non_quic_control_packet(&resp));
        let (got_tx, got_addr) = decode_rfc5389_stun_response(&resp).unwrap();
        assert_eq!(got_tx, tx_id);
        assert_eq!(got_addr, expected);
    }
}
