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
}
