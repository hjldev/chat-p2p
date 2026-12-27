use chat_protocol::{CandidateAddr, CandidateKind, UdpControlPacket};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::UdpSocket;
use tokio::sync::{Mutex, oneshot};

pub type StunWaiterMap = Arc<Mutex<HashMap<u64, oneshot::Sender<SocketAddr>>>>;

/// Query our STUN server from the EXACT multiplexed UDP socket so we learn the NAT-mapped
/// public IP:port assigned to this socket, and also gather LAN + loopback candidates.
pub async fn gather_candidates(
    socket: &Arc<UdpSocket>,
    stun_server: Option<SocketAddr>,
    stun_waiters: &StunWaiterMap,
    stun_timeout: Duration,
) -> (Vec<CandidateAddr>, Option<SocketAddr>) {
    let local_port = socket.local_addr().map(|a| a.port()).unwrap_or(0);
    let mut candidates = Vec::new();
    let mut reflexive = None;

    // 1. Ask STUN server for our external reflexive address (3 retries within timeout).
    if let Some(stun_addr) = stun_server {
        let tx_id: u64 = rand::random();
        let (tx, rx) = oneshot::channel();
        {
            stun_waiters.lock().await.insert(tx_id, tx);
        }

        let req_bytes = UdpControlPacket::StunRequest {
            transaction_id: tx_id,
        }
        .encode();

        // Send initial STUN probe + quick retries in case of UDP loss.
        let sock_clone = socket.clone();
        let retry_task = tokio::spawn(async move {
            for i in 0..3 {
                let _ = sock_clone.send_to(&req_bytes, stun_addr).await;
                if i < 2 {
                    tokio::time::sleep(Duration::from_millis(120)).await;
                }
            }
        });

        match tokio::time::timeout(stun_timeout, rx).await {
            Ok(Ok(observed)) => {
                reflexive = Some(observed);
                let kind = if observed.ip().is_loopback() {
                    CandidateKind::Loopback
                } else {
                    CandidateKind::ServerReflexive
                };
                push_unique(&mut candidates, CandidateAddr { addr: observed, kind });
            }
            _ => {
                stun_waiters.lock().await.remove(&tx_id);
            }
        }
        retry_task.abort();
    }

    // 2. Discover active local LAN IPv4 address via routing-table probe (no packets sent).
    if let Some(lan_ip) = detect_local_lan_ip(stun_server) {
        if !lan_ip.is_loopback() && !lan_ip.is_unspecified() && local_port != 0 {
            push_unique(
                &mut candidates,
                CandidateAddr {
                    addr: SocketAddr::new(lan_ip, local_port),
                    kind: CandidateKind::HostLan,
                },
            );
        }
    }

    // 3. Always include loopback candidate for single-host multi-client testing.
    if local_port != 0 {
        push_unique(
            &mut candidates,
            CandidateAddr {
                addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), local_port),
                kind: CandidateKind::Loopback,
            },
        );
    }

    (candidates, reflexive)
}

fn push_unique(list: &mut Vec<CandidateAddr>, item: CandidateAddr) {
    if !list.iter().any(|c| c.addr == item.addr) {
        list.push(item);
    }
}

/// Detect the primary non-loopback local IPv4 address by connecting a dummy UDP socket
/// (OS fills local IP from routing table without sending any network packets).
fn detect_local_lan_ip(hint: Option<SocketAddr>) -> Option<IpAddr> {
    let targets = [
        hint.filter(|a| !a.ip().is_loopback()),
        Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 80)),
        Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)), 80)),
    ];
    for target in targets.into_iter().flatten() {
        if let Ok(sock) = std::net::UdpSocket::bind("0.0.0.0:0") {
            if sock.connect(target).is_ok() {
                if let Ok(local) = sock.local_addr() {
                    if !local.ip().is_loopback() && !local.ip().is_unspecified() {
                        return Some(local.ip());
                    }
                }
            }
        }
    }
    None
}
