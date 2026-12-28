use chat_protocol::{
    CandidateAddr, CandidateKind, NatType, UdpControlPacket, encode_rfc5389_stun_request,
};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, ToSocketAddrs};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::UdpSocket;
use tokio::sync::{Mutex, oneshot};

pub type StunWaiterMap = Arc<Mutex<HashMap<u64, oneshot::Sender<SocketAddr>>>>;
pub type Rfc5389WaiterMap = Arc<Mutex<HashMap<[u8; 12], oneshot::Sender<SocketAddr>>>>;

/// Well-known public RFC 5389 STUN servers (fast in China & globally) used as secondary
/// probes to classify Cone vs Symmetric NAT even if the server's alt STUN port isn't open.
const PUBLIC_STUN_HOSTS: &[(&str, u16)] = &[
    ("stun.miwifi.com", 3478),
    ("stun.qq.com", 3478),
    ("stun.cloudflare.com", 3478),
    ("stun.l.google.com", 19302),
];

#[derive(Debug, Clone)]
pub struct DiscoveryResult {
    pub candidates: Vec<CandidateAddr>,
    pub reflexive_addr: Option<SocketAddr>,
    pub nat_type: NatType,
}

/// Query our primary STUN server + secondary STUN endpoints from the EXACT multiplexed UDP
/// socket to discover:
/// 1. Reflexive public IP:port
/// 2. NAT mapping behavior (`Cone` vs `SymmetricSequential` vs `SymmetricRandom`)
/// 3. Clean LAN IPv4 + loopback candidates (filtering out Clash Fake-IP / TUN ranges)
pub async fn gather_candidates_and_nat(
    socket: &Arc<UdpSocket>,
    stun_server: Option<SocketAddr>,
    stun_alt_server: Option<SocketAddr>,
    enable_public_stun: bool,
    stun_waiters: &StunWaiterMap,
    rfc5389_waiters: &Rfc5389WaiterMap,
    stun_timeout: Duration,
) -> DiscoveryResult {
    let local_port = socket.local_addr().map(|a| a.port()).unwrap_or(0);
    let mut candidates = Vec::new();

    // 1. Primary STUN query (to our chat-server primary UDP STUN port).
    let primary_fut = async {
        match stun_server {
            Some(addr) => query_custom_stun(socket, addr, stun_waiters, stun_timeout).await,
            None => None,
        }
    };

    // 2. Secondary STUN query (to our chat-server alt UDP STUN port if available).
    let alt_fut = async {
        match stun_alt_server {
            Some(addr) => query_custom_stun(socket, addr, stun_waiters, stun_timeout).await,
            None => None,
        }
    };

    // 3. Optional public RFC 5389 STUN query (in parallel!) so NAT type detection works
    //    even if the cloud firewall only opened port 9001 UDP and not 9002.
    let public_fut = async {
        let should_probe_public = enable_public_stun
            && stun_server.is_some_and(|s| !s.ip().is_loopback());
        if !should_probe_public {
            return Vec::new();
        }
        query_public_rfc5389_stun(socket, rfc5389_waiters, stun_timeout).await
    };

    let (primary_obs, alt_obs, public_obs_list) = tokio::join!(primary_fut, alt_fut, public_fut);

    // Collect distinct-endpoint observations in order: primary first, then alt, then public STUN.
    let mut observations: Vec<SocketAddr> = Vec::new();
    if let Some(a) = primary_obs {
        observations.push(a);
    }
    if let Some(a) = alt_obs {
        observations.push(a);
    }
    for a in public_obs_list {
        observations.push(a);
    }

    let reflexive_addr = observations.first().copied();
    if let Some(observed) = reflexive_addr {
        let kind = if observed.ip().is_loopback() {
            CandidateKind::Loopback
        } else {
            CandidateKind::ServerReflexive
        };
        push_unique(&mut candidates, CandidateAddr { addr: observed, kind });
    }

    let nat_type = classify_nat_type(&observations);

    // 4. Discover local LAN IPv4 address (excluding virtual Clash/TUN Fake-IP ranges).
    if let Some(lan_ip) = detect_local_lan_ip(stun_server) {
        if !is_ignored_lan_ip(lan_ip) && local_port != 0 {
            push_unique(
                &mut candidates,
                CandidateAddr {
                    addr: SocketAddr::new(lan_ip, local_port),
                    kind: CandidateKind::HostLan,
                },
            );
        }
    }

    // 5. Include loopback candidate for single-host multi-client testing.
    if local_port != 0 {
        push_unique(
            &mut candidates,
            CandidateAddr {
                addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), local_port),
                kind: CandidateKind::Loopback,
            },
        );
    }

    DiscoveryResult {
        candidates,
        reflexive_addr,
        nat_type,
    }
}

fn classify_nat_type(observations: &[SocketAddr]) -> NatType {
    if observations.len() < 2 {
        return NatType::Unknown;
    }
    let first = observations[0];
    let second = observations[1];

    // On loopback tests without NAT, both match -> Cone.
    if first.port() == second.port() {
        // Double-check against 3rd observation if available (in case of lucky collision).
        if let Some(third) = observations.get(2) {
            if third.port() != first.port() {
                let diff = third.port() as i32 - first.port() as i32;
                return if diff.abs() <= 32 {
                    NatType::SymmetricSequential { delta: diff }
                } else {
                    NatType::SymmetricRandom
                };
            }
        }
        return NatType::Cone;
    }

    // External port changed across different destination endpoints -> Symmetric NAT!
    let delta1 = second.port() as i32 - first.port() as i32;
    if let Some(third) = observations.get(2) {
        let delta2 = third.port() as i32 - second.port() as i32;
        if delta1 != 0 && delta2 != 0 && delta1.abs() <= 32 && delta2.abs() <= 32 {
            return NatType::SymmetricSequential { delta: delta2 };
        }
        return NatType::SymmetricRandom;
    }

    if delta1 != 0 && delta1.abs() <= 32 {
        NatType::SymmetricSequential { delta: delta1 }
    } else {
        NatType::SymmetricRandom
    }
}

async fn query_custom_stun(
    socket: &Arc<UdpSocket>,
    stun_addr: SocketAddr,
    stun_waiters: &StunWaiterMap,
    timeout: Duration,
) -> Option<SocketAddr> {
    let tx_id: u64 = rand::random();
    let (tx, rx) = oneshot::channel();
    {
        stun_waiters.lock().await.insert(tx_id, tx);
    }

    let req_bytes = UdpControlPacket::StunRequest {
        transaction_id: tx_id,
    }
    .encode();

    let sock_clone = socket.clone();
    let retry_task = tokio::spawn(async move {
        let delays = [0u64, 250, 600];
        for (idx, delay) in delays.iter().enumerate() {
            if idx > 0 {
                tokio::time::sleep(Duration::from_millis(*delay)).await;
            }
            let _ = sock_clone.send_to(&req_bytes, stun_addr).await;
        }
    });

    let res = match tokio::time::timeout(timeout, rx).await {
        Ok(Ok(observed)) => Some(observed),
        _ => {
            stun_waiters.lock().await.remove(&tx_id);
            None
        }
    };
    retry_task.abort();
    res
}

async fn query_public_rfc5389_stun(
    socket: &Arc<UdpSocket>,
    waiters: &Rfc5389WaiterMap,
    timeout: Duration,
) -> Vec<SocketAddr> {
    // Resolve public STUN hosts off the async executor so DNS never blocks.
    let addrs: Vec<SocketAddr> = tokio::task::spawn_blocking(|| {
        let mut out = Vec::new();
        for (host, port) in PUBLIC_STUN_HOSTS {
            if let Ok(iter) = (*host, *port).to_socket_addrs() {
                if let Some(v4) = iter.filter(|a| a.is_ipv4()).next() {
                    out.push(v4);
                }
            }
        }
        out
    })
    .await
    .unwrap_or_default();

    if addrs.is_empty() {
        return Vec::new();
    }

    let mut handles = Vec::new();
    for stun_addr in addrs.into_iter().take(3) {
        let sock = socket.clone();
        let waiters = waiters.clone();
        handles.push(tokio::spawn(async move {
            let mut tx_id = [0u8; 12];
            rand::fill(&mut tx_id);
            let (tx, mut rx) = oneshot::channel();
            {
                waiters.lock().await.insert(tx_id, tx);
            }
            let req = encode_rfc5389_stun_request(tx_id);
            let _ = sock.send_to(&req, stun_addr).await;
            tokio::time::sleep(Duration::from_millis(200)).await;
            if let Ok(addr) = rx.try_recv() {
                return Some(addr);
            }
            let _ = sock.send_to(&req, stun_addr).await;
            match tokio::time::timeout(timeout, rx).await {
                Ok(Ok(addr)) => Some(addr),
                _ => {
                    waiters.lock().await.remove(&tx_id);
                    None
                }
            }
        }));
    }

    let mut results = Vec::new();
    for h in handles {
        if let Ok(Some(addr)) = h.await {
            results.push(addr);
        }
    }
    results
}

fn push_unique(list: &mut Vec<CandidateAddr>, item: CandidateAddr) {
    if !list.iter().any(|c| c.addr == item.addr) {
        list.push(item);
    }
}

fn is_ignored_lan_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            v4.is_loopback()
                || v4.is_unspecified()
                || v4.is_link_local()
                // Filter Clash / Surge Fake-IP & benchmark TUN ranges (198.18.0.0/15)
                || (o[0] == 198 && (o[1] == 18 || o[1] == 19))
        }
        IpAddr::V6(v6) => v6.is_loopback() || v6.is_unspecified(),
    }
}

/// Detect the primary non-loopback local IPv4 address by connecting a dummy UDP socket
/// (OS fills local IP from routing table without sending any network packets).
fn detect_local_lan_ip(hint: Option<SocketAddr>) -> Option<IpAddr> {
    let targets = [
        hint.filter(|a| !a.ip().is_loopback()),
        Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(114, 114, 114, 114)), 53)),
        Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(223, 5, 5, 5)), 53)),
        Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)), 80)),
    ];
    for target in targets.into_iter().flatten() {
        if let Ok(sock) = std::net::UdpSocket::bind("0.0.0.0:0") {
            if sock.connect(target).is_ok() {
                if let Ok(local) = sock.local_addr() {
                    if !is_ignored_lan_ip(local.ip()) {
                        return Some(local.ip());
                    }
                }
            }
        }
    }
    None
}
