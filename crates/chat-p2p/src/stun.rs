use chat_protocol::{
    CandidateAddr, CandidateKind, NatType, UdpControlPacket, encode_rfc5389_stun_request,
};
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::UdpSocket;
use tokio::sync::{Mutex, mpsc, oneshot};

pub type StunWaiterMap = Arc<Mutex<HashMap<u64, oneshot::Sender<SocketAddr>>>>;
pub type Rfc5389WaiterMap = Arc<Mutex<HashMap<[u8; 12], oneshot::Sender<SocketAddr>>>>;

/// Well-known public RFC 5389 STUN servers (fast domestic China + global anycast nodes).
/// Used both as secondary NAT-type probes and as an automatic fallback when the self-hosted
/// server sits behind an inbound SNAT/NAT-VPS gateway (e.g. echoing `10.x.x.x` instead of
/// the client's real public IP) or has UDP STUN ports firewalled.
const PUBLIC_STUN_HOSTS: &[(&str, u16)] = &[
    ("stun.hitv.com", 3478),
    ("stun.chat.bilibili.com", 3478),
    ("stun.miwifi.com", 3478),
    ("stun.cloudflare.com", 3478),
    ("stun.l.google.com", 19302),
];

/// Return early from public STUN probing once we have this many distinct-server observations
/// (enough for both NAT classification and majority public-IP consensus).
const TARGET_PUBLIC_OBSERVATIONS: usize = 3;

#[derive(Debug, Clone)]
pub struct DiscoveryResult {
    pub candidates: Vec<CandidateAddr>,
    pub reflexive_addr: Option<SocketAddr>,
    pub nat_type: NatType,
}

/// Returns `true` if `ip` is a globally routable unicast address suitable as an internet
/// `ServerReflexive` P2P candidate. Rejects RFC 1918 private networks (`10/8`, `172.16/12`,
/// `192.168/16`), CGNAT (`100.64/10`), Clash/benchmark (`198.18/15`), loopback, link-local,
/// unspecified, documentation, multicast, reserved, and IPv6 ULA/link-local addresses.
pub(crate) fn is_globally_routable_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            let is_cgnat = o[0] == 100 && (o[1] & 0xC0) == 64; // 100.64.0.0/10
            let is_benchmark_or_fakeip = o[0] == 198 && (o[1] == 18 || o[1] == 19); // 198.18.0.0/15
            let is_this_network = o[0] == 0; // 0.0.0.0/8
            let is_reserved = o[0] >= 240; // 240.0.0.0/4 + broadcast
            !(v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_broadcast()
                || v4.is_documentation()
                || v4.is_unspecified()
                || v4.is_multicast()
                || is_cgnat
                || is_benchmark_or_fakeip
                || is_this_network
                || is_reserved)
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_globally_routable_ip(IpAddr::V4(v4));
            }
            let seg = v6.segments();
            let is_ula = (seg[0] & 0xFE00) == 0xFC00; // fc00::/7
            let is_unicast_link_local = (seg[0] & 0xFFC0) == 0xFE80; // fe80::/10
            let is_doc = seg[0] == 0x2001 && seg[1] == 0x0DB8; // 2001:db8::/32
            !(v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || is_ula
                || is_unicast_link_local
                || is_doc)
        }
    }
}

/// Sanitize and combine STUN observations from our own `chat-server` and public RFC 5389
/// STUN servers:
/// - If `stun_server` is a public IP, discard any self-hosted observation that reports a
///   non-globally-routable IP (e.g. `10.91.0.1` from a NAT-VPS / Docker / LXC inbound SNAT)
///   or echoes the server's own IP back (hairpin/proxy SNAT).
/// - If `>= 2` independent public STUN servers agree on a consensus public IP that differs
///   from what the self-hosted server saw (e.g. upstream public-IP SNAT or split-tunnel proxy
///   on the server route), prefer the public STUN consensus so P2P advertises the client's
///   true direct internet IP.
/// - Preserve loopback (`127.0.0.1`) and air-gapped LAN (`192.168.x.x`) deployments cleanly.
fn select_trusted_observations(
    stun_server: Option<SocketAddr>,
    raw_server_obs: Vec<SocketAddr>,
    raw_public_obs: Vec<SocketAddr>,
) -> Vec<SocketAddr> {
    let valid_public: Vec<SocketAddr> = raw_public_obs
        .into_iter()
        .filter(|a| is_globally_routable_ip(a.ip()))
        .collect();

    let server_is_global = stun_server.is_some_and(|s| is_globally_routable_ip(s.ip()));

    if !server_is_global {
        // Local loopback tests (where public STUN is disabled) or intranet LAN server:
        // prefer verified public observations if internet STUN responded (LAN HostLan
        // candidate is still added separately), otherwise keep the server's observations.
        if !valid_public.is_empty() {
            return filter_consensus_ip(&valid_public);
        }
        return raw_server_obs;
    }

    let server_ip = stun_server.map(|s| s.ip());
    let mut valid_server: Vec<SocketAddr> = Vec::with_capacity(raw_server_obs.len());
    for obs in raw_server_obs {
        let is_global = is_globally_routable_ip(obs.ip());
        let echoes_server = server_ip.is_some_and(|sip| obs.ip() == sip);
        if !is_global || echoes_server {
            tracing::warn!(
                "自建 STUN 服务器 ({:?}) 回显了异常地址 {}（疑似 NAT VPS / 宿主机网关入站 SNAT 改写），已丢弃并自动改用公共 STUN",
                stun_server,
                obs
            );
            continue;
        }
        valid_server.push(obs);
    }

    let public_consensus = majority_ip(&valid_public);

    if valid_server.is_empty() {
        return filter_consensus_ip(&valid_public);
    }

    if let Some((consensus_ip, count)) = public_consensus {
        if count >= 2 && valid_server.iter().all(|a| a.ip() != consensus_ip) {
            tracing::warn!(
                "自建 STUN 回显公网 IP ({}) 与 {} 台公共 STUN 共识 IP ({}) 不一致（疑似服务端入站 SNAT 或分流代理），优先采用公共 STUN 探测结果",
                valid_server[0].ip(),
                count,
                consensus_ip
            );
            return valid_public
                .into_iter()
                .filter(|a| a.ip() == consensus_ip)
                .collect();
        }
    }

    // Normal case: self-hosted STUN returned a valid public IP consistent with public STUN.
    let primary_ip = valid_server[0].ip();
    let mut combined: Vec<SocketAddr> = valid_server
        .into_iter()
        .filter(|a| a.ip() == primary_ip)
        .collect();
    for obs in valid_public {
        if obs.ip() == primary_ip {
            combined.push(obs);
        }
    }
    combined
}

fn majority_ip(addrs: &[SocketAddr]) -> Option<(IpAddr, usize)> {
    let mut counts: HashMap<IpAddr, usize> = HashMap::new();
    for addr in addrs {
        *counts.entry(addr.ip()).or_insert(0) += 1;
    }
    // Tie-break deterministically by first appearance order in `addrs`.
    let mut best: Option<(IpAddr, usize)> = None;
    for addr in addrs {
        let ip = addr.ip();
        let c = counts[&ip];
        if best.is_none_or(|(_, best_c)| c > best_c) {
            best = Some((ip, c));
        }
    }
    best
}

fn filter_consensus_ip(addrs: &[SocketAddr]) -> Vec<SocketAddr> {
    match majority_ip(addrs) {
        Some((ip, _)) => addrs.iter().copied().filter(|a| a.ip() == ip).collect(),
        None => Vec::new(),
    }
}

/// Query our primary STUN server + secondary STUN endpoints from the EXACT multiplexed UDP
/// socket to discover:
/// 1. Reflexive public IP:port (immune to NAT-VPS / Docker inbound SNAT poisoning)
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

    // 3. Optional public RFC 5389 STUN query (in parallel!) so NAT type detection and
    //    real public IP discovery still succeed even if the server only opened one UDP
    //    port, blocked UDP STUN, or sits behind an inbound SNAT / NAT-VPS gateway.
    let public_fut = async {
        let should_probe_public =
            enable_public_stun && stun_server.is_some_and(|s| !s.ip().is_loopback());
        if !should_probe_public {
            return Vec::new();
        }
        query_public_rfc5389_stun(socket, rfc5389_waiters, stun_timeout).await
    };

    let (primary_obs, alt_obs, public_obs_list) = tokio::join!(primary_fut, alt_fut, public_fut);

    let mut raw_server_obs = Vec::with_capacity(2);
    if let Some(a) = primary_obs {
        raw_server_obs.push(a);
    }
    if let Some(a) = alt_obs {
        raw_server_obs.push(a);
    }

    let observations = select_trusted_observations(stun_server, raw_server_obs, public_obs_list);

    // Use the freshest trusted observation (identical for Cone NAT, closest to next port
    // allocation for Sequential Symmetric NAT).
    let reflexive_addr = observations.last().copied();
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

    // All distinct STUN endpoints observed the exact same external port -> Cone NAT.
    if observations.iter().all(|o| o.port() == first.port()) {
        return NatType::Cone;
    }

    // External port changed across different destination endpoints -> Symmetric NAT.
    let non_zero: Vec<i32> = observations
        .windows(2)
        .map(|pair| pair[1].port() as i32 - pair[0].port() as i32)
        .filter(|&d| d != 0)
        .collect();

    if !non_zero.is_empty() && non_zero.iter().all(|&d| d.abs() <= 32) {
        return NatType::SymmetricSequential {
            delta: *non_zero.last().unwrap(),
        };
    }

    NatType::SymmetricRandom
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
    let (res_tx, mut res_rx) = mpsc::unbounded_channel::<(SocketAddr, SocketAddr)>();
    let mut tx_ids: Vec<[u8; 12]> = Vec::with_capacity(PUBLIC_STUN_HOSTS.len());
    let mut handles = Vec::with_capacity(PUBLIC_STUN_HOSTS.len());

    for &(host, port) in PUBLIC_STUN_HOSTS.iter() {
        let mut tx_id = [0u8; 12];
        rand::fill(&mut tx_id);
        let (tx, mut rx) = oneshot::channel();
        {
            waiters.lock().await.insert(tx_id, tx);
        }
        tx_ids.push(tx_id);

        let sock = socket.clone();
        let res_tx = res_tx.clone();
        handles.push(tokio::spawn(async move {
            let Ok(iter) = tokio::net::lookup_host((host, port)).await else {
                return;
            };
            let Some(stun_addr) = iter.filter(|a| a.is_ipv4()).next() else {
                return;
            };

            let req = encode_rfc5389_stun_request(tx_id);
            let retry_delays = [0u64, 250, 650];
            for (attempt, delay_ms) in retry_delays.iter().enumerate() {
                if attempt > 0 {
                    tokio::select! {
                        res = &mut rx => {
                            if let Ok(observed) = res {
                                let _ = res_tx.send((stun_addr, observed));
                            }
                            return;
                        }
                        _ = tokio::time::sleep(Duration::from_millis(*delay_ms)) => {}
                    }
                }
                let _ = sock.send_to(&req, stun_addr).await;
            }

            if let Ok(observed) = rx.await {
                let _ = res_tx.send((stun_addr, observed));
            }
        }));
    }
    drop(res_tx);

    let deadline = tokio::time::Instant::now() + timeout;
    let mut collected: Vec<SocketAddr> = Vec::new();
    let mut seen_servers: HashSet<SocketAddr> = HashSet::new();

    while collected.len() < TARGET_PUBLIC_OBSERVATIONS {
        match tokio::time::timeout_at(deadline, res_rx.recv()).await {
            Ok(Some((server_addr, observed))) => {
                if seen_servers.insert(server_addr) {
                    collected.push(observed);
                }
            }
            Ok(None) | Err(_) => break,
        }
    }

    for h in handles {
        h.abort();
    }
    {
        let mut guard = waiters.lock().await;
        for tx_id in tx_ids {
            guard.remove(&tx_id);
        }
    }

    // Preserve chronological arrival order so Sequential Symmetric NAT port deltas
    // are not scrambled by differing RTTs across public STUN servers.
    collected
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn globally_routable_ip_filtering() {
        // Real public IPs
        assert!(is_globally_routable_ip("119.165.93.54".parse().unwrap()));
        assert!(is_globally_routable_ip("103.236.98.252".parse().unwrap()));
        assert!(is_globally_routable_ip("175.41.146.17".parse().unwrap()));
        assert!(is_globally_routable_ip("240e:1234::1".parse().unwrap()));

        // Private / NAT-VPS / Docker / CGNAT / Fake-IP / loopback / link-local
        assert!(!is_globally_routable_ip("10.91.0.1".parse().unwrap()));
        assert!(!is_globally_routable_ip("172.17.0.1".parse().unwrap()));
        assert!(!is_globally_routable_ip("192.168.1.1".parse().unwrap()));
        assert!(!is_globally_routable_ip("100.64.0.1".parse().unwrap()));
        assert!(!is_globally_routable_ip("100.127.255.254".parse().unwrap()));
        assert!(!is_globally_routable_ip("198.18.0.1".parse().unwrap()));
        assert!(!is_globally_routable_ip("127.0.0.1".parse().unwrap()));
        assert!(!is_globally_routable_ip("169.254.1.1".parse().unwrap()));
        assert!(!is_globally_routable_ip("0.0.0.0".parse().unwrap()));
        assert!(!is_globally_routable_ip("::1".parse().unwrap()));
        assert!(!is_globally_routable_ip("fc00::1".parse().unwrap()));
        assert!(!is_globally_routable_ip("fe80::1".parse().unwrap()));
        assert!(!is_globally_routable_ip("::ffff:10.91.0.1".parse().unwrap()));
    }

    #[test]
    fn discards_nat_vps_snat_private_ip_and_falls_back_to_public_stun() {
        // Exact reproduction of NAT VPS (`175.41.146.17:56481`) whose host gateway SNATs
        // incoming UDP packets to `10.91.0.1:<random_port>` while public STUN sees the
        // client's real Cone NAT mapping `119.165.93.54:54212`.
        let stun_srv: SocketAddr = "175.41.146.17:56481".parse().unwrap();
        let raw_server = vec![
            "10.91.0.1:40720".parse().unwrap(),
            "10.91.0.1:33255".parse().unwrap(),
        ];
        let raw_public = vec![
            "119.165.93.54:54212".parse().unwrap(),
            "119.165.93.54:54212".parse().unwrap(),
            "119.165.93.54:54212".parse().unwrap(),
        ];

        let trusted = select_trusted_observations(Some(stun_srv), raw_server, raw_public);
        assert_eq!(trusted.len(), 3);
        assert_eq!(
            trusted.last().copied(),
            Some("119.165.93.54:54212".parse().unwrap())
        );
        assert_eq!(classify_nat_type(&trusted), NatType::Cone);
    }

    #[test]
    fn discards_server_self_echo_or_public_snat_mismatch_against_public_consensus() {
        let stun_srv: SocketAddr = "175.41.146.17:56481".parse().unwrap();
        // Case A: server echoes its own IP back (hairpin/reverse-proxy SNAT).
        let trusted_a = select_trusted_observations(
            Some(stun_srv),
            vec!["175.41.146.17:44001".parse().unwrap()],
            vec![
                "119.165.93.54:54212".parse().unwrap(),
                "119.165.93.54:54212".parse().unwrap(),
            ],
        );
        assert_eq!(
            trusted_a.last().copied(),
            Some("119.165.93.54:54212".parse().unwrap())
        );
        assert_eq!(classify_nat_type(&trusted_a), NatType::Cone);

        // Case B: server sees a different public IP (e.g., split-tunnel proxy or SLB SNAT)
        // while >=2 independent public STUN servers agree on client's real public IP.
        let trusted_b = select_trusted_observations(
            Some(stun_srv),
            vec![
                "47.88.10.20:30001".parse().unwrap(),
                "47.88.10.20:30002".parse().unwrap(),
            ],
            vec![
                "119.165.93.54:54212".parse().unwrap(),
                "119.165.93.54:54213".parse().unwrap(),
                "119.165.93.54:54214".parse().unwrap(),
            ],
        );
        assert_eq!(
            trusted_b.last().copied(),
            Some("119.165.93.54:54214".parse().unwrap())
        );
        assert_eq!(
            classify_nat_type(&trusted_b),
            NatType::SymmetricSequential { delta: 1 }
        );
    }

    #[test]
    fn combines_normal_public_server_and_public_stun_cleanly() {
        let stun_srv: SocketAddr = "103.236.98.252:9001".parse().unwrap();
        let trusted = select_trusted_observations(
            Some(stun_srv),
            vec!["119.165.93.54:54212".parse().unwrap()],
            vec![
                "119.165.93.54:54212".parse().unwrap(),
                "119.165.93.54:54212".parse().unwrap(),
            ],
        );
        assert_eq!(trusted.len(), 3);
        assert_eq!(classify_nat_type(&trusted), NatType::Cone);
    }

    #[test]
    fn preserves_loopback_and_airgapped_lan_deployments() {
        // Loopback unit test
        let lo_srv: SocketAddr = "127.0.0.1:9001".parse().unwrap();
        let trusted_lo = select_trusted_observations(
            Some(lo_srv),
            vec![
                "127.0.0.1:50000".parse().unwrap(),
                "127.0.0.1:50000".parse().unwrap(),
            ],
            vec![],
        );
        assert_eq!(trusted_lo.len(), 2);
        assert_eq!(classify_nat_type(&trusted_lo), NatType::Cone);

        // Air-gapped LAN server (no public STUN reachable)
        let lan_srv: SocketAddr = "192.168.1.10:9001".parse().unwrap();
        let trusted_lan = select_trusted_observations(
            Some(lan_srv),
            vec![
                "192.168.1.50:50000".parse().unwrap(),
                "192.168.1.50:50000".parse().unwrap(),
            ],
            vec![],
        );
        assert_eq!(trusted_lan.len(), 2);
        assert_eq!(
            trusted_lan.last().copied(),
            Some("192.168.1.50:50000".parse().unwrap())
        );
        assert_eq!(classify_nat_type(&trusted_lan), NatType::Cone);
    }

    #[test]
    fn classifies_symmetric_random_even_with_four_observations() {
        let obs: Vec<SocketAddr> = vec![
            "119.165.93.54:50000".parse().unwrap(),
            "119.165.93.54:50000".parse().unwrap(),
            "119.165.93.54:50000".parse().unwrap(),
            "119.165.93.54:21000".parse().unwrap(),
        ];
        assert_eq!(classify_nat_type(&obs), NatType::SymmetricRandom);
    }
}
