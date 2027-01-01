use chat_protocol::{
    CandidateAddr, CandidateKind, NatType, UdpControlPacket, session_id_to_bytes,
};
use rand::seq::SliceRandom;
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;
use tokio::sync::{Mutex, mpsc, oneshot};
use tokio::task::JoinSet;

pub type ConePinholes = Arc<std::sync::Mutex<HashSet<SocketAddr>>>;

pub const PUNCH_SUPERSEDED_ERR: &str = "已有新的 P2P 打洞请求，旧会话已取消";

/// Optional external coordination signals for an active hole-punch run.
#[derive(Default)]
pub struct PunchControl {
    /// Fires when the responder's QUIC acceptor already received a verified connection
    /// for this session, allowing the punch loop to exit early.
    pub external_quic_connected: Option<oneshot::Receiver<SocketAddr>>,
    /// Fires when a newer punch request supersedes this one for the same peer.
    pub cancel_rx: Option<oneshot::Receiver<()>>,
}

enum PhaseResult {
    Won(PunchSuccess),
    TimedOut,
    ExternalQuicConnected(SocketAddr),
    Cancelled,
}

async fn wait_external_quic(rx: &mut Option<oneshot::Receiver<SocketAddr>>) -> SocketAddr {
    let Some(r) = rx.as_mut() else {
        return std::future::pending().await;
    };
    match r.await {
        Ok(addr) => {
            *rx = None;
            addr
        }
        Err(_) => {
            *rx = None;
            std::future::pending().await
        }
    }
}

async fn wait_punch_cancel(rx: &mut Option<oneshot::Receiver<()>>) {
    let Some(r) = rx.as_mut() else {
        return std::future::pending().await;
    };
    match r.await {
        Ok(()) => {
            *rx = None;
        }
        Err(_) => {
            *rx = None;
            std::future::pending::<()>().await;
        }
    }
}

/// Strategy that ultimately succeeded in establishing direct UDP reachability.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PunchStrategy {
    /// Phase 1: Standard simultaneous UDP hole punching on main socket (Cone <-> Cone or LAN).
    Direct,
    /// Phase 2: Sequential port prediction scan around peer's STUN port.
    PortPrediction,
    /// Phase 3: Birthday-paradox multi-socket / random-port collision (Symmetric <-> Cone).
    BirthdayAttack,
}

impl PunchStrategy {
    pub fn label_zh(&self) -> &'static str {
        match self {
            Self::Direct => "常规打洞",
            Self::PortPrediction => "端口预测穿透",
            Self::BirthdayAttack => "多端口撞洞穿透",
        }
    }
}

/// Result of a successful UDP hole-punch (possibly on an ephemeral Birthday-Attack socket!).
#[derive(Clone)]
pub struct PunchSuccess {
    pub peer_addr: SocketAddr,
    pub rtt_ms: u32,
    /// `None` if punched on the engine's primary `MuxUdpSocket`.
    /// `Some(sock)` if punched on an ephemeral socket created during Phase 2/3;
    /// the caller MUST bind QUIC to this exact socket to preserve the NAT mapping!
    pub winning_socket: Option<Arc<UdpSocket>>,
    pub strategy: PunchStrategy,
}

impl std::fmt::Debug for PunchSuccess {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PunchSuccess")
            .field("peer_addr", &self.peer_addr)
            .field("rtt_ms", &self.rtt_ms)
            .field("has_ephemeral_socket", &self.winning_socket.is_some())
            .field("strategy", &self.strategy)
            .finish()
    }
}

#[derive(Debug, Clone)]
pub enum PunchFeedback {
    PingFrom {
        src: SocketAddr,
        nonce: u64,
    },
    PongFrom {
        src: SocketAddr,
        nonce: u64,
        observed_addr: SocketAddr,
    },
}

pub type PunchSessionMap = Arc<Mutex<HashMap<[u8; 16], mpsc::UnboundedSender<PunchFeedback>>>>;

#[derive(Debug, Clone)]
pub struct PunchParams {
    pub session_id: String,
    pub my_nat: NatType,
    pub peer_nat: NatType,
    pub peer_candidates: Vec<CandidateAddr>,
    pub is_initiator: bool,
    pub total_timeout: Duration,
    /// Number of ephemeral UDP sockets opened by the Symmetric side during Phase 3 Birthday Attack.
    pub birthday_socket_count: usize,
    /// Optional port-band hint override (primarily for deterministic unit testing).
    pub spray_port_range: Option<(u16, u16)>,
    /// Optional test-only Port-Restricted Cone NAT outbound pinhole tracker.
    pub cone_pinholes: Option<ConePinholes>,
}

impl PunchParams {
    pub fn standard(
        session_id: String,
        my_nat: NatType,
        peer_nat: NatType,
        peer_candidates: Vec<CandidateAddr>,
        is_initiator: bool,
        total_timeout: Duration,
    ) -> Self {
        Self {
            session_id,
            my_nat,
            peer_nat,
            peer_candidates,
            is_initiator,
            total_timeout,
            birthday_socket_count: 192,
            spray_port_range: None,
            cone_pinholes: None,
        }
    }
}

/// 3-Phase Progressive UDP Hole Punching Engine (Cone + Sequential Symmetric + Random Symmetric):
///
/// - **Phase 1 (0 .. 2.2s)**: Standard simultaneous punch on `main_socket` across all candidates.
/// - **Phase 2 (2.2s .. 5.2s)**: Sequential port prediction scan (`-16..+64`) + 16 helper sockets.
/// - **Phase 3 (5.2s .. total_timeout)**: Birthday Attack (Symmetric side opens ~192 sockets to
///   Cone peer's fixed endpoint; Cone side sprays shuffled ports across Symmetric peer's IP).
pub async fn run_progressive_hole_punch<F>(
    main_socket: Arc<UdpSocket>,
    sessions: PunchSessionMap,
    simulate_nat_block: Arc<AtomicBool>,
    params: PunchParams,
    on_progress: F,
) -> Result<PunchSuccess, String>
where
    F: Fn(String) + Send + Sync + 'static,
{
    run_progressive_hole_punch_with_control(
        main_socket,
        sessions,
        simulate_nat_block,
        params,
        PunchControl::default(),
        on_progress,
    )
    .await
}

pub async fn run_progressive_hole_punch_with_control<F>(
    main_socket: Arc<UdpSocket>,
    sessions: PunchSessionMap,
    simulate_nat_block: Arc<AtomicBool>,
    params: PunchParams,
    mut control: PunchControl,
    on_progress: F,
) -> Result<PunchSuccess, String>
where
    F: Fn(String) + Send + Sync + 'static,
{
    if params.peer_candidates.is_empty() {
        return Err("对方未提供可用的候选网络地址".to_string());
    }

    // Order Loopback / HostLan ahead of ServerReflexive so same-LAN peers prefer direct LAN
    // links instead of NAT hairpinning during Phase 1.
    let mut ordered_candidates: Vec<&CandidateAddr> = params.peer_candidates.iter().collect();
    ordered_candidates.sort_by_key(|c| match c.kind {
        CandidateKind::Loopback => 0,
        CandidateKind::HostLan => 1,
        CandidateKind::ServerReflexive => 2,
    });
    let mut base_targets: Vec<SocketAddr> = Vec::with_capacity(ordered_candidates.len());
    for c in ordered_candidates {
        if !base_targets.contains(&c.addr) {
            base_targets.push(c.addr);
        }
    }

    let session_id = session_id_to_bytes(&params.session_id);
    let (fb_tx, mut fb_rx) = mpsc::unbounded_channel();
    {
        sessions.lock().await.insert(session_id, fb_tx);
    }

    let start = Instant::now();
    let overall_deadline = tokio::time::Instant::now() + params.total_timeout;
    let peer_public_addr = select_public_candidate(&params.peer_candidates);

    // -------------------------------------------------------------------------
    // Phase 1: Standard simultaneous UDP hole punching on main_socket (fast!)
    // -------------------------------------------------------------------------
    on_progress(format!(
        "阶段 1/3：常规直连打洞（本地: {} ↔ 对方: {}）...",
        params.my_nat.label_zh(),
        params.peer_nat.label_zh()
    ));
    let phase1_budget = params
        .total_timeout
        .min(Duration::from_millis(2_200));
    let phase1_deadline = (tokio::time::Instant::now() + phase1_budget).min(overall_deadline);

    match run_phase1_direct(
        &main_socket,
        &mut fb_rx,
        &simulate_nat_block,
        params.cone_pinholes.as_ref(),
        session_id,
        &base_targets,
        phase1_deadline,
        &mut control,
    )
    .await
    {
        PhaseResult::Won(win) => {
            schedule_session_cleanup(sessions, session_id);
            return Ok(win);
        }
        PhaseResult::ExternalQuicConnected(peer_addr) => {
            schedule_session_cleanup(sessions, session_id);
            return Ok(PunchSuccess {
                peer_addr,
                rtt_ms: 1,
                winning_socket: None,
                strategy: PunchStrategy::Direct,
            });
        }
        PhaseResult::Cancelled => {
            schedule_session_cleanup(sessions, session_id);
            return Err(PUNCH_SUPERSEDED_ERR.to_string());
        }
        PhaseResult::TimedOut => {}
    }

    if tokio::time::Instant::now() >= overall_deadline || simulate_nat_block.load(Ordering::Relaxed)
    {
        schedule_session_cleanup(sessions, session_id);
        return Err(
            "P2P 自动打洞超时，双方网络无法直接互通（可能处于防火墙阻断或模拟禁用直连）"
                .to_string(),
        );
    }

    let Some(peer_pub) = peer_public_addr else {
        schedule_session_cleanup(sessions, session_id);
        return Err("未探测到对方公网映射地址，无法进行跨网 NAT 穿透".to_string());
    };

    // Fail fast if BOTH sides are confirmed Random Symmetric NAT (impossible without relay).
    if params.my_nat == NatType::SymmetricRandom && params.peer_nat == NatType::SymmetricRandom {
        schedule_session_cleanup(sessions, session_id);
        return Err(
            "双方均为随机端口对称型 NAT，无法建立 P2P 直连，仅支持通过服务器发送普通文字消息"
                .to_string(),
        );
    }

    // Decide roles for Phase 2/3: Symmetric side opens multiple sockets toward Cone peer's
    // fixed endpoint; Cone side sprays predicted/random ports from its single main socket!
    let i_am_multi_opener = decide_multi_opener_role(
        params.my_nat,
        params.peer_nat,
        params.is_initiator,
    );

    // -------------------------------------------------------------------------
    // Phase 2: Sequential Port Prediction (hits Huawei/Cisco/H3C sequential NATs in ~1s!)
    // -------------------------------------------------------------------------
    let phase2_budget = Duration::from_millis(2_800);
    let phase2_deadline = (tokio::time::Instant::now() + phase2_budget).min(overall_deadline);

    if tokio::time::Instant::now() < phase2_deadline {
        on_progress(if i_am_multi_opener {
            "阶段 2/3：对称 NAT 预测穿透（多端口向对方固定端口打洞）...".to_string()
        } else {
            format!(
                "阶段 2/3：正在对 {}:{} 周边端口进行步长预测扫描...",
                peer_pub.ip(),
                peer_pub.port()
            )
        });

        let p2_res = if i_am_multi_opener {
            run_multi_socket_opener(
                &main_socket,
                &mut fb_rx,
                &simulate_nat_block,
                session_id,
                peer_pub,
                &base_targets,
                16,
                phase2_deadline,
                PunchStrategy::PortPrediction,
                params.is_initiator,
                &mut control,
            )
            .await
        } else {
            let ports = build_sequential_prediction_ports(peer_pub.port(), params.peer_nat);
            run_single_socket_sprayer(
                &main_socket,
                &mut fb_rx,
                &simulate_nat_block,
                params.cone_pinholes.as_ref(),
                session_id,
                peer_pub.ip(),
                &base_targets,
                ports,
                phase2_deadline,
                PunchStrategy::PortPrediction,
                &mut control,
                |_| {},
            )
            .await
        };

        match p2_res {
            PhaseResult::Won(win) => {
                schedule_session_cleanup(sessions, session_id);
                return Ok(win);
            }
            PhaseResult::ExternalQuicConnected(peer_addr) => {
                schedule_session_cleanup(sessions, session_id);
                return Ok(PunchSuccess {
                    peer_addr,
                    rtt_ms: 1,
                    winning_socket: None,
                    strategy: PunchStrategy::PortPrediction,
                });
            }
            PhaseResult::Cancelled => {
                schedule_session_cleanup(sessions, session_id);
                return Err(PUNCH_SUPERSEDED_ERR.to_string());
            }
            PhaseResult::TimedOut => {}
        }
    }

    if tokio::time::Instant::now() >= overall_deadline {
        schedule_session_cleanup(sessions, session_id);
        return Err(format!(
            "P2P 打洞超时（耗时 {:.1}s），对称型 NAT 端口预测未命中",
            start.elapsed().as_secs_f32()
        ));
    }

    // -------------------------------------------------------------------------
    // Phase 3: Birthday-Paradox Multi-Port Collision (EasyTier / Tailscale style!)
    // -------------------------------------------------------------------------
    let k = params.birthday_socket_count.clamp(16, 256);
    on_progress(if i_am_multi_opener {
        format!("阶段 3/3：对称 NAT 多端口撞洞中（已开启 {} 个并发探测端口）...", k)
    } else {
        "阶段 3/3：正在执行生日悖论随机端口撞洞探测...".to_string()
    });

    let p3_res = if i_am_multi_opener {
        run_multi_socket_opener(
            &main_socket,
            &mut fb_rx,
            &simulate_nat_block,
            session_id,
            peer_pub,
            &base_targets,
            k,
            overall_deadline,
            PunchStrategy::BirthdayAttack,
            params.is_initiator,
            &mut control,
        )
        .await
    } else {
        let ports = build_birthday_spray_ports(peer_pub.port(), params.spray_port_range);
        run_single_socket_sprayer(
            &main_socket,
            &mut fb_rx,
            &simulate_nat_block,
            params.cone_pinholes.as_ref(),
            session_id,
            peer_pub.ip(),
            &base_targets,
            ports,
            overall_deadline,
            PunchStrategy::BirthdayAttack,
            &mut control,
            |probed| {
                on_progress(format!(
                    "阶段 3/3：多端口碰撞打洞中（已探测 {} 个端口）...",
                    probed
                ));
            },
        )
        .await
    };

    schedule_session_cleanup(sessions, session_id);
    match p3_res {
        PhaseResult::Won(win) => Ok(win),
        PhaseResult::ExternalQuicConnected(peer_addr) => Ok(PunchSuccess {
            peer_addr,
            rtt_ms: 1,
            winning_socket: None,
            strategy: PunchStrategy::BirthdayAttack,
        }),
        PhaseResult::Cancelled => Err(PUNCH_SUPERSEDED_ERR.to_string()),
        PhaseResult::TimedOut => Err(format!(
            "P2P 三阶段自动打洞超时（{:.1}s，本地: {} ↔ 对方: {}），双方网络无法直接互通",
            start.elapsed().as_secs_f32(),
            params.my_nat.label_zh(),
            params.peer_nat.label_zh()
        )),
    }
}

fn decide_multi_opener_role(my_nat: NatType, peer_nat: NatType, is_initiator: bool) -> bool {
    match (my_nat.is_symmetric(), peer_nat.is_symmetric()) {
        (true, false) => true,
        (false, true) => false,
        (false, false) => {
            if my_nat == NatType::Cone && peer_nat == NatType::Unknown {
                false
            } else if my_nat == NatType::Unknown && peer_nat == NatType::Cone {
                true
            } else {
                is_initiator
            }
        }
        (true, true) => is_initiator,
    }
}

fn select_public_candidate(candidates: &[CandidateAddr]) -> Option<SocketAddr> {
    candidates
        .iter()
        .find(|c| c.kind == CandidateKind::ServerReflexive)
        .or_else(|| candidates.iter().find(|c| !c.addr.ip().is_loopback()))
        .or_else(|| candidates.first())
        .map(|c| c.addr)
}

#[allow(clippy::too_many_arguments)]
async fn run_phase1_direct(
    socket: &Arc<UdpSocket>,
    fb_rx: &mut mpsc::UnboundedReceiver<PunchFeedback>,
    simulate_nat_block: &Arc<AtomicBool>,
    cone_pinholes: Option<&ConePinholes>,
    session_id: [u8; 16],
    base_targets: &[SocketAddr],
    deadline: tokio::time::Instant,
    control: &mut PunchControl,
) -> PhaseResult {
    let mut targets: Vec<SocketAddr> = base_targets.to_vec();

    let mut sent_nonces: HashMap<u64, Instant> = HashMap::new();
    let mut interval = tokio::time::interval(Duration::from_millis(80));
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    loop {
        tokio::select! {
            biased;
            _ = wait_punch_cancel(&mut control.cancel_rx) => return PhaseResult::Cancelled,
            addr = wait_external_quic(&mut control.external_quic_connected) => {
                return PhaseResult::ExternalQuicConnected(addr);
            }
            _ = tokio::time::sleep_until(deadline) => return PhaseResult::TimedOut,
            _ = interval.tick() => {
                if simulate_nat_block.load(Ordering::Relaxed) {
                    continue;
                }
                let nonce: u64 = rand::random();
                sent_nonces.insert(nonce, Instant::now());
                let pkt = UdpControlPacket::PunchPing { session_id, nonce }.encode();
                for addr in &targets {
                    if let Some(p) = cone_pinholes {
                        p.lock().unwrap().insert(*addr);
                    }
                    let _ = socket.send_to(&pkt, addr).await;
                }
            }
            maybe_fb = fb_rx.recv() => {
                let Some(fb) = maybe_fb else { return PhaseResult::TimedOut };
                match fb {
                    PunchFeedback::PingFrom { src, .. } => {
                        if !targets.contains(&src) {
                            targets.push(src);
                        }
                        if !simulate_nat_block.load(Ordering::Relaxed) {
                            let nonce: u64 = rand::random();
                            sent_nonces.insert(nonce, Instant::now());
                            let pkt = UdpControlPacket::PunchPing { session_id, nonce }.encode();
                            let _ = socket.send_to(&pkt, src).await;
                        }
                    }
                    PunchFeedback::PongFrom { src, nonce, .. } => {
                        let rtt_ms = sent_nonces
                            .get(&nonce)
                            .map(|t| t.elapsed().as_millis().min(u32::MAX as u128) as u32)
                            .unwrap_or(1)
                            .max(1);
                        if !simulate_nat_block.load(Ordering::Relaxed) {
                            for _ in 0..2 {
                                let pong = UdpControlPacket::PunchPong {
                                    session_id,
                                    nonce,
                                    observed_addr: src,
                                }
                                .encode();
                                let _ = socket.send_to(&pong, src).await;
                            }
                            let keep = UdpControlPacket::PunchPing {
                                session_id,
                                nonce: rand::random(),
                            }
                            .encode();
                            let _ = socket.send_to(&keep, src).await;
                        }
                        return PhaseResult::Won(PunchSuccess {
                            peer_addr: src,
                            rtt_ms,
                            winning_socket: None,
                            strategy: PunchStrategy::Direct,
                        });
                    }
                }
            }
        }
    }
}

/// Symmetric NAT side: opens `socket_count` ephemeral UDP sockets (`0.0.0.0:0`) all punching
/// toward the Cone peer's fixed `peer_addr`, while simultaneously listening on `main_socket`.
///
/// Crucially:
/// - If `send_pong_before_return` is `true` (initiator / QUIC dialer), we reply `PunchPong`
///   immediately upon receiving the peer's `PunchPing`.
/// - If `send_pong_before_return` is `false` (responder / QUIC acceptor), we return the
///   `winning_socket` FIRST so the caller attaches a QUIC Server `Endpoint` to it BEFORE
///   sending the confirming `PunchPong` — guaranteeing zero dropped QUIC Initial packets!
#[allow(clippy::too_many_arguments)]
async fn run_multi_socket_opener(
    main_socket: &Arc<UdpSocket>,
    fb_rx: &mut mpsc::UnboundedReceiver<PunchFeedback>,
    simulate_nat_block: &Arc<AtomicBool>,
    session_id: [u8; 16],
    peer_addr: SocketAddr,
    base_targets: &[SocketAddr],
    socket_count: usize,
    deadline: tokio::time::Instant,
    strategy: PunchStrategy,
    send_pong_before_return: bool,
    control: &mut PunchControl,
) -> PhaseResult {
    let bind_ip = if peer_addr.ip().is_loopback() {
        "127.0.0.1:0"
    } else {
        "0.0.0.0:0"
    };

    let mut sockets: Vec<Arc<UdpSocket>> = Vec::with_capacity(socket_count);
    for _ in 0..socket_count {
        if let Ok(std_sock) = std::net::UdpSocket::bind(bind_ip) {
            if std_sock.set_nonblocking(true).is_ok() {
                if let Ok(tokio_sock) = UdpSocket::from_std(std_sock) {
                    sockets.push(Arc::new(tokio_sock));
                }
            }
        }
    }

    if sockets.len() < socket_count {
        tracing::warn!(
            "多端口撞洞仅创建了 {}/{} 个 UDP 套接字（可能受系统文件描述符限制）",
            sockets.len(),
            socket_count
        );
    }

    if sockets.is_empty() {
        return PhaseResult::TimedOut;
    }

    let (hit_tx, mut hit_rx) = mpsc::unbounded_channel::<(usize, SocketAddr, u64, bool)>();
    let mut recv_tasks = JoinSet::new();
    for (idx, sock) in sockets.iter().cloned().enumerate() {
        let hit_tx = hit_tx.clone();
        let sim_block = simulate_nat_block.clone();
        recv_tasks.spawn(async move {
            let mut buf = [0u8; 512];
            while let Ok((len, src)) = sock.recv_from(&mut buf).await {
                if sim_block.load(Ordering::Relaxed) {
                    continue;
                }
                match UdpControlPacket::decode(&buf[..len]) {
                    Ok(UdpControlPacket::PunchPing {
                        session_id: sid,
                        nonce,
                    }) if sid == session_id => {
                        let _ = hit_tx.send((idx, src, nonce, true));
                        break;
                    }
                    Ok(UdpControlPacket::PunchPong {
                        session_id: sid,
                        nonce,
                        ..
                    }) if sid == session_id => {
                        let _ = hit_tx.send((idx, src, nonce, false));
                        break;
                    }
                    _ => {}
                }
            }
        });
    }

    // Send staggered bursts across all sockets to avoid triggering firewall UDP rate limits.
    let mut main_nonces: HashMap<u64, Instant> = HashMap::new();
    let mut eph_nonces: HashMap<u64, Instant> = HashMap::new();
    let mut cursor = 0usize;
    let mut tick_count: u64 = 0;
    let batch_size = (sockets.len() / 6).clamp(8, 32);
    let mut tick = tokio::time::interval(Duration::from_millis(75));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    let outcome = loop {
        tokio::select! {
            biased;
            _ = wait_punch_cancel(&mut control.cancel_rx) => break PhaseResult::Cancelled,
            addr = wait_external_quic(&mut control.external_quic_connected) => {
                break PhaseResult::ExternalQuicConnected(addr);
            }
            _ = tokio::time::sleep_until(deadline) => break PhaseResult::TimedOut,
            _ = tick.tick() => {
                if simulate_nat_block.load(Ordering::Relaxed) {
                    continue;
                }
                // Keep main_socket punching too.
                let m_nonce: u64 = rand::random();
                main_nonces.insert(m_nonce, Instant::now());
                let m_pkt = UdpControlPacket::PunchPing { session_id, nonce: m_nonce }.encode();
                let _ = main_socket.send_to(&m_pkt, peer_addr).await;

                // Periodically keep pinging any additional base candidates (e.g. HostLan).
                if tick_count % 4 == 0 {
                    for addr in base_targets {
                        if *addr != peer_addr {
                            let _ = main_socket.send_to(&m_pkt, addr).await;
                        }
                    }
                }
                tick_count = tick_count.wrapping_add(1);

                // Staggered batch across ephemeral sockets.
                let end = (cursor + batch_size).min(sockets.len());
                for sock in &sockets[cursor..end] {
                    let nonce: u64 = rand::random();
                    eph_nonces.insert(nonce, Instant::now());
                    let pkt = UdpControlPacket::PunchPing { session_id, nonce }.encode();
                    let _ = sock.send_to(&pkt, peer_addr).await;
                }
                cursor = if end >= sockets.len() { 0 } else { end };
            }
            Some((idx, src, nonce, _is_ping)) = hit_rx.recv() => {
                let sock = sockets[idx].clone();
                let rtt_ms = eph_nonces
                    .get(&nonce)
                    .map(|t| t.elapsed().as_millis().min(u32::MAX as u128) as u32)
                    .unwrap_or(10)
                    .max(1);
                if send_pong_before_return {
                    let pong = UdpControlPacket::PunchPong {
                        session_id,
                        nonce,
                        observed_addr: src,
                    }
                    .encode();
                    for _ in 0..3 {
                        let _ = sock.send_to(&pong, src).await;
                    }
                }
                break PhaseResult::Won(PunchSuccess {
                    peer_addr: src,
                    rtt_ms,
                    winning_socket: Some(sock),
                    strategy,
                });
            }
            maybe_fb = fb_rx.recv() => {
                let Some(fb) = maybe_fb else { break PhaseResult::TimedOut };
                match fb {
                    PunchFeedback::PingFrom { src, .. } => {
                        let nonce: u64 = rand::random();
                        main_nonces.insert(nonce, Instant::now());
                        let pkt = UdpControlPacket::PunchPing { session_id, nonce }.encode();
                        let _ = main_socket.send_to(&pkt, src).await;
                    }
                    PunchFeedback::PongFrom { src, nonce, .. } => {
                        let rtt_ms = main_nonces
                            .get(&nonce)
                            .map(|t| t.elapsed().as_millis().min(u32::MAX as u128) as u32)
                            .unwrap_or(1)
                            .max(1);
                        if !simulate_nat_block.load(Ordering::Relaxed) {
                            let pong = UdpControlPacket::PunchPong {
                                session_id,
                                nonce,
                                observed_addr: src,
                            }
                            .encode();
                            for _ in 0..2 {
                                let _ = main_socket.send_to(&pong, src).await;
                            }
                        }
                        break PhaseResult::Won(PunchSuccess {
                            peer_addr: src,
                            rtt_ms,
                            winning_socket: None,
                            strategy,
                        });
                    }
                }
            }
        }
    };

    // Immediately abort all recv listeners so the winning socket is exclusively owned by QUIC
    // and all losing sockets are closed & freed right away!
    recv_tasks.abort_all();
    while recv_tasks.join_next().await.is_some() {}

    outcome
}

/// Cone NAT side: uses its SINGLE `main_socket` (keeping its external NAT mapping fixed!)
/// to spray `PunchPing` across predicted or shuffled random ports on `peer_ip`.
#[allow(clippy::too_many_arguments)]
async fn run_single_socket_sprayer<F>(
    main_socket: &Arc<UdpSocket>,
    fb_rx: &mut mpsc::UnboundedReceiver<PunchFeedback>,
    simulate_nat_block: &Arc<AtomicBool>,
    cone_pinholes: Option<&ConePinholes>,
    session_id: [u8; 16],
    peer_ip: IpAddr,
    base_targets: &[SocketAddr],
    ports: Vec<u16>,
    deadline: tokio::time::Instant,
    strategy: PunchStrategy,
    control: &mut PunchControl,
    on_probed: F,
) -> PhaseResult
where
    F: Fn(usize),
{
    if ports.is_empty() {
        return PhaseResult::TimedOut;
    }

    let mut sent_nonces: HashMap<u64, Instant> = HashMap::new();
    let mut idx = 0usize;
    let mut tick_count: u64 = 0;
    let mut probed_total = 0usize;
    let mut last_report = Instant::now();
    // 16 packets per 80ms = ~200 pkt/s (~6 KB/s): fast collision, gentle on NAT/IDS.
    let batch_size = 16usize;
    let mut tick = tokio::time::interval(Duration::from_millis(80));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    loop {
        tokio::select! {
            biased;
            _ = wait_punch_cancel(&mut control.cancel_rx) => return PhaseResult::Cancelled,
            addr = wait_external_quic(&mut control.external_quic_connected) => {
                return PhaseResult::ExternalQuicConnected(addr);
            }
            _ = tokio::time::sleep_until(deadline) => return PhaseResult::TimedOut,
            _ = tick.tick() => {
                if simulate_nat_block.load(Ordering::Relaxed) {
                    continue;
                }
                for _ in 0..batch_size {
                    let port = ports[idx];
                    idx = (idx + 1) % ports.len();
                    probed_total += 1;
                    let target = SocketAddr::new(peer_ip, port);
                    if let Some(p) = cone_pinholes {
                        p.lock().unwrap().insert(target);
                    }
                    let nonce: u64 = rand::random();
                    sent_nonces.insert(nonce, Instant::now());
                    let pkt = UdpControlPacket::PunchPing { session_id, nonce }.encode();
                    let _ = main_socket.send_to(&pkt, target).await;
                }
                // Keep retrying original advertised base targets (public + HostLan) so Phase 2/3
                // never abandons a direct or LAN pinhole that simply experienced startup delay.
                if tick_count % 4 == 0 {
                    for addr in base_targets {
                        if let Some(p) = cone_pinholes {
                            p.lock().unwrap().insert(*addr);
                        }
                        let nonce: u64 = rand::random();
                        sent_nonces.insert(nonce, Instant::now());
                        let pkt = UdpControlPacket::PunchPing { session_id, nonce }.encode();
                        let _ = main_socket.send_to(&pkt, addr).await;
                    }
                }
                tick_count = tick_count.wrapping_add(1);
                if last_report.elapsed() >= Duration::from_millis(1_100) {
                    on_probed(probed_total);
                    last_report = Instant::now();
                }
            }
            maybe_fb = fb_rx.recv() => {
                let Some(fb) = maybe_fb else { return PhaseResult::TimedOut };
                match fb {
                    PunchFeedback::PingFrom { src, .. } => {
                        // Peer reached us directly through our open NAT pinhole!
                        // Central dispatcher already sent PunchPong; send a Ping to confirm RTT.
                        let nonce: u64 = rand::random();
                        sent_nonces.insert(nonce, Instant::now());
                        let pkt = UdpControlPacket::PunchPing { session_id, nonce }.encode();
                        let _ = main_socket.send_to(&pkt, src).await;
                    }
                    PunchFeedback::PongFrom { src, nonce, .. } => {
                        let rtt_ms = sent_nonces
                            .get(&nonce)
                            .map(|t| t.elapsed().as_millis().min(u32::MAX as u128) as u32)
                            .unwrap_or(1)
                            .max(1);
                        if !simulate_nat_block.load(Ordering::Relaxed) {
                            for _ in 0..2 {
                                let pong = UdpControlPacket::PunchPong {
                                    session_id,
                                    nonce,
                                    observed_addr: src,
                                }
                                .encode();
                                let _ = main_socket.send_to(&pong, src).await;
                            }
                            let keep = UdpControlPacket::PunchPing {
                                session_id,
                                nonce: rand::random(),
                            }
                            .encode();
                            let _ = main_socket.send_to(&keep, src).await;
                        }
                        return PhaseResult::Won(PunchSuccess {
                            peer_addr: src,
                            rtt_ms,
                            winning_socket: None,
                            strategy,
                        });
                    }
                }
            }
        }
    }
}

/// Build nearby ports around `base_port` for Sequential Symmetric NAT prediction.
fn build_sequential_prediction_ports(base_port: u16, peer_nat: NatType) -> Vec<u16> {
    let mut ports = Vec::with_capacity(96);
    if base_port >= 1024 {
        ports.push(base_port);
    }
    let step_hint = match peer_nat {
        NatType::SymmetricSequential { delta } if delta != 0 => Some(delta),
        _ => None,
    };

    // Prioritize exact predicted multiples of delta first if observed.
    if let Some(d) = step_hint {
        for mult in 1..=8 {
            let candidate = base_port as i32 + d * mult;
            if (1024..=65535).contains(&candidate) {
                let p = candidate as u16;
                if !ports.contains(&p) {
                    ports.push(p);
                }
            }
        }
    }

    // Then scan +1..=+64 and -1..=-16 around the STUN port.
    for offset in 1i32..=64 {
        let up = base_port as i32 + offset;
        if (1024..=65535).contains(&up) {
            let p = up as u16;
            if !ports.contains(&p) {
                ports.push(p);
            }
        }
        if offset <= 16 {
            let down = base_port as i32 - offset;
            if (1024..=65535).contains(&down) {
                let p = down as u16;
                if !ports.contains(&p) {
                    ports.push(p);
                }
            }
        }
    }
    ports
}

/// Build a shuffled port list prioritizing the peer's likely ephemeral NAT port band first,
/// then covering the full `1024..=65535` range without duplicates.
fn build_birthday_spray_ports(base_port: u16, override_range: Option<(u16, u16)>) -> Vec<u16> {
    let mut rng = rand::rng();
    if let Some((lo, hi)) = override_range {
        let mut v: Vec<u16> = (lo..=hi).collect();
        v.shuffle(&mut rng);
        return v;
    }

    // Most Linux/enterprise NATs allocate ephemeral ports in 32768..=65535 or 10000..=65535.
    let (primary_lo, primary_hi) = if base_port >= 32768 {
        (32768u16, 65535u16)
    } else if base_port >= 10000 {
        (10000u16, 65535u16)
    } else {
        (1024u16, 65535u16)
    };

    let mut primary: Vec<u16> = (primary_lo..=primary_hi).collect();
    primary.shuffle(&mut rng);

    if primary_lo > 1024 {
        let mut secondary: Vec<u16> = (1024u16..primary_lo).collect();
        secondary.shuffle(&mut rng);
        // Probe first 2,400 from the observed NAT band before expanding to lower ports.
        let split = primary.len().min(2_400);
        let mut combined = Vec::with_capacity(primary.len() + secondary.len());
        combined.extend_from_slice(&primary[..split]);
        combined.extend_from_slice(&secondary);
        combined.extend_from_slice(&primary[split..]);
        combined
    } else {
        primary
    }
}

fn schedule_session_cleanup(sessions: PunchSessionMap, session_id: [u8; 16]) {
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(1_000)).await;
        sessions.lock().await.remove(&session_id);
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn build_sequential_prediction_ports_includes_base_port_first() {
        let ports = build_sequential_prediction_ports(
            42000,
            NatType::SymmetricSequential { delta: 2 },
        );
        assert_eq!(ports.first().copied(), Some(42000));
        assert!(ports.contains(&42002));
        assert!(ports.contains(&42001));
        assert!(ports.contains(&41999));

        let cone_ports = build_sequential_prediction_ports(50000, NatType::Cone);
        assert_eq!(cone_ports.first().copied(), Some(50000));
    }
}
