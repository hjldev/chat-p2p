pub mod cert;
pub mod mux_socket;
pub mod punch;
pub mod stun;
pub mod transfer;

use anyhow::{Context, Result, anyhow};
use cert::{P2P_SERVER_NAME, PeerIdentity, build_pinned_client_config};
use chat_protocol::{
    CandidateAddr, NatType, UdpControlPacket, decode_rfc5389_stun_response, session_id_to_bytes,
};
use mux_socket::MuxUdpSocket;
use punch::{
    PunchControl, PunchFeedback, PunchParams, PunchSessionMap, PunchStrategy, PunchSuccess,
    run_progressive_hole_punch_with_control,
};
use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};
use stun::{DiscoveryResult, Rfc5389WaiterMap, StunWaiterMap, gather_candidates_and_nat};
use tokio::net::UdpSocket;
use tokio::sync::{Mutex, RwLock, mpsc, oneshot, watch};
use transfer::{
    DirectStreamHeader, DirectStreamReply, QUIC_CANCEL_CODE, StreamTransferError,
    TransferCompleteAck, is_peer_cancel_error, read_json_frame, receive_file_from_peer,
    stream_file_to_peer, wait_cancelled, write_json_frame,
};

/// Events emitted by the P2P engine to the chat client / UI layer.
#[derive(Debug, Clone)]
pub enum P2pEvent {
    /// Reflexive NAT address & detected NAT type updated from STUN.
    StunUpdated {
        reflexive_addr: Option<SocketAddr>,
        local_addr: SocketAddr,
        nat_type: NatType,
    },
    /// Live progress update during multi-phase NAT traversal (Direct -> Port Prediction -> Birthday).
    PunchProgress {
        peer_user_id: String,
        stage: String,
    },
    /// A direct P2P QUIC link was established with a peer (after NAT hole punching).
    DirectLinkEstablished {
        session_id: String,
        peer_user_id: String,
        peer_addr: SocketAddr,
        rtt_ms: u32,
        strategy: PunchStrategy,
    },
    /// A cached persistent direct P2P QUIC link was closed or lost.
    DirectLinkClosed {
        peer_user_id: String,
        reason: String,
    },
    /// Incoming file transfer offer received over a VERIFIED direct P2P QUIC connection.
    IncomingFileOffer {
        session_id: String,
        transfer_id: String,
        from_user_id: String,
        file_name: String,
        file_size: u64,
        peer_addr: SocketAddr,
    },
    /// Receiver accepted our outgoing direct file offer; streaming started.
    TransferAccepted {
        transfer_id: String,
        peer_user_id: String,
    },
    /// Live transfer progress update (both sending and receiving).
    TransferProgress {
        transfer_id: String,
        peer_user_id: String,
        transferred_bytes: u64,
        total_bytes: u64,
        speed_bps: f64,
    },
    /// File transfer completed and SHA-256 verified directly over P2P QUIC.
    TransferCompleted {
        transfer_id: String,
        peer_user_id: String,
        saved_path: Option<PathBuf>,
    },
    /// File transfer rejected by receiver.
    TransferRejected {
        transfer_id: String,
        peer_user_id: String,
        reason: String,
    },
    /// File transfer cancelled by local user or remote peer.
    TransferCancelled {
        transfer_id: String,
        peer_user_id: String,
        reason: String,
    },
    /// Direct connection or transfer failed (never falls back to server file relay!).
    TransferFailed {
        transfer_id: String,
        peer_user_id: String,
        reason: String,
    },
}

/// Reason why `send_file_on_existing_link` did not send over a cached connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExistingLinkUnavailable {
    NoLiveLink,
    Cancelled,
}

struct EphemeralEndpointGuard {
    endpoint: quinn::Endpoint,
    ctrl_handle: tokio::task::JoinHandle<()>,
}

impl Drop for EphemeralEndpointGuard {
    fn drop(&mut self) {
        self.endpoint.close(0u32.into(), b"link-closed");
        self.ctrl_handle.abort();
    }
}

#[derive(Clone)]
struct PeerDirectLink {
    conn: quinn::Connection,
    peer_addr: SocketAddr,
    rtt_ms: u32,
    strategy: PunchStrategy,
    _ephemeral_guard: Option<Arc<EphemeralEndpointGuard>>,
}

struct ExpectedPeerSession {
    peer_user_id: String,
    strategy: Option<PunchStrategy>,
    rtt_ms: Option<u32>,
    quic_connected_tx: Option<oneshot::Sender<SocketAddr>>,
}

/// Reusable P2P NAT hole-punching + QUIC direct transfer engine.
#[derive(Clone)]
pub struct P2pEngine {
    inner: Arc<P2pInner>,
}

struct P2pInner {
    socket: Arc<UdpSocket>,
    local_addr: SocketAddr,
    endpoint: quinn::Endpoint,
    identity: PeerIdentity,
    stun_server: RwLock<Option<SocketAddr>>,
    stun_alt_server: RwLock<Option<SocketAddr>>,
    enable_public_stun: AtomicBool,
    last_nat_type: RwLock<NatType>,
    stun_waiters: StunWaiterMap,
    rfc5389_waiters: Rfc5389WaiterMap,
    punch_sessions: PunchSessionMap,
    simulate_nat_block: Arc<AtomicBool>,
    downloads_dir: PathBuf,
    event_tx: mpsc::UnboundedSender<P2pEvent>,
    /// Receiver user accept/reject oneshot decisions keyed by `transfer_id`.
    incoming_decisions: Mutex<HashMap<String, oneshot::Sender<bool>>>,
    /// Active file transfer cancellation channels keyed by `transfer_id`.
    transfer_cancels: Mutex<HashMap<String, watch::Sender<bool>>>,
    /// Transfer IDs cancelled before their active transfer loop registered a channel.
    cancelled_transfers: Mutex<HashSet<String>>,
    /// Persistent verified direct QUIC connections keyed by `peer_user_id`.
    /// Sync mutex so lookups/updates never block across `.await`.
    peer_links: std::sync::Mutex<HashMap<String, PeerDirectLink>>,
    /// Expected incoming responder sessions keyed by `session_id`.
    expected_sessions: Mutex<HashMap<String, ExpectedPeerSession>>,
    /// Per-peer active responder punch cancellation handles `(punch_gen, cancel_tx)`.
    responder_punch_cancels: Mutex<HashMap<String, (u64, oneshot::Sender<()>)>>,
    next_punch_gen: AtomicU64,
}

impl P2pEngine {
    /// Start a P2P engine bound to `bind_addr` (usually `0.0.0.0:0`).
    /// Spawns background UDP control dispatcher and QUIC direct-stream acceptor.
    pub fn start(
        bind_addr: SocketAddr,
        stun_server: Option<SocketAddr>,
        downloads_dir: PathBuf,
    ) -> Result<(Self, mpsc::UnboundedReceiver<P2pEvent>)> {
        Self::start_with_options(bind_addr, stun_server, None, true, None, downloads_dir)
    }

    pub(crate) fn start_with_options(
        bind_addr: SocketAddr,
        stun_server: Option<SocketAddr>,
        stun_alt_server: Option<SocketAddr>,
        enable_public_stun: bool,
        cone_pinholes: Option<Arc<std::sync::Mutex<HashSet<SocketAddr>>>>,
        downloads_dir: PathBuf,
    ) -> Result<(Self, mpsc::UnboundedReceiver<P2pEvent>)> {
        let std_sock = std::net::UdpSocket::bind(bind_addr)
            .with_context(|| format!("bind P2P UDP socket at {bind_addr}"))?;
        std_sock.set_nonblocking(true)?;
        let local_addr = std_sock.local_addr()?;
        let socket = Arc::new(UdpSocket::from_std(std_sock)?);

        let identity = PeerIdentity::generate()?;
        let server_config = identity.build_quinn_server_config()?;

        let (ctrl_tx, ctrl_rx) = mpsc::unbounded_channel();
        let simulate_nat_block = Arc::new(AtomicBool::new(false));
        let mut mux_raw = MuxUdpSocket::new(
            socket.clone(),
            ctrl_tx,
            simulate_nat_block.clone(),
        )
        .context("configure multiplexed UDP socket")?;
        if let Some(pinholes) = cone_pinholes {
            mux_raw = mux_raw.with_cone_pinholes(pinholes);
        }
        let mux = Arc::new(mux_raw);

        let endpoint = quinn::Endpoint::new_with_abstract_socket(
            quinn::EndpointConfig::default(),
            Some(server_config),
            mux,
            Arc::new(quinn::TokioRuntime),
        )
        .context("initialize Quinn endpoint on multiplexed UDP socket")?;

        let (event_tx, event_rx) = mpsc::unbounded_channel();

        let inner = Arc::new(P2pInner {
            socket,
            local_addr,
            endpoint,
            identity,
            stun_server: RwLock::new(stun_server),
            stun_alt_server: RwLock::new(stun_alt_server),
            enable_public_stun: AtomicBool::new(enable_public_stun),
            last_nat_type: RwLock::new(NatType::Unknown),
            stun_waiters: Arc::new(Mutex::new(HashMap::new())),
            rfc5389_waiters: Arc::new(Mutex::new(HashMap::new())),
            punch_sessions: Arc::new(Mutex::new(HashMap::new())),
            simulate_nat_block,
            downloads_dir,
            event_tx,
            incoming_decisions: Mutex::new(HashMap::new()),
            transfer_cancels: Mutex::new(HashMap::new()),
            cancelled_transfers: Mutex::new(HashSet::new()),
            peer_links: std::sync::Mutex::new(HashMap::new()),
            expected_sessions: Mutex::new(HashMap::new()),
            responder_punch_cancels: Mutex::new(HashMap::new()),
            next_punch_gen: AtomicU64::new(1),
        });

        let engine = Self { inner };
        engine.spawn_control_dispatcher(ctrl_rx);
        engine.spawn_quic_acceptor();

        Ok((engine, event_rx))
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.inner.local_addr
    }

    pub fn cert_sha256(&self) -> &str {
        &self.inner.identity.cert_sha256
    }

    pub async fn set_stun_servers(
        &self,
        primary: Option<SocketAddr>,
        alt: Option<SocketAddr>,
    ) {
        *self.inner.stun_server.write().await = primary;
        *self.inner.stun_alt_server.write().await = alt;
    }

    pub async fn set_stun_server(&self, stun_server: Option<SocketAddr>) {
        *self.inner.stun_server.write().await = stun_server;
    }

    pub fn set_public_stun_enabled(&self, enabled: bool) {
        self.inner
            .enable_public_stun
            .store(enabled, Ordering::Relaxed);
    }

    pub async fn last_nat_type(&self) -> NatType {
        *self.inner.last_nat_type.read().await
    }

    /// Enable or disable simulated Symmetric NAT / firewall UDP block (for testing fallback).
    pub fn set_simulate_nat_block(&self, blocked: bool) {
        self.inner
            .simulate_nat_block
            .store(blocked, Ordering::Relaxed);
        if blocked {
            self.close_all_peer_links_with_reason("已模拟网络阻断");
        }
    }

    pub fn is_simulate_nat_block(&self) -> bool {
        self.inner.simulate_nat_block.load(Ordering::Relaxed)
    }

    /// Returns `true` if a live persistent direct QUIC connection is currently cached for `peer_user_id`.
    pub fn has_live_peer_link(&self, peer_user_id: &str) -> bool {
        if self.is_simulate_nat_block() {
            return false;
        }
        let guard = self.inner.peer_links.lock().unwrap();
        guard
            .get(peer_user_id)
            .is_some_and(|link| link.conn.close_reason().is_none())
    }

    /// Close and evict the cached persistent direct QUIC link for `peer_user_id`.
    pub fn close_peer_link(&self, peer_user_id: &str) {
        let removed = self.inner.peer_links.lock().unwrap().remove(peer_user_id);
        if let Some(link) = removed {
            link.conn.close(0u32.into(), b"peer-offline");
            let _ = self.inner.event_tx.send(P2pEvent::DirectLinkClosed {
                peer_user_id: peer_user_id.to_string(),
                reason: "连接已关闭".to_string(),
            });
        }
    }

    /// Close and evict all cached persistent direct QUIC links.
    pub fn close_all_peer_links(&self) {
        self.close_all_peer_links_with_reason("连接已重置");
    }

    fn close_all_peer_links_with_reason(&self, reason: &str) {
        let drained: Vec<(String, PeerDirectLink)> =
            self.inner.peer_links.lock().unwrap().drain().collect();
        for (peer_user_id, link) in drained {
            link.conn.close(0u32.into(), b"reset");
            let _ = self.inner.event_tx.send(P2pEvent::DirectLinkClosed {
                peer_user_id,
                reason: reason.to_string(),
            });
        }
    }

    /// Verify that the cached direct QUIC link for `peer_user_id` is still alive with a lightweight
    /// `Probe` -> `ProbeOk` stream round-trip. Evicts the link if broken or timed out.
    pub async fn verify_peer_link(
        &self,
        peer_user_id: &str,
        timeout: Duration,
    ) -> Option<(SocketAddr, u32, PunchStrategy)> {
        if self.is_simulate_nat_block() {
            return None;
        }
        let link = {
            let guard = self.inner.peer_links.lock().unwrap();
            let entry = guard.get(peer_user_id)?;
            if entry.conn.close_reason().is_some() {
                drop(guard);
                unregister_peer_link_if_same(
                    &self.inner,
                    peer_user_id,
                    0,
                    "连接已断开".to_string(),
                    true,
                );
                return None;
            }
            entry.clone()
        };

        let stable_id = link.conn.stable_id();
        let started = Instant::now();
        let probe_res: Result<DirectStreamReply> = tokio::time::timeout(timeout, async {
            let (mut send, mut recv) = link.conn.open_bi().await?;
            write_json_frame(
                &mut send,
                &DirectStreamHeader::Probe {
                    session_id: uuid::Uuid::new_v4().to_string(),
                },
            )
            .await?;
            send.finish().ok();
            read_json_frame(&mut recv).await
        })
        .await
        .map_err(|_| anyhow!("probe timeout"))
        .and_then(|r| r);

        match probe_res {
            Ok(DirectStreamReply::ProbeOk) => {
                let rtt_ms = started.elapsed().as_millis().min(u32::MAX as u128).max(1) as u32;
                let mut guard = self.inner.peer_links.lock().unwrap();
                if let Some(entry) = guard.get_mut(peer_user_id) {
                    if entry.conn.stable_id() == stable_id {
                        entry.rtt_ms = rtt_ms;
                    }
                }
                tracing::debug!(
                    "复用持久直连校验通过: peer={}, remote={}, rtt={}ms",
                    peer_user_id,
                    link.peer_addr,
                    rtt_ms
                );
                Some((link.peer_addr, rtt_ms, link.strategy))
            }
            Ok(other) => {
                tracing::warn!(
                    "复用持久直连校验响应异常，已淘汰旧连接: peer={}, remote={}, reply={:?}",
                    peer_user_id,
                    link.peer_addr,
                    other
                );
                link.conn.close(0u32.into(), b"probe-failed");
                unregister_peer_link_if_same(
                    &self.inner,
                    peer_user_id,
                    stable_id,
                    "直连探测无响应".to_string(),
                    false,
                );
                None
            }
            Err(e) => {
                tracing::warn!(
                    "复用持久直连校验失败，已淘汰旧连接: peer={}, remote={}, err={:#}",
                    peer_user_id,
                    link.peer_addr,
                    e
                );
                link.conn.close(0u32.into(), b"probe-failed");
                unregister_peer_link_if_same(
                    &self.inner,
                    peer_user_id,
                    stable_id,
                    "直连探测无响应".to_string(),
                    false,
                );
                None
            }
        }
    }

    /// Discover our STUN reflexive public address, NAT type, and local LAN/loopback candidates.
    pub async fn discover_candidates_and_nat(&self) -> DiscoveryResult {
        let stun_server = *self.inner.stun_server.read().await;
        let stun_alt_server = *self.inner.stun_alt_server.read().await;
        let enable_public = self.inner.enable_public_stun.load(Ordering::Relaxed);

        let res = gather_candidates_and_nat(
            &self.inner.socket,
            stun_server,
            stun_alt_server,
            enable_public,
            &self.inner.stun_waiters,
            &self.inner.rfc5389_waiters,
            Duration::from_millis(2_000),
        )
        .await;

        if res.nat_type != NatType::Unknown {
            *self.inner.last_nat_type.write().await = res.nat_type;
        }
        let nat_type = if res.nat_type != NatType::Unknown {
            res.nat_type
        } else {
            *self.inner.last_nat_type.read().await
        };

        let _ = self.inner.event_tx.send(P2pEvent::StunUpdated {
            reflexive_addr: res.reflexive_addr,
            local_addr: self.inner.local_addr,
            nat_type,
        });

        tracing::debug!(
            "STUN 候选地址探测完成: local={}, reflexive={:?}, nat_type={:?}, count={}, candidates={:?}",
            self.inner.local_addr,
            res.reflexive_addr,
            nat_type,
            res.candidates.len(),
            res.candidates
        );

        DiscoveryResult {
            candidates: res.candidates,
            reflexive_addr: res.reflexive_addr,
            nat_type,
        }
    }

    /// Convenience wrapper returning only candidate addresses (backwards-compatible).
    pub async fn discover_candidates(&self) -> Vec<CandidateAddr> {
        self.discover_candidates_and_nat().await.candidates
    }

    /// Run 3-phase progressive UDP hole punching toward `peer_candidates`.
    pub async fn punch_hole_progressive(
        &self,
        peer_user_id: String,
        params: PunchParams,
    ) -> Result<PunchSuccess, String> {
        self.punch_hole_progressive_with_control(peer_user_id, params, PunchControl::default())
            .await
    }

    async fn punch_hole_progressive_with_control(
        &self,
        peer_user_id: String,
        params: PunchParams,
        control: PunchControl,
    ) -> Result<PunchSuccess, String> {
        let session_log = params.session_id.clone();
        tracing::info!(
            "开始 P2P 打洞: peer={}, session={}, my_nat={:?}, peer_nat={:?}, initiator={}, candidates={:?}",
            peer_user_id,
            session_log,
            params.my_nat,
            params.peer_nat,
            params.is_initiator,
            params.peer_candidates
        );
        let event_tx = self.inner.event_tx.clone();
        let peer_log = peer_user_id.clone();
        let res = run_progressive_hole_punch_with_control(
            self.inner.socket.clone(),
            self.inner.punch_sessions.clone(),
            self.inner.simulate_nat_block.clone(),
            params,
            control,
            move |stage| {
                let _ = event_tx.send(P2pEvent::PunchProgress {
                    peer_user_id: peer_user_id.clone(),
                    stage,
                });
            },
        )
        .await;
        match &res {
            Ok(p) => tracing::info!(
                "P2P 打洞成功: peer={}, session={}, addr={}, strategy={:?}, rtt={}ms, ephemeral={}",
                peer_log,
                session_log,
                p.peer_addr,
                p.strategy,
                p.rtt_ms,
                p.winning_socket.is_some()
            ),
            Err(e) => tracing::warn!(
                "P2P 打洞失败: peer={}, session={}, reason={}",
                peer_log,
                session_log,
                e
            ),
        }
        res
    }

    /// Responder-side hole punching:
    /// Runs 3-phase hole punch; if Phase 2/3 succeeded on an ephemeral Birthday-Attack socket,
    /// binds a session-scoped QUIC Server `Endpoint` to THAT exact winning socket FIRST and
    /// then sends confirming `PunchPong` packets so the remote dialer's QUIC Initial lands
    /// cleanly on an already-listening endpoint!
    pub async fn respond_hole_punch(
        &self,
        session_id: &str,
        peer_user_id: String,
        my_nat: NatType,
        peer_nat: NatType,
        peer_candidates: Vec<CandidateAddr>,
        timeout: Duration,
    ) -> Result<PunchSuccess, String> {
        let params = PunchParams::standard(
            session_id.to_string(),
            my_nat,
            peer_nat,
            peer_candidates,
            false,
            timeout,
        );
        self.respond_hole_punch_with_params(peer_user_id, params)
            .await
    }

    pub async fn respond_hole_punch_with_params(
        &self,
        peer_user_id: String,
        params: PunchParams,
    ) -> Result<PunchSuccess, String> {
        let session_id = params.session_id.clone();
        let sid_bytes = session_id_to_bytes(&session_id);

        let punch_gen = self.inner.next_punch_gen.fetch_add(1, Ordering::Relaxed);
        let cancel_rx = if !peer_user_id.is_empty() {
            let (tx, rx) = oneshot::channel();
            let prev = self
                .inner
                .responder_punch_cancels
                .lock()
                .await
                .insert(peer_user_id.clone(), (punch_gen, tx));
            if let Some((_, old_tx)) = prev {
                let _ = old_tx.send(());
            }
            Some(rx)
        } else {
            None
        };

        let (quic_connected_tx, quic_connected_rx) = oneshot::channel();
        {
            self.inner.expected_sessions.lock().await.insert(
                session_id.clone(),
                ExpectedPeerSession {
                    peer_user_id: peer_user_id.clone(),
                    strategy: None,
                    rtt_ms: None,
                    quic_connected_tx: Some(quic_connected_tx),
                },
            );
        }
        {
            let inner_cleanup = self.inner.clone();
            let sid_cleanup = session_id.clone();
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_secs(60)).await;
                inner_cleanup.expected_sessions.lock().await.remove(&sid_cleanup);
            });
        }

        let control = PunchControl {
            external_quic_connected: Some(quic_connected_rx),
            cancel_rx,
        };
        let punch_res = self
            .punch_hole_progressive_with_control(peer_user_id.clone(), params, control)
            .await;

        if !peer_user_id.is_empty() {
            let mut cancels = self.inner.responder_punch_cancels.lock().await;
            if cancels
                .get(&peer_user_id)
                .is_some_and(|(g, _)| *g == punch_gen)
            {
                cancels.remove(&peer_user_id);
            }
        }

        let punched = punch_res?;

        let already_quic_connected = {
            let mut sessions = self.inner.expected_sessions.lock().await;
            if let Some(expected) = sessions.get_mut(&session_id) {
                expected.strategy = Some(punched.strategy);
                expected.rtt_ms = Some(punched.rtt_ms);
                expected.quic_connected_tx.is_none()
            } else {
                false
            }
        };

        // If QUIC already arrived on the main socket while punching, update the cached link metadata
        // with the winning strategy/RTT from this punch run.
        if already_quic_connected && !peer_user_id.is_empty() {
            let mut links = self.inner.peer_links.lock().unwrap();
            if let Some(entry) = links.get_mut(&peer_user_id) {
                if entry.conn.close_reason().is_none() {
                    entry.strategy = punched.strategy;
                    entry.rtt_ms = punched.rtt_ms;
                }
            }
        }

        if let Some(win_sock) = punched.winning_socket.clone() {
            // Attach a session QUIC acceptor BEFORE notifying peer with PunchPong!
            let (ep, ctrl_handle) = self
                .create_ephemeral_quic_endpoint(win_sock.clone())
                .map_err(|e| format!("在命中端口上初始化 QUIC 服务端失败: {e}"))?;
            let ep_guard = Arc::new(EphemeralEndpointGuard {
                endpoint: ep,
                ctrl_handle,
            });

            // Send staggered PunchPongs from the winning socket so the dialer starts QUIC
            // reliably even under packet loss; aborted once `ep.accept()` returns a connection.
            let peer_addr = punched.peer_addr;
            let pong_task = tokio::spawn(async move {
                let delays = [0u64, 35, 35, 40, 50, 60, 80, 120];
                for delay_ms in delays {
                    if delay_ms > 0 {
                        tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                    }
                    let pong = UdpControlPacket::PunchPong {
                        session_id: sid_bytes,
                        nonce: rand::random(),
                        observed_addr: peer_addr,
                    }
                    .encode();
                    let _ = win_sock.send_to(&pong, peer_addr).await;
                }
            });

            let inner = self.inner.clone();
            let sid_log = session_id.clone();
            let peer_log = peer_user_id.clone();
            tokio::spawn(async move {
                let accept_res =
                    tokio::time::timeout(Duration::from_secs(15), ep_guard.endpoint.accept()).await;
                pong_task.abort();
                match accept_res {
                    Ok(Some(incoming)) => match incoming.await {
                        Ok(conn) => {
                            tracing::info!(
                                "临时撞洞端口已接受 QUIC 入站连接: peer={}, session={}, remote={}",
                                peer_log,
                                sid_log,
                                conn.remote_address()
                            );
                            run_connection_loop(inner, conn, None, Some(ep_guard)).await;
                            return;
                        }
                        Err(e) => {
                            tracing::warn!(
                                "临时撞洞端口接受 QUIC 握手失败: peer={}, session={}, err={}",
                                peer_log,
                                sid_log,
                                e
                            );
                        }
                    },
                    Ok(None) => {
                        tracing::warn!(
                            "临时撞洞端口 acceptor 已关闭: peer={}, session={}",
                            peer_log,
                            sid_log
                        );
                    }
                    Err(_) => {
                        tracing::warn!(
                            "临时撞洞端口等待 QUIC 入站连接超时 (15s): peer={}, session={}",
                            peer_log,
                            sid_log
                        );
                    }
                }
                // Drop `ep_guard` when accept timed out or failed so socket & task clean up.
                drop(ep_guard);
            });
        } else if !already_quic_connected {
            // Main socket won and QUIC hasn't arrived yet; send 3 staggered confirming PunchPongs.
            let main_sock = self.inner.socket.clone();
            let peer_addr = punched.peer_addr;
            tokio::spawn(async move {
                for delay_ms in [0u64, 35, 80] {
                    if delay_ms > 0 {
                        tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                    }
                    let pong = UdpControlPacket::PunchPong {
                        session_id: sid_bytes,
                        nonce: rand::random(),
                        observed_addr: peer_addr,
                    }
                    .encode();
                    let _ = main_sock.send_to(&pong, peer_addr).await;
                }
            });
        }

        Ok(punched)
    }

    /// Backwards-compatible simple hole punch helper (used in unit tests).
    pub async fn punch_hole(
        &self,
        session_id: &str,
        peer_candidates: &[CandidateAddr],
        timeout: Duration,
    ) -> Result<PunchSuccess, String> {
        let my_nat = self.last_nat_type().await;
        self.respond_hole_punch(
            session_id,
            String::new(),
            my_nat,
            NatType::Unknown,
            peer_candidates.to_vec(),
            timeout,
        )
        .await
    }

    /// Establish a direct, TLS-pinned QUIC connection to a hole-punched peer address
    /// using either the main endpoint or a winning ephemeral Birthday-Attack socket.
    async fn connect_direct_quic_on(
        &self,
        punched: &PunchSuccess,
        peer_cert_sha256: &str,
        timeout: Duration,
    ) -> Result<(quinn::Connection, Option<(quinn::Endpoint, tokio::task::JoinHandle<()>)>)> {
        if self.is_simulate_nat_block() {
            return Err(anyhow!("本地已启用模拟无法直连（对称型 NAT 阻断）"));
        }
        let client_cfg = build_pinned_client_config(peer_cert_sha256)?;

        if let Some(win_sock) = punched.winning_socket.clone() {
            let (ep, ctrl_handle) = self.create_ephemeral_quic_endpoint(win_sock)?;
            let connecting = ep
                .connect_with(client_cfg, punched.peer_addr, P2P_SERVER_NAME)
                .context("initiate ephemeral QUIC connection")?;
            let conn = match tokio::time::timeout(timeout, connecting).await {
                Ok(Ok(c)) => {
                    tracing::info!(
                        "P2P QUIC 握手成功: remote={}, ephemeral=true",
                        punched.peer_addr
                    );
                    c
                }
                Ok(Err(e)) => {
                    ctrl_handle.abort();
                    tracing::warn!(
                        "P2P QUIC 握手失败: remote={}, ephemeral=true, err={:#}",
                        punched.peer_addr,
                        e
                    );
                    return Err(anyhow!("P2P QUIC 握手失败: {e}"));
                }
                Err(_) => {
                    ctrl_handle.abort();
                    tracing::warn!(
                        "P2P QUIC 握手失败: remote={}, ephemeral=true, err=timeout ({:?})",
                        punched.peer_addr,
                        timeout
                    );
                    return Err(anyhow!("P2P QUIC 握手超时，无法直连"));
                }
            };
            Ok((conn, Some((ep, ctrl_handle))))
        } else {
            let connecting = self
                .inner
                .endpoint
                .connect_with(client_cfg, punched.peer_addr, P2P_SERVER_NAME)
                .context("initiate QUIC connection")?;
            let conn = match tokio::time::timeout(timeout, connecting).await {
                Ok(Ok(c)) => {
                    tracing::info!(
                        "P2P QUIC 握手成功: remote={}, ephemeral=false",
                        punched.peer_addr
                    );
                    c
                }
                Ok(Err(e)) => {
                    tracing::warn!(
                        "P2P QUIC 握手失败: remote={}, ephemeral=false, err={:#}",
                        punched.peer_addr,
                        e
                    );
                    return Err(anyhow!("P2P QUIC 握手失败: {e}"));
                }
                Err(_) => {
                    tracing::warn!(
                        "P2P QUIC 握手失败: remote={}, ephemeral=false, err=timeout ({:?})",
                        punched.peer_addr,
                        timeout
                    );
                    return Err(anyhow!("P2P QUIC 握手超时，无法直连"));
                }
            };
            Ok((conn, None))
        }
    }

    fn create_ephemeral_quic_endpoint(
        &self,
        socket: Arc<UdpSocket>,
    ) -> Result<(quinn::Endpoint, tokio::task::JoinHandle<()>)> {
        let server_config = self.inner.identity.build_quinn_server_config()?;
        let (ctrl_tx, mut ctrl_rx) = mpsc::unbounded_channel::<(SocketAddr, Vec<u8>)>();
        let mux = Arc::new(
            MuxUdpSocket::new(
                socket.clone(),
                ctrl_tx,
                self.inner.simulate_nat_block.clone(),
            )
            .context("configure ephemeral multiplexed UDP socket")?,
        );
        let ep = quinn::Endpoint::new_with_abstract_socket(
            quinn::EndpointConfig::default(),
            Some(server_config),
            mux,
            Arc::new(quinn::TokioRuntime),
        )
        .context("bind ephemeral Quinn endpoint to winning UDP socket")?;

        // Keep replying PunchPong on this socket during the brief QUIC handshake transition.
        let sim_block = self.inner.simulate_nat_block.clone();
        let ctrl_handle = tokio::spawn(async move {
            while let Some((src, data)) = ctrl_rx.recv().await {
                if sim_block.load(Ordering::Relaxed) {
                    continue;
                }
                if let Ok(UdpControlPacket::PunchPing { session_id, nonce }) =
                    UdpControlPacket::decode(&data)
                {
                    let pong = UdpControlPacket::PunchPong {
                        session_id,
                        nonce,
                        observed_addr: src,
                    }
                    .encode();
                    let _ = socket.send_to(&pong, src).await;
                }
            }
        });

        Ok((ep, ctrl_handle))
    }

    /// Run a full direct connectivity probe (3-phase hole punch + QUIC TLS handshake + Probe round-trip).
    #[allow(clippy::too_many_arguments)]
    pub async fn probe_direct_connectivity(
        &self,
        session_id: String,
        peer_user_id: String,
        my_nat: NatType,
        peer_nat: NatType,
        peer_candidates: Vec<CandidateAddr>,
        peer_cert_sha256: String,
        timeout: Duration,
    ) -> Result<PunchSuccess, String> {
        let params = PunchParams::standard(
            session_id.clone(),
            my_nat,
            peer_nat,
            peer_candidates,
            true,
            timeout,
        );
        self.probe_direct_connectivity_with_params(
            peer_user_id,
            params,
            peer_cert_sha256,
        )
        .await
    }

    pub async fn probe_direct_connectivity_with_params(
        &self,
        peer_user_id: String,
        params: PunchParams,
        peer_cert_sha256: String,
    ) -> Result<PunchSuccess, String> {
        let session_id = params.session_id.clone();
        let punched = self
            .punch_hole_progressive(peer_user_id.clone(), params)
            .await?;

        let (conn, ephemeral_guard) = self
            .connect_direct_quic_on(&punched, &peer_cert_sha256, Duration::from_secs(8))
            .await
            .map_err(|e| format!("UDP 打洞后 QUIC 直连验证失败: {e}"))?;

        let (mut send, mut recv) = conn
            .open_bi()
            .await
            .map_err(|e| format!("打开 QUIC 探测流失败: {e}"))?;
        write_json_frame(
            &mut send,
            &DirectStreamHeader::Probe {
                session_id: session_id.clone(),
            },
        )
        .await
        .map_err(|e| format!("发送直连探测帧失败: {e}"))?;
        send.finish().ok();

        let reply: DirectStreamReply = match tokio::time::timeout(
            Duration::from_secs(4),
            read_json_frame(&mut recv),
        )
        .await
        {
            Ok(Ok(r)) => r,
            Ok(Err(e)) => {
                conn.close(0u32.into(), b"probe-err");
                if let Some((ep, ctrl)) = ephemeral_guard {
                    ep.close(0u32.into(), b"probe-err");
                    ctrl.abort();
                }
                return Err(format!("解析直连探测响应失败: {e}"));
            }
            Err(_) => {
                conn.close(0u32.into(), b"probe-timeout");
                if let Some((ep, ctrl)) = ephemeral_guard {
                    ep.close(0u32.into(), b"probe-timeout");
                    ctrl.abort();
                }
                return Err("等待对方直连探测确认超时".to_string());
            }
        };

        match reply {
            DirectStreamReply::ProbeOk => {
                // Keep the verified QUIC connection alive in `peer_links` and accept reverse streams!
                let ep_guard = ephemeral_guard.map(|(endpoint, ctrl_handle)| {
                    Arc::new(EphemeralEndpointGuard {
                        endpoint,
                        ctrl_handle,
                    })
                });
                let inner_loop = self.inner.clone();
                let conn_loop = conn.clone();
                let peer_uid_loop = peer_user_id.clone();
                let strategy = punched.strategy;
                let rtt_ms = punched.rtt_ms;
                register_peer_link(
                    &self.inner,
                    peer_user_id.clone(),
                    PeerDirectLink {
                        conn,
                        peer_addr: punched.peer_addr,
                        rtt_ms,
                        strategy,
                        _ephemeral_guard: ep_guard.clone(),
                    },
                );
                tokio::spawn(async move {
                    run_connection_loop(
                        inner_loop,
                        conn_loop,
                        Some((peer_uid_loop, strategy, rtt_ms)),
                        ep_guard,
                    )
                    .await;
                });

                let _ = self.inner.event_tx.send(P2pEvent::DirectLinkEstablished {
                    session_id,
                    peer_user_id,
                    peer_addr: punched.peer_addr,
                    rtt_ms: punched.rtt_ms,
                    strategy: punched.strategy,
                });
                Ok(punched)
            }
            _ => {
                conn.close(0u32.into(), b"probe-bad-reply");
                if let Some((ep, ctrl)) = ephemeral_guard {
                    ep.close(0u32.into(), b"probe-bad-reply");
                    ctrl.abort();
                }
                Err("对方未确认直连探测".to_string())
            }
        }
    }

    /// Reuse an already-established persistent direct QUIC link to send a file without
    /// re-running STUN, signaling, or NAT hole punching.
    ///
    /// Returns `Err(ExistingLinkUnavailable::NoLiveLink)` (without emitting `TransferFailed`)
    /// if no live link exists or the quick pre-flight probe fails, so callers can seamlessly
    /// fall back to full hole punching using the same `transfer_id`.
    #[allow(clippy::too_many_arguments)]
    pub async fn send_file_on_existing_link(
        &self,
        transfer_id: String,
        from_user_id: String,
        peer_user_id: String,
        file_path: PathBuf,
        file_name: String,
        file_size: u64,
        file_sha256: String,
        verify_timeout: Duration,
    ) -> std::result::Result<(), ExistingLinkUnavailable> {
        let mut cancel_rx = self.register_transfer_cancel(&transfer_id).await;
        if *cancel_rx.borrow() {
            self.clear_transfer_cancel(&transfer_id).await;
            let _ = self.inner.event_tx.send(P2pEvent::TransferCancelled {
                transfer_id,
                peer_user_id,
                reason: "已取消发送".to_string(),
            });
            return Err(ExistingLinkUnavailable::Cancelled);
        }

        let verified = tokio::select! {
            biased;
            _ = wait_cancelled(&mut cancel_rx) => {
                self.clear_transfer_cancel(&transfer_id).await;
                let _ = self.inner.event_tx.send(P2pEvent::TransferCancelled {
                    transfer_id,
                    peer_user_id,
                    reason: "已取消发送".to_string(),
                });
                return Err(ExistingLinkUnavailable::Cancelled);
            }
            res = self.verify_peer_link(&peer_user_id, verify_timeout) => res,
        };

        let Some((peer_addr, rtt_ms, strategy)) = verified else {
            return Err(ExistingLinkUnavailable::NoLiveLink);
        };

        let conn = {
            let guard = self.inner.peer_links.lock().unwrap();
            match guard.get(&peer_user_id) {
                Some(link) if link.conn.close_reason().is_none() => link.conn.clone(),
                _ => return Err(ExistingLinkUnavailable::NoLiveLink),
            }
        };

        let session_id = uuid::Uuid::new_v4().to_string();
        let _ = self.inner.event_tx.send(P2pEvent::DirectLinkEstablished {
            session_id: session_id.clone(),
            peer_user_id: peer_user_id.clone(),
            peer_addr,
            rtt_ms,
            strategy,
        });

        self.transfer_file_over_connection(
            conn,
            session_id,
            transfer_id,
            from_user_id,
            peer_user_id,
            file_path,
            file_name,
            file_size,
            file_sha256,
            cancel_rx,
        )
        .await;
        Ok(())
    }

    /// Execute the sender side of a P2P direct file transfer:
    /// 1. 3-phase progressive UDP hole punch (Direct -> Port Prediction -> Birthday Attack)
    /// 2. Verified pinned-cert QUIC direct handshake (reusing winning socket!)
    /// 3. Offer file metadata over QUIC stream -> wait for receiver Accept/Reject
    /// 4. Stream file directly P2P (zero bytes through server!) -> verify receiver SHA-256 ack
    #[allow(clippy::too_many_arguments)]
    pub async fn send_file_direct(
        &self,
        session_id: String,
        transfer_id: String,
        from_user_id: String,
        peer_user_id: String,
        my_nat: NatType,
        peer_nat: NatType,
        peer_candidates: Vec<CandidateAddr>,
        peer_cert_sha256: String,
        file_path: PathBuf,
        file_name: String,
        file_size: u64,
        file_sha256: String,
        punch_timeout: Duration,
    ) {
        let params = PunchParams::standard(
            session_id,
            my_nat,
            peer_nat,
            peer_candidates,
            true,
            punch_timeout,
        );
        self.send_file_direct_with_params(
            transfer_id,
            from_user_id,
            peer_user_id,
            params,
            peer_cert_sha256,
            file_path,
            file_name,
            file_size,
            file_sha256,
        )
        .await;
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn send_file_direct_with_params(
        &self,
        transfer_id: String,
        from_user_id: String,
        peer_user_id: String,
        params: PunchParams,
        peer_cert_sha256: String,
        file_path: PathBuf,
        file_name: String,
        file_size: u64,
        file_sha256: String,
    ) {
        self.send_file_direct_with_ready(
            transfer_id,
            from_user_id,
            peer_user_id,
            params,
            peer_cert_sha256,
            file_path,
            file_name,
            file_size,
            file_sha256,
            None,
        )
        .await;
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn send_file_direct_with_ready(
        &self,
        transfer_id: String,
        from_user_id: String,
        peer_user_id: String,
        params: PunchParams,
        peer_cert_sha256: String,
        file_path: PathBuf,
        file_name: String,
        file_size: u64,
        file_sha256: String,
        on_link_ready: Option<oneshot::Sender<()>>,
    ) {
        let mut cancel_rx = self.register_transfer_cancel(&transfer_id).await;
        if *cancel_rx.borrow() {
            drop(on_link_ready);
            self.clear_transfer_cancel(&transfer_id).await;
            let _ = self.inner.event_tx.send(P2pEvent::TransferCancelled {
                transfer_id,
                peer_user_id,
                reason: "已取消发送".to_string(),
            });
            return;
        }

        let session_id = params.session_id.clone();
        let punched = tokio::select! {
            biased;
            _ = wait_cancelled(&mut cancel_rx) => {
                drop(on_link_ready);
                self.clear_transfer_cancel(&transfer_id).await;
                let _ = self.inner.event_tx.send(P2pEvent::TransferCancelled {
                    transfer_id,
                    peer_user_id,
                    reason: "已取消发送".to_string(),
                });
                return;
            }
            res = self.punch_hole_progressive(peer_user_id.clone(), params) => match res {
                Ok(p) => p,
                Err(reason) => {
                    drop(on_link_ready);
                    self.clear_transfer_cancel(&transfer_id).await;
                    let _ = self.inner.event_tx.send(P2pEvent::TransferFailed {
                        transfer_id,
                        peer_user_id,
                        reason,
                    });
                    return;
                }
            }
        };

        let (conn, ephemeral_guard) = tokio::select! {
            biased;
            _ = wait_cancelled(&mut cancel_rx) => {
                drop(on_link_ready);
                self.clear_transfer_cancel(&transfer_id).await;
                let _ = self.inner.event_tx.send(P2pEvent::TransferCancelled {
                    transfer_id,
                    peer_user_id,
                    reason: "已取消发送".to_string(),
                });
                return;
            }
            res = self.connect_direct_quic_on(&punched, &peer_cert_sha256, Duration::from_secs(8)) => match res {
                Ok(c) => c,
                Err(e) => {
                    drop(on_link_ready);
                    self.clear_transfer_cancel(&transfer_id).await;
                    let _ = self.inner.event_tx.send(P2pEvent::TransferFailed {
                        transfer_id,
                        peer_user_id,
                        reason: format!("P2P 直连握手失败（无法直接传输文件）: {e}"),
                    });
                    return;
                }
            }
        };

        // Register persistent connection immediately (even before checking cancel) and start
        // accepting reverse-direction streams from the peer.
        let ep_guard = ephemeral_guard.map(|(endpoint, ctrl_handle)| {
            Arc::new(EphemeralEndpointGuard {
                endpoint,
                ctrl_handle,
            })
        });
        let inner_loop = self.inner.clone();
        let conn_loop = conn.clone();
        let peer_uid_loop = peer_user_id.clone();
        let strategy = punched.strategy;
        let rtt_ms = punched.rtt_ms;
        // Register synchronously before releasing `on_link_ready` so waiters immediately see `has_live_peer_link == true`.
        register_peer_link(
            &self.inner,
            peer_user_id.clone(),
            PeerDirectLink {
                conn: conn.clone(),
                peer_addr: punched.peer_addr,
                rtt_ms,
                strategy,
                _ephemeral_guard: ep_guard.clone(),
            },
        );
        tokio::spawn(async move {
            run_connection_loop(
                inner_loop,
                conn_loop,
                Some((peer_uid_loop, strategy, rtt_ms)),
                ep_guard,
            )
            .await;
        });

        if let Some(tx) = on_link_ready {
            let _ = tx.send(());
        }

        if *cancel_rx.borrow() {
            self.clear_transfer_cancel(&transfer_id).await;
            let _ = self.inner.event_tx.send(P2pEvent::TransferCancelled {
                transfer_id,
                peer_user_id,
                reason: "已取消发送".to_string(),
            });
            return;
        }

        let _ = self.inner.event_tx.send(P2pEvent::DirectLinkEstablished {
            session_id: session_id.clone(),
            peer_user_id: peer_user_id.clone(),
            peer_addr: punched.peer_addr,
            rtt_ms: punched.rtt_ms,
            strategy: punched.strategy,
        });

        self.transfer_file_over_connection(
            conn,
            session_id,
            transfer_id,
            from_user_id,
            peer_user_id,
            file_path,
            file_name,
            file_size,
            file_sha256,
            cancel_rx,
        )
        .await;
    }

    #[allow(clippy::too_many_arguments)]
    async fn transfer_file_over_connection(
        &self,
        conn: quinn::Connection,
        session_id: String,
        transfer_id: String,
        from_user_id: String,
        peer_user_id: String,
        file_path: PathBuf,
        file_name: String,
        file_size: u64,
        file_sha256: String,
        mut cancel_rx: watch::Receiver<bool>,
    ) {
        let cancel_code = quinn::VarInt::from_u32(QUIC_CANCEL_CODE);
        tracing::info!(
            "开始发送直连文件: transfer_id={}, peer={}, file={}, size={}, remote={}",
            transfer_id,
            peer_user_id,
            file_name,
            file_size,
            conn.remote_address()
        );
        let evict_if_dead = |inner: &Arc<P2pInner>, peer_uid: &str, c: &quinn::Connection, why: &str| {
            if c.close_reason().is_some() {
                unregister_peer_link_if_same(inner, peer_uid, c.stable_id(), why.to_string(), false);
            }
        };

        let (mut send, mut recv) = match conn.open_bi().await {
            Ok(s) => s,
            Err(e) => {
                tracing::warn!(
                    "P2P 创建 QUIC 文件流失败 (transfer_id={}, peer={}, close_reason={:?}): {e:#}",
                    transfer_id,
                    peer_user_id,
                    conn.close_reason()
                );
                self.clear_transfer_cancel(&transfer_id).await;
                evict_if_dead(&self.inner, &peer_user_id, &conn, "连接已断开");
                let _ = self.inner.event_tx.send(P2pEvent::TransferFailed {
                    transfer_id,
                    peer_user_id,
                    reason: format!("创建 QUIC 文件流失败: {e}"),
                });
                return;
            }
        };

        let send_trailer = file_sha256.is_empty();
        let header = DirectStreamHeader::FileOffer {
            session_id,
            transfer_id: transfer_id.clone(),
            from_user_id,
            file_name,
            file_size,
            file_sha256,
        };
        let offer_res = tokio::select! {
            biased;
            _ = wait_cancelled(&mut cancel_rx) => {
                let _ = send.reset(cancel_code);
                let _ = recv.stop(cancel_code);
                self.clear_transfer_cancel(&transfer_id).await;
                let _ = self.inner.event_tx.send(P2pEvent::TransferCancelled {
                    transfer_id,
                    peer_user_id,
                    reason: "已取消发送".to_string(),
                });
                return;
            }
            res = write_json_frame(&mut send, &header) => res,
        };
        if let Err(e) = offer_res {
            tracing::warn!(
                "P2P 发送文件元数据失败 (transfer_id={}, peer={}, close_reason={:?}): {e:#}",
                transfer_id,
                peer_user_id,
                conn.close_reason()
            );
            self.clear_transfer_cancel(&transfer_id).await;
            evict_if_dead(&self.inner, &peer_user_id, &conn, "连接已断开");
            let _ = self.inner.event_tx.send(P2pEvent::TransferFailed {
                transfer_id,
                peer_user_id,
                reason: format!("发送文件元数据失败: {e}"),
            });
            return;
        }

        // Wait up to 5 minutes for the receiver to click "接收文件" or "拒绝" (or sender cancels).
        let reply: DirectStreamReply = tokio::select! {
            biased;
            _ = wait_cancelled(&mut cancel_rx) => {
                let _ = send.reset(cancel_code);
                let _ = recv.stop(cancel_code);
                self.clear_transfer_cancel(&transfer_id).await;
                let _ = self.inner.event_tx.send(P2pEvent::TransferCancelled {
                    transfer_id,
                    peer_user_id,
                    reason: "已取消发送".to_string(),
                });
                return;
            }
            res = tokio::time::timeout(
                Duration::from_secs(300),
                read_json_frame::<DirectStreamReply>(&mut recv),
            ) => match res {
                Ok(Ok(r)) => r,
                Ok(Err(e)) if is_peer_cancel_error(&e) => {
                    self.clear_transfer_cancel(&transfer_id).await;
                    let _ = self.inner.event_tx.send(P2pEvent::TransferCancelled {
                        transfer_id,
                        peer_user_id,
                        reason: "对方已取消接收".to_string(),
                    });
                    return;
                }
                Ok(Err(e)) => {
                    tracing::warn!(
                        "P2P 等待对方确认时连接中断 (transfer_id={}, peer={}, close_reason={:?}): {e:#}",
                        transfer_id,
                        peer_user_id,
                        conn.close_reason()
                    );
                    self.clear_transfer_cancel(&transfer_id).await;
                    evict_if_dead(&self.inner, &peer_user_id, &conn, "连接已断开");
                    let _ = self.inner.event_tx.send(P2pEvent::TransferFailed {
                        transfer_id,
                        peer_user_id,
                        reason: format!("等待对方确认时连接中断: {e}"),
                    });
                    return;
                }
                Err(_) => {
                    tracing::warn!(
                        "P2P 等待对方确认超时 (transfer_id={}, peer={}, close_reason={:?})",
                        transfer_id,
                        peer_user_id,
                        conn.close_reason()
                    );
                    let _ = send.reset(cancel_code);
                    let _ = recv.stop(cancel_code);
                    self.clear_transfer_cancel(&transfer_id).await;
                    let _ = self.inner.event_tx.send(P2pEvent::TransferFailed {
                        transfer_id,
                        peer_user_id,
                        reason: "对方长时间未响应文件接收请求，传输已取消".to_string(),
                    });
                    return;
                }
            }
        };

        match reply {
            DirectStreamReply::Accepted => {
                let _ = self.inner.event_tx.send(P2pEvent::TransferAccepted {
                    transfer_id: transfer_id.clone(),
                    peer_user_id: peer_user_id.clone(),
                });
            }
            DirectStreamReply::Rejected { reason } => {
                self.clear_transfer_cancel(&transfer_id).await;
                let _ = self.inner.event_tx.send(P2pEvent::TransferRejected {
                    transfer_id,
                    peer_user_id,
                    reason,
                });
                return;
            }
            DirectStreamReply::ProbeOk => {
                tracing::warn!(
                    "P2P 协议响应不匹配 (transfer_id={}, peer={}, reply=ProbeOk)",
                    transfer_id,
                    peer_user_id
                );
                self.clear_transfer_cancel(&transfer_id).await;
                let _ = self.inner.event_tx.send(P2pEvent::TransferFailed {
                    transfer_id,
                    peer_user_id,
                    reason: "协议响应不匹配".to_string(),
                });
                return;
            }
        }

        let event_tx = self.inner.event_tx.clone();
        let tid_prog = transfer_id.clone();
        let pid_prog = peer_user_id.clone();
        if let Err(err) = stream_file_to_peer(
            &mut send,
            &file_path,
            file_size,
            send_trailer,
            &mut cancel_rx,
            |sent, speed_bps| {
                let _ = event_tx.send(P2pEvent::TransferProgress {
                    transfer_id: tid_prog.clone(),
                    peer_user_id: pid_prog.clone(),
                    transferred_bytes: sent,
                    total_bytes: file_size,
                    speed_bps,
                });
            },
        )
        .await
        {
            self.clear_transfer_cancel(&transfer_id).await;
            match err {
                StreamTransferError::LocalCancelled => {
                    let _ = recv.stop(cancel_code);
                    let _ = self.inner.event_tx.send(P2pEvent::TransferCancelled {
                        transfer_id,
                        peer_user_id,
                        reason: "已取消发送".to_string(),
                    });
                }
                StreamTransferError::PeerCancelled => {
                    let _ = self.inner.event_tx.send(P2pEvent::TransferCancelled {
                        transfer_id,
                        peer_user_id,
                        reason: "对方已取消接收".to_string(),
                    });
                }
                StreamTransferError::Failed(e) => {
                    tracing::warn!(
                        "P2P 文件发送中断 (transfer_id={}, peer={}, close_reason={:?}): {e:#}",
                        transfer_id,
                        peer_user_id,
                        conn.close_reason()
                    );
                    evict_if_dead(&self.inner, &peer_user_id, &conn, "连接已断开");
                    let _ = self.inner.event_tx.send(P2pEvent::TransferFailed {
                        transfer_id,
                        peer_user_id,
                        reason: format!("直连发送文件中断: {e}"),
                    });
                }
            }
            return;
        }

        // Wait for receiver's SHA-256 verification ack (still cancellable).
        tokio::select! {
            biased;
            _ = wait_cancelled(&mut cancel_rx) => {
                let _ = send.reset(cancel_code);
                let _ = recv.stop(cancel_code);
                let _ = self.inner.event_tx.send(P2pEvent::TransferCancelled {
                    transfer_id: transfer_id.clone(),
                    peer_user_id,
                    reason: "已取消发送".to_string(),
                });
            }
            ack_res = tokio::time::timeout(
                Duration::from_secs(120),
                read_json_frame::<TransferCompleteAck>(&mut recv),
            ) => {
                match ack_res {
                    Ok(Ok(ack)) if ack.verified => {
                        tracing::info!(
                            "直连文件发送完成: transfer_id={}, peer={}, size={}",
                            transfer_id,
                            peer_user_id,
                            file_size
                        );
                        let _ = self.inner.event_tx.send(P2pEvent::TransferCompleted {
                            transfer_id: transfer_id.clone(),
                            peer_user_id,
                            saved_path: None,
                        });
                    }
                    Ok(Ok(ack)) => {
                        tracing::warn!(
                            "P2P 对方文件校验失败 (transfer_id={}, peer={}): {}",
                            transfer_id,
                            peer_user_id,
                            ack.message
                        );
                        let _ = self.inner.event_tx.send(P2pEvent::TransferFailed {
                            transfer_id: transfer_id.clone(),
                            peer_user_id,
                            reason: format!("对方文件校验失败: {}", ack.message),
                        });
                    }
                    Ok(Err(e)) if is_peer_cancel_error(&e) => {
                        let _ = self.inner.event_tx.send(P2pEvent::TransferCancelled {
                            transfer_id: transfer_id.clone(),
                            peer_user_id,
                            reason: "对方已取消接收".to_string(),
                        });
                    }
                    Ok(Err(e)) => {
                        tracing::warn!(
                            "P2P 等待对方完成确认失败 (transfer_id={}, peer={}, close_reason={:?}): {e:#}",
                            transfer_id,
                            peer_user_id,
                            conn.close_reason()
                        );
                        evict_if_dead(&self.inner, &peer_user_id, &conn, "连接已断开");
                        let _ = self.inner.event_tx.send(P2pEvent::TransferFailed {
                            transfer_id: transfer_id.clone(),
                            peer_user_id,
                            reason: format!("等待对方完成确认失败: {e}"),
                        });
                    }
                    Err(_) => {
                        tracing::warn!(
                            "P2P 等待对方校验确认超时 (transfer_id={}, peer={})",
                            transfer_id,
                            peer_user_id
                        );
                        let _ = self.inner.event_tx.send(P2pEvent::TransferFailed {
                            transfer_id: transfer_id.clone(),
                            peer_user_id,
                            reason: "等待对方校验确认超时".to_string(),
                        });
                    }
                }
            }
        }

        self.clear_transfer_cancel(&transfer_id).await;
    }

    /// Resolve a receiver's Accept / Reject button click for an incoming direct file offer.
    pub async fn respond_incoming_file(&self, transfer_id: &str, accept: bool) -> bool {
        if let Some(tx) = self.inner.incoming_decisions.lock().await.remove(transfer_id) {
            tx.send(accept).is_ok()
        } else {
            false
        }
    }

    /// Register (or subscribe to an existing) cancellation watch channel for `transfer_id`.
    /// If `cancel_transfer` was already called before registration, returns a channel pre-set to `true`.
    pub async fn register_transfer_cancel(&self, transfer_id: &str) -> watch::Receiver<bool> {
        register_transfer_cancel_inner(&self.inner, transfer_id).await
    }

    /// Clean up cancellation tracking once a transfer finishes.
    pub async fn clear_transfer_cancel(&self, transfer_id: &str) {
        clear_transfer_cancel_inner(&self.inner, transfer_id).await;
    }

    /// Check whether `transfer_id` has already been cancelled.
    pub async fn is_transfer_cancelled(&self, transfer_id: &str) -> bool {
        if self.inner.cancelled_transfers.lock().await.contains(transfer_id) {
            return true;
        }
        self.inner
            .transfer_cancels
            .lock()
            .await
            .get(transfer_id)
            .is_some_and(|tx| *tx.borrow())
    }

    /// Cancel an active or pending file transfer on either the sender or receiver side.
    pub async fn cancel_transfer(&self, transfer_id: &str) -> bool {
        let mut notified = false;
        self.inner
            .cancelled_transfers
            .lock()
            .await
            .insert(transfer_id.to_string());
        if let Some(tx) = self.inner.transfer_cancels.lock().await.get(transfer_id) {
            let _ = tx.send(true);
            notified = true;
        }
        if let Some(dec_tx) = self.inner.incoming_decisions.lock().await.remove(transfer_id) {
            let _ = dec_tx.send(false);
            notified = true;
        }
        notified
    }

    fn spawn_control_dispatcher(&self, mut ctrl_rx: mpsc::UnboundedReceiver<(SocketAddr, Vec<u8>)>) {
        let inner = self.inner.clone();
        tokio::spawn(async move {
            while let Some((src, data)) = ctrl_rx.recv().await {
                // 1. Check RFC 5389 public STUN responses first.
                if let Some((tx_id, observed_addr)) = decode_rfc5389_stun_response(&data) {
                    if let Some(waiter) = inner.rfc5389_waiters.lock().await.remove(&tx_id) {
                        let _ = waiter.send(observed_addr);
                    }
                    continue;
                }

                // 2. Otherwise decode our custom CP2P control frames.
                let Ok(pkt) = UdpControlPacket::decode(&data) else {
                    continue;
                };
                match pkt {
                    UdpControlPacket::StunResponse {
                        transaction_id,
                        observed_addr,
                    } => {
                        if let Some(waiter) = inner.stun_waiters.lock().await.remove(&transaction_id)
                        {
                            let _ = waiter.send(observed_addr);
                        }
                    }
                    UdpControlPacket::PunchPing { session_id, nonce } => {
                        if inner.simulate_nat_block.load(Ordering::Relaxed) {
                            continue;
                        }
                        // Immediately reply PunchPong over the SAME socket to open/confirm NAT mapping!
                        let pong = UdpControlPacket::PunchPong {
                            session_id,
                            nonce,
                            observed_addr: src,
                        }
                        .encode();
                        let _ = inner.socket.send_to(&pong, src).await;

                        if let Some(tx) = inner.punch_sessions.lock().await.get(&session_id).cloned()
                        {
                            let _ = tx.send(PunchFeedback::PingFrom { src, nonce });
                        }
                    }
                    UdpControlPacket::PunchPong {
                        session_id,
                        nonce,
                        observed_addr,
                    } => {
                        if inner.simulate_nat_block.load(Ordering::Relaxed) {
                            continue;
                        }
                        if let Some(tx) = inner.punch_sessions.lock().await.get(&session_id).cloned()
                        {
                            let _ = tx.send(PunchFeedback::PongFrom {
                                src,
                                nonce,
                                observed_addr,
                            });
                        }
                    }
                    UdpControlPacket::StunRequest { .. } => {}
                }
            }
        });
    }

    fn spawn_quic_acceptor(&self) {
        let inner = self.inner.clone();
        tokio::spawn(async move {
            while let Some(incoming) = inner.endpoint.accept().await {
                let inner_conn = inner.clone();
                tokio::spawn(async move {
                    let conn = match incoming.await {
                        Ok(c) => c,
                        Err(e) => {
                            tracing::warn!("incoming QUIC connection failed: {}", e);
                            return;
                        }
                    };
                    run_connection_loop(inner_conn, conn, None, None).await;
                });
            }
        });
    }
}

fn register_peer_link(inner: &Arc<P2pInner>, peer_user_id: String, link: PeerDirectLink) {
    if peer_user_id.is_empty()
        || link.conn.close_reason().is_some()
        || inner.simulate_nat_block.load(Ordering::Relaxed)
    {
        return;
    }
    let mut guard = inner.peer_links.lock().unwrap();
    // Replace any older entry without forcefully closing it so in-flight streams finish cleanly.
    guard.insert(peer_user_id, link);
}

fn unregister_peer_link_if_same(
    inner: &Arc<P2pInner>,
    peer_user_id: &str,
    stable_id: usize,
    reason: String,
    match_any_closed: bool,
) {
    let removed = {
        let mut guard = inner.peer_links.lock().unwrap();
        let should_remove = guard.get(peer_user_id).is_some_and(|entry| {
            entry.conn.stable_id() == stable_id
                || (match_any_closed && entry.conn.close_reason().is_some())
        });
        if should_remove {
            guard.remove(peer_user_id)
        } else {
            None
        }
    };
    if removed.is_some() {
        let _ = inner.event_tx.send(P2pEvent::DirectLinkClosed {
            peer_user_id: peer_user_id.to_string(),
            reason,
        });
    }
}

async fn run_connection_loop(
    inner: Arc<P2pInner>,
    conn: quinn::Connection,
    initial_peer: Option<(String, PunchStrategy, u32)>,
    ephemeral_guard: Option<Arc<EphemeralEndpointGuard>>,
) {
    let peer_addr = conn.remote_address();
    let stable_id = conn.stable_id();
    let bound_peer_id = Arc::new(std::sync::Mutex::new(
        initial_peer
            .as_ref()
            .filter(|(id, _, _)| !id.is_empty())
            .map(|(id, _, _)| id.clone()),
    ));

    if let Some((peer_user_id, strategy, rtt_ms)) = initial_peer {
        if !peer_user_id.is_empty() {
            register_peer_link(
                &inner,
                peer_user_id,
                PeerDirectLink {
                    conn: conn.clone(),
                    peer_addr,
                    rtt_ms,
                    strategy,
                    _ephemeral_guard: ephemeral_guard.clone(),
                },
            );
        }
    }

    while let Ok((send, recv)) = conn.accept_bi().await {
        let inner_stream = inner.clone();
        let conn_stream = conn.clone();
        let bound_stream = bound_peer_id.clone();
        let guard_stream = ephemeral_guard.clone();
        tokio::spawn(async move {
            handle_incoming_stream(
                inner_stream,
                conn_stream,
                peer_addr,
                bound_stream,
                guard_stream,
                send,
                recv,
            )
            .await;
        });
    }

    let bound = bound_peer_id.lock().unwrap().clone();
    if let Some(peer_user_id) = bound {
        let close_reason = conn.close_reason();
        tracing::warn!(
            "P2P 持久直连已关闭 (peer={}, remote={}, reason={:?})",
            peer_user_id,
            peer_addr,
            close_reason
        );
        let reason = close_reason
            .map(|e| format!("直连已断开: {e}"))
            .unwrap_or_else(|| "直连已关闭".to_string());
        unregister_peer_link_if_same(&inner, &peer_user_id, stable_id, reason, false);
    }
    drop(ephemeral_guard);
}

async fn maybe_bind_incoming_session(
    inner: &Arc<P2pInner>,
    conn: &quinn::Connection,
    peer_addr: SocketAddr,
    bound_peer_id: &Arc<std::sync::Mutex<Option<String>>>,
    ephemeral_guard: &Option<Arc<EphemeralEndpointGuard>>,
    session_id: &str,
    from_user_id: Option<&str>,
) -> bool {
    let existing = bound_peer_id.lock().unwrap().clone();
    if let Some(existing_peer) = existing {
        if let Some(from_uid) = from_user_id {
            if from_uid != existing_peer {
                tracing::warn!(
                    "拒绝复用连接上不匹配的发送方 ID: expected={}, actual={}",
                    existing_peer,
                    from_uid
                );
                return false;
            }
        }
        // Still wake any pending responder punch if this session matches.
        if let Some(expected) = inner.expected_sessions.lock().await.get_mut(session_id) {
            if let Some(tx) = expected.quic_connected_tx.take() {
                let _ = tx.send(peer_addr);
            }
        }
        return true;
    }

    let bind_info = {
        let mut sessions = inner.expected_sessions.lock().await;
        if let Some(expected) = sessions.get_mut(session_id) {
            if let Some(tx) = expected.quic_connected_tx.take() {
                let _ = tx.send(peer_addr);
            }
            if !expected.peer_user_id.is_empty() {
                if let Some(from_uid) = from_user_id {
                    if from_uid != expected.peer_user_id {
                        tracing::warn!(
                            "拒绝未授权会话发送方 ID: session={}, expected={}, actual={}",
                            session_id,
                            expected.peer_user_id,
                            from_uid
                        );
                        return false;
                    }
                }
                Some((
                    expected.peer_user_id.clone(),
                    expected.rtt_ms.unwrap_or(1),
                    expected.strategy.unwrap_or(PunchStrategy::Direct),
                ))
            } else {
                None
            }
        } else {
            None
        }
    };

    if let Some((peer_user_id, rtt_ms, strategy)) = bind_info {
        let newly_bound = {
            let mut guard = bound_peer_id.lock().unwrap();
            if guard.is_none() {
                *guard = Some(peer_user_id.clone());
                true
            } else {
                false
            }
        };
        if newly_bound {
            register_peer_link(
                inner,
                peer_user_id.clone(),
                PeerDirectLink {
                    conn: conn.clone(),
                    peer_addr,
                    rtt_ms,
                    strategy,
                    _ephemeral_guard: ephemeral_guard.clone(),
                },
            );
            let _ = inner.event_tx.send(P2pEvent::DirectLinkEstablished {
                session_id: session_id.to_string(),
                peer_user_id,
                peer_addr,
                rtt_ms,
                strategy,
            });
        }
    }

    true
}

async fn register_transfer_cancel_inner(
    inner: &P2pInner,
    transfer_id: &str,
) -> watch::Receiver<bool> {
    let already_cancelled = inner.cancelled_transfers.lock().await.contains(transfer_id);
    let mut cancels = inner.transfer_cancels.lock().await;
    if let Some(tx) = cancels.get(transfer_id) {
        if already_cancelled {
            let _ = tx.send(true);
        }
        return tx.subscribe();
    }
    let (tx, rx) = watch::channel(already_cancelled);
    cancels.insert(transfer_id.to_string(), tx);
    rx
}

async fn clear_transfer_cancel_inner(inner: &P2pInner, transfer_id: &str) {
    inner.transfer_cancels.lock().await.remove(transfer_id);
    inner.cancelled_transfers.lock().await.remove(transfer_id);
}

#[allow(clippy::too_many_arguments)]
async fn handle_incoming_stream(
    inner: Arc<P2pInner>,
    conn: quinn::Connection,
    peer_addr: SocketAddr,
    bound_peer_id: Arc<std::sync::Mutex<Option<String>>>,
    ephemeral_guard: Option<Arc<EphemeralEndpointGuard>>,
    mut send: quinn::SendStream,
    mut recv: quinn::RecvStream,
) {
    let header: DirectStreamHeader = match read_json_frame(&mut recv).await {
        Ok(h) => h,
        Err(e) => {
            tracing::debug!("failed to read incoming direct stream header: {}", e);
            return;
        }
    };

    match header {
        DirectStreamHeader::Probe { session_id } => {
            let _ = maybe_bind_incoming_session(
                &inner,
                &conn,
                peer_addr,
                &bound_peer_id,
                &ephemeral_guard,
                &session_id,
                None,
            )
            .await;
            let _ = write_json_frame(&mut send, &DirectStreamReply::ProbeOk).await;
            let _ = send.finish();
        }
        DirectStreamHeader::FileOffer {
            session_id,
            transfer_id,
            from_user_id,
            file_name,
            file_size,
            file_sha256,
        } => {
            if !maybe_bind_incoming_session(
                &inner,
                &conn,
                peer_addr,
                &bound_peer_id,
                &ephemeral_guard,
                &session_id,
                Some(&from_user_id),
            )
            .await
            {
                let _ = send.reset(1u32.into());
                let _ = recv.stop(1u32.into());
                return;
            }

            let cancel_code = quinn::VarInt::from_u32(QUIC_CANCEL_CODE);
            let mut cancel_rx = register_transfer_cancel_inner(&inner, &transfer_id).await;

            let (dec_tx, dec_rx) = oneshot::channel();
            {
                inner
                    .incoming_decisions
                    .lock()
                    .await
                    .insert(transfer_id.clone(), dec_tx);
            }

            let _ = inner.event_tx.send(P2pEvent::IncomingFileOffer {
                session_id,
                transfer_id: transfer_id.clone(),
                from_user_id: from_user_id.clone(),
                file_name: file_name.clone(),
                file_size,
                peer_addr,
            });
            tracing::info!(
                "收到直连文件请求: transfer_id={}, from={}, file={}, size={}, remote={}",
                transfer_id,
                from_user_id,
                file_name,
                file_size,
                peer_addr
            );

            // Wait for receiver Accept/Reject, while simultaneously detecting if the sender
            // cancels or disconnects before the receiver responds.
            let mut probe_byte = [0u8; 1];
            let accepted = tokio::select! {
                biased;
                res = tokio::time::timeout(Duration::from_secs(300), dec_rx) => match res {
                    Ok(Ok(true)) => true,
                    _ => false,
                },
                read_res = recv.read(&mut probe_byte) => {
                    inner.incoming_decisions.lock().await.remove(&transfer_id);
                    clear_transfer_cancel_inner(&inner, &transfer_id).await;
                    let is_cancel = matches!(
                        &read_res,
                        Err(quinn::ReadError::Reset(code)) if *code == cancel_code
                    ) || matches!(
                        &read_res,
                        Err(quinn::ReadError::ConnectionLost(
                            quinn::ConnectionError::ApplicationClosed(close)
                        )) if close.error_code == cancel_code
                    );
                    if is_cancel {
                        let _ = inner.event_tx.send(P2pEvent::TransferCancelled {
                            transfer_id,
                            peer_user_id: from_user_id,
                            reason: "对方已取消发送".to_string(),
                        });
                    } else {
                        tracing::warn!(
                            "P2P 等待接收确认期间发送方连接异常断开 (transfer_id={}, from={}, read_res={:?}, close_reason={:?})",
                            transfer_id,
                            from_user_id,
                            read_res,
                            conn.close_reason()
                        );
                        let _ = inner.event_tx.send(P2pEvent::TransferFailed {
                            transfer_id,
                            peer_user_id: from_user_id,
                            reason: "发送方连接已断开".to_string(),
                        });
                    }
                    return;
                }
            };

            inner.incoming_decisions.lock().await.remove(&transfer_id);

            if !accepted {
                let was_cancelled = *cancel_rx.borrow();
                clear_transfer_cancel_inner(&inner, &transfer_id).await;
                if was_cancelled {
                    let _ = recv.stop(cancel_code);
                    let _ = send.reset(cancel_code);
                    let _ = inner.event_tx.send(P2pEvent::TransferCancelled {
                        transfer_id,
                        peer_user_id: from_user_id,
                        reason: "已取消接收".to_string(),
                    });
                } else {
                    let _ = write_json_frame(
                        &mut send,
                        &DirectStreamReply::Rejected {
                            reason: "对方拒绝接收文件".to_string(),
                        },
                    )
                    .await;
                    let _ = send.finish();
                    let _ = inner.event_tx.send(P2pEvent::TransferRejected {
                        transfer_id,
                        peer_user_id: from_user_id,
                        reason: "已拒绝接收该文件".to_string(),
                    });
                }
                return;
            }

            if *cancel_rx.borrow() {
                clear_transfer_cancel_inner(&inner, &transfer_id).await;
                let _ = recv.stop(cancel_code);
                let _ = send.reset(cancel_code);
                let _ = inner.event_tx.send(P2pEvent::TransferCancelled {
                    transfer_id,
                    peer_user_id: from_user_id,
                    reason: "已取消接收".to_string(),
                });
                return;
            }

            if let Err(e) = write_json_frame(&mut send, &DirectStreamReply::Accepted).await {
                clear_transfer_cancel_inner(&inner, &transfer_id).await;
                if is_peer_cancel_error(&e) {
                    let _ = inner.event_tx.send(P2pEvent::TransferCancelled {
                        transfer_id,
                        peer_user_id: from_user_id,
                        reason: "对方已取消发送".to_string(),
                    });
                } else {
                    tracing::warn!(
                        "P2P 回复接收确认失败 (transfer_id={}, from={}, close_reason={:?}): {e:#}",
                        transfer_id,
                        from_user_id,
                        conn.close_reason()
                    );
                    let _ = inner.event_tx.send(P2pEvent::TransferFailed {
                        transfer_id,
                        peer_user_id: from_user_id,
                        reason: format!("回复接收确认失败: {e}"),
                    });
                }
                return;
            }

            let _ = inner.event_tx.send(P2pEvent::TransferAccepted {
                transfer_id: transfer_id.clone(),
                peer_user_id: from_user_id.clone(),
            });

            let event_tx = inner.event_tx.clone();
            let tid_prog = transfer_id.clone();
            let pid_prog = from_user_id.clone();
            match receive_file_from_peer(
                &mut recv,
                &inner.downloads_dir,
                &file_name,
                file_size,
                &file_sha256,
                &mut cancel_rx,
                |received, speed_bps| {
                    let _ = event_tx.send(P2pEvent::TransferProgress {
                        transfer_id: tid_prog.clone(),
                        peer_user_id: pid_prog.clone(),
                        transferred_bytes: received,
                        total_bytes: file_size,
                        speed_bps,
                    });
                },
            )
            .await
            {
                Ok(saved_path) => {
                    clear_transfer_cancel_inner(&inner, &transfer_id).await;
                    let _ = write_json_frame(
                        &mut send,
                        &TransferCompleteAck {
                            verified: true,
                            message: "SHA-256 verified".to_string(),
                        },
                    )
                    .await;
                    let _ = send.finish();
                    tracing::info!(
                        "直连文件接收完成: transfer_id={}, from={}, size={}, path={}",
                        transfer_id,
                        from_user_id,
                        file_size,
                        saved_path.display()
                    );
                    let _ = inner.event_tx.send(P2pEvent::TransferCompleted {
                        transfer_id,
                        peer_user_id: from_user_id,
                        saved_path: Some(saved_path),
                    });
                }
                Err(StreamTransferError::LocalCancelled) => {
                    clear_transfer_cancel_inner(&inner, &transfer_id).await;
                    let _ = send.reset(cancel_code);
                    let _ = inner.event_tx.send(P2pEvent::TransferCancelled {
                        transfer_id,
                        peer_user_id: from_user_id,
                        reason: "已取消接收".to_string(),
                    });
                }
                Err(StreamTransferError::PeerCancelled) => {
                    clear_transfer_cancel_inner(&inner, &transfer_id).await;
                    let _ = send.reset(cancel_code);
                    let _ = inner.event_tx.send(P2pEvent::TransferCancelled {
                        transfer_id,
                        peer_user_id: from_user_id,
                        reason: "对方已取消发送".to_string(),
                    });
                }
                Err(StreamTransferError::Failed(e)) => {
                    tracing::warn!(
                        "P2P 接收文件失败 (transfer_id={}, peer={}, close_reason={:?}): {e:#}",
                        transfer_id,
                        from_user_id,
                        conn.close_reason()
                    );
                    clear_transfer_cancel_inner(&inner, &transfer_id).await;
                    let _ = write_json_frame(
                        &mut send,
                        &TransferCompleteAck {
                            verified: false,
                            message: e.to_string(),
                        },
                    )
                    .await;
                    let _ = send.finish();
                    let _ = inner.event_tx.send(P2pEvent::TransferFailed {
                        transfer_id,
                        peer_user_id: from_user_id,
                        reason: format!("接收文件失败: {e}"),
                    });
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transfer::compute_file_sha256;
    use chat_protocol::CandidateKind;
    use std::net::IpAddr;

    #[tokio::test]
    async fn direct_hole_punch_and_file_transfer_and_blocked_nat_fallback() {
        let tmp = std::env::temp_dir().join(format!("chat_p2p_test_{}", uuid::Uuid::new_v4()));
        let dir_a = tmp.join("a");
        let dir_b = tmp.join("b");
        tokio::fs::create_dir_all(&dir_a).await.unwrap();
        tokio::fs::create_dir_all(&dir_b).await.unwrap();

        let src_file = dir_a.join("demo_report.bin");
        let payload: Vec<u8> = (0..(512 * 1024)).map(|i| (i % 251) as u8).collect();
        tokio::fs::write(&src_file, &payload).await.unwrap();
        let (file_size, file_sha256) = compute_file_sha256(&src_file).await.unwrap();

        let (peer_a, mut rx_a) = P2pEngine::start_with_options(
            "127.0.0.1:0".parse().unwrap(),
            None,
            None,
            false,
            None,
            dir_a.clone(),
        )
        .unwrap();
        let (peer_b, mut rx_b) = P2pEngine::start_with_options(
            "127.0.0.1:0".parse().unwrap(),
            None,
            None,
            false,
            None,
            dir_b.clone(),
        )
        .unwrap();

        let cand_a = peer_a.discover_candidates().await;
        let cand_b = peer_b.discover_candidates().await;

        // 1. Direct P2P hole punch + file transfer SUCCEEDS!
        let session_id = uuid::Uuid::new_v4().to_string();
        let transfer_id = uuid::Uuid::new_v4().to_string();

        let b_punch_engine = peer_b.clone();
        let b_sid = session_id.clone();
        let b_punch = tokio::spawn(async move {
            b_punch_engine
                .punch_hole(&b_sid, &cand_a, Duration::from_secs(3))
                .await
        });

        let a_send_engine = peer_a.clone();
        let a_sid = session_id.clone();
        let a_tid = transfer_id.clone();
        let b_cert = peer_b.cert_sha256().to_string();
        let src_clone = src_file.clone();
        let sha_clone = file_sha256.clone();
        let a_send = tokio::spawn(async move {
            a_send_engine
                .send_file_direct(
                    a_sid,
                    a_tid,
                    "alice".into(),
                    "bob".into(),
                    NatType::Cone,
                    NatType::Cone,
                    cand_b,
                    b_cert,
                    src_clone,
                    "demo_report.bin".into(),
                    file_size,
                    sha_clone,
                    Duration::from_secs(3),
                )
                .await;
        });

        let mut received_path = None;
        while let Ok(Some(ev)) = tokio::time::timeout(Duration::from_secs(6), rx_b.recv()).await {
            match ev {
                P2pEvent::IncomingFileOffer { transfer_id: tid, .. } => {
                    assert!(peer_b.respond_incoming_file(&tid, true).await);
                }
                P2pEvent::TransferCompleted { saved_path, .. } => {
                    received_path = saved_path;
                    break;
                }
                P2pEvent::TransferFailed { reason, .. } => {
                    panic!("unexpected receiver failure: {reason}");
                }
                _ => {}
            }
        }
        b_punch.await.unwrap().expect("B hole punch should succeed");
        a_send.await.unwrap();

        let mut sender_done = false;
        while let Ok(Some(ev)) = tokio::time::timeout(Duration::from_secs(2), rx_a.recv()).await {
            if matches!(ev, P2pEvent::TransferCompleted { .. }) {
                sender_done = true;
                break;
            }
        }
        assert!(sender_done, "sender must receive SHA-256 completion ack");
        let saved = received_path.expect("receiver must save file");
        assert_eq!(tokio::fs::read(&saved).await.unwrap(), payload);

        // 2. Simulate strict Symmetric NAT block on Peer B -> direct file transfer MUST FAIL!
        peer_b.set_simulate_nat_block(true);
        let cand_b2 = peer_b.discover_candidates().await;
        let session_id2 = uuid::Uuid::new_v4().to_string();
        let transfer_id2 = uuid::Uuid::new_v4().to_string();
        peer_a
            .send_file_direct(
                session_id2,
                transfer_id2.clone(),
                "alice".into(),
                "bob".into(),
                NatType::Cone,
                NatType::Cone,
                cand_b2,
                peer_b.cert_sha256().to_string(),
                src_file,
                "demo_report.bin".into(),
                file_size,
                file_sha256,
                Duration::from_millis(600),
            )
            .await;

        let mut failed_as_expected = false;
        while let Ok(Some(ev)) = tokio::time::timeout(Duration::from_secs(2), rx_a.recv()).await {
            if let P2pEvent::TransferFailed { transfer_id: tid, .. } = ev {
                if tid == transfer_id2 {
                    failed_as_expected = true;
                    break;
                }
            }
        }
        assert!(
            failed_as_expected,
            "file transfer must fail when peers cannot punch NAT directly"
        );

        let _ = tokio::fs::remove_dir_all(&tmp).await;
    }

    /// Simulates a REAL Office Symmetric NAT (Random Port) <-> Home Port-Restricted Cone NAT:
    /// - Office (A) advertises a stale STUN port (unreachable!) and uses `SymmetricRandom`.
    /// - Home (B) sits behind a real `cone_pinholes` filter: B drops ALL incoming packets from
    ///   ports that B hasn't explicitly sent a packet to first!
    /// - Verifies BOTH directions:
    ///   (1) Office (Symmetric) sends file to Home (Cone) over winning Birthday-Attack socket!
    ///   (2) Home (Cone) sends file to Office (Symmetric) over winning Birthday-Attack socket!
    #[tokio::test]
    async fn symmetric_nat_birthday_attack_file_transfer_both_directions() {
        let tmp = std::env::temp_dir().join(format!("chat_sym_nat_{}", uuid::Uuid::new_v4()));
        let dir_office = tmp.join("office");
        let dir_home = tmp.join("home");
        tokio::fs::create_dir_all(&dir_office).await.unwrap();
        tokio::fs::create_dir_all(&dir_home).await.unwrap();

        let src_file = dir_office.join("office_deck.bin");
        let payload: Vec<u8> = (0..(128 * 1024)).map(|i| ((i * 17) % 256) as u8).collect();
        tokio::fs::write(&src_file, &payload).await.unwrap();
        let (file_size, file_sha256) = compute_file_sha256(&src_file).await.unwrap();

        // Home sits behind a real Port-Restricted Cone NAT pinhole filter on its MuxUdpSocket:
        // ANY packet arriving at Home from a port Home hasn't sent to first is DROPPED!
        let home_pinholes: punch::ConePinholes = Arc::new(std::sync::Mutex::new(HashSet::new()));
        let (office, mut rx_office) = P2pEngine::start_with_options(
            "127.0.0.1:0".parse().unwrap(),
            None,
            None,
            false,
            None,
            dir_office.clone(),
        )
        .unwrap();
        let (home, mut rx_home) = P2pEngine::start_with_options(
            "127.0.0.1:0".parse().unwrap(),
            None,
            None,
            false,
            Some(home_pinholes.clone()),
            dir_home.clone(),
        )
        .unwrap();

        let home_real_addr = home.local_addr();
        // Give Home a fake STUN port for Office that is guaranteed NOT to match Office's real
        // socket port -> Phase 1 & Phase 2 will NOT hit the advertised port; Phase 3 Birthday
        // Attack MUST collide with one of Office's ephemeral sockets!
        let fake_office_stun = SocketAddr::new(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), 12345);
        let office_cands = vec![CandidateAddr {
            addr: fake_office_stun,
            kind: CandidateKind::ServerReflexive,
        }];
        let home_cands = vec![CandidateAddr {
            addr: home_real_addr,
            kind: CandidateKind::ServerReflexive,
        }];

        // macOS/Linux allocate ephemeral ports in 49152..=65535 (or 32768..=65535).
        let ephem_band = Some((32768u16, 65535u16));

        // ---- Direction 1: Office (Symmetric, Initiator) -> Home (Cone, Responder) ----
        let sid1 = uuid::Uuid::new_v4().to_string();
        let tid1 = uuid::Uuid::new_v4().to_string();

        let home_params1 = PunchParams {
            session_id: sid1.clone(),
            my_nat: NatType::Cone,
            peer_nat: NatType::SymmetricRandom,
            peer_candidates: office_cands.clone(),
            is_initiator: false,
            total_timeout: Duration::from_secs(18),
            birthday_socket_count: 192,
            spray_port_range: ephem_band,
            cone_pinholes: Some(home_pinholes.clone()),
        };
        let office_params1 = PunchParams {
            session_id: sid1.clone(),
            my_nat: NatType::SymmetricRandom,
            peer_nat: NatType::Cone,
            peer_candidates: home_cands.clone(),
            is_initiator: true,
            total_timeout: Duration::from_secs(18),
            birthday_socket_count: 192,
            spray_port_range: ephem_band,
            cone_pinholes: None,
        };

        let home_c1 = home.clone();
        let t_home1 = tokio::spawn(async move {
            home_c1
                .respond_hole_punch_with_params("office".into(), home_params1)
                .await
        });

        let office_c1 = office.clone();
        let home_cert = home.cert_sha256().to_string();
        let src1 = src_file.clone();
        let sha1 = file_sha256.clone();
        let tid1_clone = tid1.clone();
        let t_office1 = tokio::spawn(async move {
            office_c1
                .send_file_direct_with_params(
                    tid1_clone,
                    "office".into(),
                    "home".into(),
                    office_params1,
                    home_cert,
                    src1,
                    "office_deck.bin".into(),
                    file_size,
                    sha1,
                )
                .await;
        });

        let mut saved1 = None;
        let dir1_deadline = tokio::time::Instant::now() + Duration::from_secs(22);
        while let Ok(Some(ev)) = tokio::time::timeout_at(dir1_deadline, rx_home.recv()).await {
            match ev {
                P2pEvent::IncomingFileOffer { transfer_id, .. } if transfer_id == tid1 => {
                    assert!(home.respond_incoming_file(&transfer_id, true).await);
                }
                P2pEvent::TransferCompleted {
                    transfer_id,
                    saved_path,
                    ..
                } if transfer_id == tid1 => {
                    saved1 = saved_path;
                    break;
                }
                P2pEvent::TransferFailed { reason, .. } => panic!("dir1 home failed: {reason}"),
                _ => {}
            }
        }
        let punch1 = t_home1.await.unwrap().expect("dir1 hole punch must succeed");
        assert_eq!(punch1.strategy, PunchStrategy::BirthdayAttack);
        t_office1.await.unwrap();
        assert_eq!(tokio::fs::read(saved1.unwrap()).await.unwrap(), payload);

        // Drain DIR1 sender events from rx_office before starting DIR2!
        while rx_office.try_recv().is_ok() {}

        // Clear Home's NAT pinhole table before Direction 2 so Phase 1/2 cannot reuse Direction 1's pinhole!
        home_pinholes.lock().unwrap().clear();

        // ---- Direction 2: Home (Cone, Initiator) -> Office (Symmetric, Responder) ----
        let sid2 = uuid::Uuid::new_v4().to_string();
        let tid2 = uuid::Uuid::new_v4().to_string();

        let office_params2 = PunchParams {
            session_id: sid2.clone(),
            my_nat: NatType::SymmetricRandom,
            peer_nat: NatType::Cone,
            peer_candidates: home_cands,
            is_initiator: false,
            total_timeout: Duration::from_secs(18),
            birthday_socket_count: 192,
            spray_port_range: ephem_band,
            cone_pinholes: None,
        };
        let home_params2 = PunchParams {
            session_id: sid2.clone(),
            my_nat: NatType::Cone,
            peer_nat: NatType::SymmetricRandom,
            peer_candidates: office_cands,
            is_initiator: true,
            total_timeout: Duration::from_secs(18),
            birthday_socket_count: 192,
            spray_port_range: ephem_band,
            cone_pinholes: Some(home_pinholes),
        };

        let office_c2 = office.clone();
        let t_office2 = tokio::spawn(async move {
            office_c2
                .respond_hole_punch_with_params("home".into(), office_params2)
                .await
        });

        let home_c2 = home.clone();
        let office_cert = office.cert_sha256().to_string();
        let src2 = src_file.clone();
        let sha2 = file_sha256.clone();
        let tid2_clone = tid2.clone();
        let t_home2 = tokio::spawn(async move {
            home_c2
                .send_file_direct_with_params(
                    tid2_clone,
                    "home".into(),
                    "office".into(),
                    home_params2,
                    office_cert,
                    src2,
                    "home_to_office.bin".into(),
                    file_size,
                    sha2,
                )
                .await;
        });

        let mut saved2 = None;
        let dir2_deadline = tokio::time::Instant::now() + Duration::from_secs(22);
        while let Ok(Some(ev)) = tokio::time::timeout_at(dir2_deadline, rx_office.recv()).await {
            match ev {
                P2pEvent::IncomingFileOffer { transfer_id, .. } if transfer_id == tid2 => {
                    assert!(office.respond_incoming_file(&transfer_id, true).await);
                }
                P2pEvent::TransferCompleted {
                    transfer_id,
                    saved_path,
                    ..
                } if transfer_id == tid2 => {
                    saved2 = saved_path;
                    break;
                }
                P2pEvent::TransferFailed { reason, .. } => panic!("dir2 office failed: {reason}"),
                _ => {}
            }
        }
        let punch2 = t_office2.await.unwrap().expect("dir2 hole punch must succeed");
        assert!(
            punch2.winning_socket.is_some(),
            "office responder must win on an ephemeral birthday socket"
        );
        t_home2.await.unwrap();
        assert_eq!(tokio::fs::read(saved2.unwrap()).await.unwrap(), payload);

        let _ = tokio::fs::remove_dir_all(&tmp).await;
    }

    #[tokio::test]
    async fn streaming_trailer_sha256_file_transfer_and_empty_file() {
        let tmp = std::env::temp_dir().join(format!("chat_p2p_stream_sha_{}", uuid::Uuid::new_v4()));
        let dir_a = tmp.join("a");
        let dir_b = tmp.join("b");
        tokio::fs::create_dir_all(&dir_a).await.unwrap();
        tokio::fs::create_dir_all(&dir_b).await.unwrap();

        // Multi-chunk (> 256 KiB * 3) file sent with empty pre-computed SHA-256 (streaming trailer).
        let big_file = dir_a.join("large_archive.bin");
        let big_payload: Vec<u8> = (0..(900 * 1024 + 137)).map(|i| ((i * 29 + 7) % 256) as u8).collect();
        tokio::fs::write(&big_file, &big_payload).await.unwrap();

        // 0-byte empty file sent with empty pre-computed SHA-256.
        let empty_file = dir_a.join("empty.txt");
        tokio::fs::write(&empty_file, &[]).await.unwrap();

        let (peer_a, mut rx_a) = P2pEngine::start_with_options(
            "127.0.0.1:0".parse().unwrap(),
            None,
            None,
            false,
            None,
            dir_a.clone(),
        )
        .unwrap();
        let (peer_b, mut rx_b) = P2pEngine::start_with_options(
            "127.0.0.1:0".parse().unwrap(),
            None,
            None,
            false,
            None,
            dir_b.clone(),
        )
        .unwrap();

        let cand_a = peer_a.discover_candidates().await;
        let cand_b = peer_b.discover_candidates().await;

        for (file_path, file_name, expected_bytes) in [
            (big_file.clone(), "large_archive.bin", big_payload.as_slice()),
            (empty_file.clone(), "empty.txt", &[][..]),
        ] {
            let sid = uuid::Uuid::new_v4().to_string();
            let tid = uuid::Uuid::new_v4().to_string();
            let file_size = expected_bytes.len() as u64;

            let b_eng = peer_b.clone();
            let b_sid = sid.clone();
            let ca = cand_a.clone();
            let b_punch = tokio::spawn(async move {
                b_eng.punch_hole(&b_sid, &ca, Duration::from_secs(3)).await
            });

            let a_eng = peer_a.clone();
            let a_sid = sid.clone();
            let a_tid = tid.clone();
            let cb = cand_b.clone();
            let b_cert = peer_b.cert_sha256().to_string();
            let fname = file_name.to_string();
            let a_send = tokio::spawn(async move {
                a_eng
                    .send_file_direct(
                        a_sid,
                        a_tid,
                        "alice".into(),
                        "bob".into(),
                        NatType::Cone,
                        NatType::Cone,
                        cb,
                        b_cert,
                        file_path,
                        fname,
                        file_size,
                        String::new(), // zero-delay streaming SHA-256 trailer mode!
                        Duration::from_secs(3),
                    )
                    .await;
            });

            let mut saved = None;
            while let Ok(Some(ev)) = tokio::time::timeout(Duration::from_secs(6), rx_b.recv()).await {
                match ev {
                    P2pEvent::IncomingFileOffer { transfer_id, .. } if transfer_id == tid => {
                        assert!(peer_b.respond_incoming_file(&transfer_id, true).await);
                    }
                    P2pEvent::TransferCompleted {
                        transfer_id,
                        saved_path,
                        ..
                    } if transfer_id == tid => {
                        saved = saved_path;
                        break;
                    }
                    P2pEvent::TransferFailed { reason, .. } => {
                        panic!("streaming trailer transfer failed for {file_name}: {reason}");
                    }
                    _ => {}
                }
            }
            b_punch.await.unwrap().expect("punch should succeed");
            a_send.await.unwrap();

            let mut sender_ok = false;
            while let Ok(Some(ev)) = tokio::time::timeout(Duration::from_secs(2), rx_a.recv()).await {
                if let P2pEvent::TransferCompleted { transfer_id, .. } = ev {
                    if transfer_id == tid {
                        sender_ok = true;
                        break;
                    }
                }
            }
            assert!(sender_ok, "sender must receive verified completion ack for {file_name}");
            let saved_path = saved.expect("receiver must save file");
            assert_eq!(tokio::fs::read(&saved_path).await.unwrap(), expected_bytes);
        }

        let _ = tokio::fs::remove_dir_all(&tmp).await;
    }

    #[tokio::test]
    async fn cancel_file_transfer_waiting_accept_and_mid_stream_both_sides() {
        use tokio::io::AsyncWriteExt;

        let tmp =
            std::env::temp_dir().join(format!("chat_p2p_cancel_{}", uuid::Uuid::new_v4()));
        let dir_a = tmp.join("a");
        let dir_b = tmp.join("b");
        tokio::fs::create_dir_all(&dir_a).await.unwrap();
        tokio::fs::create_dir_all(&dir_b).await.unwrap();

        // Create a 64 MiB source file so loopback streaming stays mid-flight long enough
        // to deterministically exercise mid-transfer cancellation on both sides.
        let big_file = dir_a.join("huge_video.bin");
        let file_size: u64 = 64 * 1024 * 1024;
        {
            let mut f = tokio::fs::File::create(&big_file).await.unwrap();
            let block = vec![0xABu8; 1024 * 1024];
            for _ in 0..64 {
                f.write_all(&block).await.unwrap();
            }
            f.flush().await.unwrap();
        }

        let (peer_a, mut rx_a) = P2pEngine::start_with_options(
            "127.0.0.1:0".parse().unwrap(),
            None,
            None,
            false,
            None,
            dir_a.clone(),
        )
        .unwrap();
        let (peer_b, mut rx_b) = P2pEngine::start_with_options(
            "127.0.0.1:0".parse().unwrap(),
            None,
            None,
            false,
            None,
            dir_b.clone(),
        )
        .unwrap();

        let cand_a = peer_a.discover_candidates().await;
        let cand_b = peer_b.discover_candidates().await;

        // ---- Scenario 1: Sender cancels while WaitingAccept (before receiver accepts) ----
        {
            let sid = uuid::Uuid::new_v4().to_string();
            let tid = uuid::Uuid::new_v4().to_string();

            let b_eng = peer_b.clone();
            let b_sid = sid.clone();
            let ca = cand_a.clone();
            let b_punch = tokio::spawn(async move {
                b_eng.punch_hole(&b_sid, &ca, Duration::from_secs(3)).await
            });

            let a_eng = peer_a.clone();
            let a_sid = sid.clone();
            let a_tid = tid.clone();
            let cb = cand_b.clone();
            let b_cert = peer_b.cert_sha256().to_string();
            let src = big_file.clone();
            let a_send = tokio::spawn(async move {
                a_eng
                    .send_file_direct(
                        a_sid,
                        a_tid,
                        "alice".into(),
                        "bob".into(),
                        NatType::Cone,
                        NatType::Cone,
                        cb,
                        b_cert,
                        src,
                        "wait_cancel.bin".into(),
                        file_size,
                        String::new(),
                        Duration::from_secs(3),
                    )
                    .await;
            });

            // Wait until receiver sees the incoming offer (WaitingAccept), then sender cancels!
            let mut receiver_cancelled = false;
            while let Ok(Some(ev)) = tokio::time::timeout(Duration::from_secs(5), rx_b.recv()).await
            {
                match ev {
                    P2pEvent::IncomingFileOffer { transfer_id, .. } if transfer_id == tid => {
                        assert!(peer_a.cancel_transfer(&tid).await);
                    }
                    P2pEvent::TransferCancelled { transfer_id, .. } if transfer_id == tid => {
                        receiver_cancelled = true;
                        break;
                    }
                    P2pEvent::TransferFailed { reason, .. } => {
                        panic!("waiting-accept cancel should not fail receiver: {reason}");
                    }
                    _ => {}
                }
            }
            assert!(
                receiver_cancelled,
                "receiver must receive TransferCancelled when sender cancels WaitingAccept"
            );
            b_punch.await.unwrap().expect("punch should succeed");
            a_send.await.unwrap();

            let mut sender_cancelled = false;
            while let Ok(Some(ev)) = tokio::time::timeout(Duration::from_secs(2), rx_a.recv()).await
            {
                if matches!(ev, P2pEvent::TransferCancelled { transfer_id, .. } if transfer_id == tid)
                {
                    sender_cancelled = true;
                    break;
                }
            }
            assert!(sender_cancelled, "sender must receive TransferCancelled");
            while rx_a.try_recv().is_ok() {}
            while rx_b.try_recv().is_ok() {}
        }

        // ---- Scenario 2: Sender cancels mid-transfer (Transferring) ----
        {
            let sid = uuid::Uuid::new_v4().to_string();
            let tid = uuid::Uuid::new_v4().to_string();

            let b_eng = peer_b.clone();
            let b_sid = sid.clone();
            let ca = cand_a.clone();
            let b_punch = tokio::spawn(async move {
                b_eng.punch_hole(&b_sid, &ca, Duration::from_secs(3)).await
            });

            let a_eng = peer_a.clone();
            let a_sid = sid.clone();
            let a_tid = tid.clone();
            let cb = cand_b.clone();
            let b_cert = peer_b.cert_sha256().to_string();
            let src = big_file.clone();
            let a_send = tokio::spawn(async move {
                a_eng
                    .send_file_direct(
                        a_sid,
                        a_tid,
                        "alice".into(),
                        "bob".into(),
                        NatType::Cone,
                        NatType::Cone,
                        cb,
                        b_cert,
                        src,
                        "sender_mid_cancel.bin".into(),
                        file_size,
                        String::new(),
                        Duration::from_secs(3),
                    )
                    .await;
            });

            let mut receiver_cancelled = false;
            let mut cancel_triggered = false;
            while let Ok(Some(ev)) = tokio::time::timeout(Duration::from_secs(6), rx_b.recv()).await
            {
                match ev {
                    P2pEvent::IncomingFileOffer { transfer_id, .. } if transfer_id == tid => {
                        assert!(peer_b.respond_incoming_file(&tid, true).await);
                    }
                    P2pEvent::TransferAccepted { transfer_id, .. }
                    | P2pEvent::TransferProgress { transfer_id, .. }
                        if transfer_id == tid && !cancel_triggered =>
                    {
                        cancel_triggered = true;
                        tokio::time::sleep(Duration::from_millis(15)).await;
                        peer_a.cancel_transfer(&tid).await;
                    }
                    P2pEvent::TransferCancelled { transfer_id, .. } if transfer_id == tid => {
                        receiver_cancelled = true;
                        break;
                    }
                    P2pEvent::TransferCompleted { transfer_id, .. } if transfer_id == tid => {
                        panic!("transfer completed instead of cancelling mid-stream");
                    }
                    P2pEvent::TransferFailed { transfer_id, reason, .. } if transfer_id == tid => {
                        panic!("sender mid-stream cancel should emit Cancelled, got Failed: {reason}");
                    }
                    _ => {}
                }
            }
            assert!(receiver_cancelled, "receiver must receive TransferCancelled");
            b_punch.await.unwrap().expect("punch should succeed");
            a_send.await.unwrap();

            let mut sender_cancelled = false;
            while let Ok(Some(ev)) = tokio::time::timeout(Duration::from_secs(2), rx_a.recv()).await
            {
                if matches!(ev, P2pEvent::TransferCancelled { transfer_id, .. } if transfer_id == tid)
                {
                    sender_cancelled = true;
                    break;
                }
            }
            assert!(sender_cancelled, "sender must receive TransferCancelled");
            assert_eq!(
                std::fs::read_dir(&dir_b).unwrap().count(),
                0,
                "partial file must be cleaned up on receiver after sender cancel"
            );
            while rx_a.try_recv().is_ok() {}
            while rx_b.try_recv().is_ok() {}
        }

        // ---- Scenario 3: Receiver cancels mid-transfer (Transferring) ----
        {
            let sid = uuid::Uuid::new_v4().to_string();
            let tid = uuid::Uuid::new_v4().to_string();

            let b_eng = peer_b.clone();
            let b_sid = sid.clone();
            let ca = cand_a.clone();
            let b_punch = tokio::spawn(async move {
                b_eng.punch_hole(&b_sid, &ca, Duration::from_secs(3)).await
            });

            let a_eng = peer_a.clone();
            let a_sid = sid.clone();
            let a_tid = tid.clone();
            let cb = cand_b.clone();
            let b_cert = peer_b.cert_sha256().to_string();
            let src = big_file.clone();
            let a_send = tokio::spawn(async move {
                a_eng
                    .send_file_direct(
                        a_sid,
                        a_tid,
                        "alice".into(),
                        "bob".into(),
                        NatType::Cone,
                        NatType::Cone,
                        cb,
                        b_cert,
                        src,
                        "receiver_mid_cancel.bin".into(),
                        file_size,
                        String::new(),
                        Duration::from_secs(3),
                    )
                    .await;
            });

            let mut receiver_cancelled = false;
            let mut cancel_triggered = false;
            while let Ok(Some(ev)) = tokio::time::timeout(Duration::from_secs(6), rx_b.recv()).await
            {
                match ev {
                    P2pEvent::IncomingFileOffer { transfer_id, .. } if transfer_id == tid => {
                        assert!(peer_b.respond_incoming_file(&tid, true).await);
                    }
                    P2pEvent::TransferAccepted { transfer_id, .. }
                    | P2pEvent::TransferProgress { transfer_id, .. }
                        if transfer_id == tid && !cancel_triggered =>
                    {
                        cancel_triggered = true;
                        tokio::time::sleep(Duration::from_millis(15)).await;
                        peer_b.cancel_transfer(&tid).await;
                    }
                    P2pEvent::TransferCancelled { transfer_id, .. } if transfer_id == tid => {
                        receiver_cancelled = true;
                        break;
                    }
                    P2pEvent::TransferCompleted { transfer_id, .. } if transfer_id == tid => {
                        panic!("transfer completed instead of cancelling on receiver");
                    }
                    P2pEvent::TransferFailed { transfer_id, reason, .. } if transfer_id == tid => {
                        panic!("receiver mid-stream cancel should emit Cancelled, got Failed: {reason}");
                    }
                    _ => {}
                }
            }
            assert!(receiver_cancelled, "receiver must receive TransferCancelled");
            b_punch.await.unwrap().expect("punch should succeed");
            a_send.await.unwrap();

            let mut sender_cancelled = false;
            while let Ok(Some(ev)) = tokio::time::timeout(Duration::from_secs(2), rx_a.recv()).await
            {
                if matches!(ev, P2pEvent::TransferCancelled { transfer_id, .. } if transfer_id == tid)
                {
                    sender_cancelled = true;
                    break;
                }
            }
            assert!(
                sender_cancelled,
                "sender must receive TransferCancelled when receiver cancels mid-transfer"
            );
            assert_eq!(
                std::fs::read_dir(&dir_b).unwrap().count(),
                0,
                "partial file must be cleaned up on receiver after local cancel"
            );
        }

        let _ = tokio::fs::remove_dir_all(&tmp).await;
    }

    #[tokio::test]
    async fn persistent_link_reuses_single_hole_punch_for_multiple_bidirectional_files_and_survives_cancel()
    {
        use tokio::io::AsyncWriteExt;

        let tmp = std::env::temp_dir().join(format!(
            "chat_p2p_persistent_{}",
            uuid::Uuid::new_v4()
        ));
        let dir_a = tmp.join("a");
        let dir_b = tmp.join("b");
        tokio::fs::create_dir_all(&dir_a).await.unwrap();
        tokio::fs::create_dir_all(&dir_b).await.unwrap();

        let file1 = dir_a.join("f1.bin");
        let payload1: Vec<u8> = (0..(128 * 1024)).map(|i| (i % 251) as u8).collect();
        tokio::fs::write(&file1, &payload1).await.unwrap();

        let file2 = dir_a.join("f2.bin");
        let payload2: Vec<u8> = (0..(192 * 1024)).map(|i| ((i * 7 + 3) % 256) as u8).collect();
        tokio::fs::write(&file2, &payload2).await.unwrap();

        let file3 = dir_b.join("f3_reverse.bin");
        let payload3: Vec<u8> = (0..(160 * 1024)).map(|i| ((i * 13 + 1) % 256) as u8).collect();
        tokio::fs::write(&file3, &payload3).await.unwrap();

        let big_cancel = dir_a.join("big_cancel.bin");
        let big_size: u64 = 48 * 1024 * 1024;
        {
            let mut f = tokio::fs::File::create(&big_cancel).await.unwrap();
            let block = vec![0x5Au8; 1024 * 1024];
            for _ in 0..48 {
                f.write_all(&block).await.unwrap();
            }
            f.flush().await.unwrap();
        }

        let file4 = dir_a.join("f4_after_cancel.bin");
        let payload4: Vec<u8> = (0..(96 * 1024)).map(|i| ((i * 19 + 5) % 256) as u8).collect();
        tokio::fs::write(&file4, &payload4).await.unwrap();

        let (peer_a, mut rx_a) = P2pEngine::start_with_options(
            "127.0.0.1:0".parse().unwrap(),
            None,
            None,
            false,
            None,
            dir_a.clone(),
        )
        .unwrap();
        let (peer_b, mut rx_b) = P2pEngine::start_with_options(
            "127.0.0.1:0".parse().unwrap(),
            None,
            None,
            false,
            None,
            dir_b.clone(),
        )
        .unwrap();

        let cand_a = peer_a.discover_candidates().await;
        let cand_b = peer_b.discover_candidates().await;

        // 1. Punch ONCE via connectivity probe.
        let sid = uuid::Uuid::new_v4().to_string();
        let b_eng = peer_b.clone();
        let b_sid = sid.clone();
        let b_task = tokio::spawn(async move {
            b_eng
                .respond_hole_punch(
                    &b_sid,
                    "alice".into(),
                    NatType::Cone,
                    NatType::Cone,
                    cand_a,
                    Duration::from_secs(3),
                )
                .await
        });
        peer_a
            .probe_direct_connectivity(
                sid,
                "bob".into(),
                NatType::Cone,
                NatType::Cone,
                cand_b,
                peer_b.cert_sha256().to_string(),
                Duration::from_secs(3),
            )
            .await
            .expect("initial probe must succeed");
        b_task.await.unwrap().expect("responder punch must succeed");

        assert!(peer_a.has_live_peer_link("bob"));
        assert!(peer_b.has_live_peer_link("alice"));

        // Helper for reusing an existing link in either direction.
        async fn send_and_verify(
            sender: &P2pEngine,
            sender_id: &str,
            sender_rx: &mut mpsc::UnboundedReceiver<P2pEvent>,
            receiver: &P2pEngine,
            receiver_id: &str,
            receiver_rx: &mut mpsc::UnboundedReceiver<P2pEvent>,
            path: PathBuf,
            name: &str,
            expected: &[u8],
        ) {
            let tid = uuid::Uuid::new_v4().to_string();
            let s_eng = sender.clone();
            let s_tid = tid.clone();
            let s_uid = sender_id.to_string();
            let r_uid = receiver_id.to_string();
            let fname = name.to_string();
            let fsize = expected.len() as u64;
            let send_task = tokio::spawn(async move {
                s_eng
                    .send_file_on_existing_link(
                        s_tid,
                        s_uid,
                        r_uid,
                        path,
                        fname,
                        fsize,
                        String::new(),
                        Duration::from_secs(2),
                    )
                    .await
            });

            let mut saved = None;
            while let Ok(Some(ev)) =
                tokio::time::timeout(Duration::from_secs(5), receiver_rx.recv()).await
            {
                match ev {
                    P2pEvent::IncomingFileOffer { transfer_id, .. } if transfer_id == tid => {
                        assert!(receiver.respond_incoming_file(&transfer_id, true).await);
                    }
                    P2pEvent::TransferCompleted {
                        transfer_id,
                        saved_path,
                        ..
                    } if transfer_id == tid => {
                        saved = saved_path;
                        break;
                    }
                    P2pEvent::TransferFailed { reason, .. } => {
                        panic!("transfer {name} failed on receiver: {reason}");
                    }
                    _ => {}
                }
            }
            send_task
                .await
                .unwrap()
                .expect("send_file_on_existing_link must succeed without re-punching");

            let mut sender_ok = false;
            while let Ok(Some(ev)) =
                tokio::time::timeout(Duration::from_secs(3), sender_rx.recv()).await
            {
                if matches!(ev, P2pEvent::TransferCompleted { transfer_id, .. } if transfer_id == tid)
                {
                    sender_ok = true;
                    break;
                }
            }
            assert!(sender_ok, "sender must receive completion ack for {name}");
            assert_eq!(tokio::fs::read(saved.unwrap()).await.unwrap(), expected);
        }

        // 2. Send 2 files A -> B over the SAME persistent link.
        send_and_verify(
            &peer_a,
            "alice",
            &mut rx_a,
            &peer_b,
            "bob",
            &mut rx_b,
            file1,
            "f1.bin",
            &payload1,
        )
        .await;
        send_and_verify(
            &peer_a,
            "alice",
            &mut rx_a,
            &peer_b,
            "bob",
            &mut rx_b,
            file2,
            "f2.bin",
            &payload2,
        )
        .await;

        // 3. Send 1 file B -> A (reverse direction!) over the SAME persistent link.
        send_and_verify(
            &peer_b,
            "bob",
            &mut rx_b,
            &peer_a,
            "alice",
            &mut rx_a,
            file3,
            "f3_reverse.bin",
            &payload3,
        )
        .await;

        // 4. Cancel a file mid-stream A -> B and verify the persistent link STILL survives!
        {
            let tid_c = uuid::Uuid::new_v4().to_string();
            let a_eng = peer_a.clone();
            let tid_send = tid_c.clone();
            let send_cancel = tokio::spawn(async move {
                a_eng
                    .send_file_on_existing_link(
                        tid_send,
                        "alice".into(),
                        "bob".into(),
                        big_cancel,
                        "big_cancel.bin".into(),
                        big_size,
                        String::new(),
                        Duration::from_secs(2),
                    )
                    .await
            });

            let mut triggered = false;
            let mut r_cancelled = false;
            while let Ok(Some(ev)) =
                tokio::time::timeout(Duration::from_secs(5), rx_b.recv()).await
            {
                match ev {
                    P2pEvent::IncomingFileOffer { transfer_id, .. } if transfer_id == tid_c => {
                        assert!(peer_b.respond_incoming_file(&transfer_id, true).await);
                    }
                    P2pEvent::TransferAccepted { transfer_id, .. }
                    | P2pEvent::TransferProgress { transfer_id, .. }
                        if transfer_id == tid_c && !triggered =>
                    {
                        triggered = true;
                        tokio::time::sleep(Duration::from_millis(10)).await;
                        peer_a.cancel_transfer(&tid_c).await;
                    }
                    P2pEvent::TransferCancelled { transfer_id, .. } if transfer_id == tid_c => {
                        r_cancelled = true;
                        break;
                    }
                    P2pEvent::TransferFailed { reason, .. } => {
                        panic!("mid-stream cancel on persistent link failed: {reason}");
                    }
                    _ => {}
                }
            }
            assert!(r_cancelled, "receiver must observe cancellation");
            send_cancel.await.unwrap().expect("cancel returns Ok");
            assert!(
                peer_a.has_live_peer_link("bob"),
                "sender persistent link must stay alive after stream cancel"
            );
            assert!(
                peer_b.has_live_peer_link("alice"),
                "receiver persistent link must stay alive after stream cancel"
            );
            while rx_a.try_recv().is_ok() {}
            while rx_b.try_recv().is_ok() {}
        }

        // 5. Send another file A -> B on the surviving persistent link!
        send_and_verify(
            &peer_a,
            "alice",
            &mut rx_a,
            &peer_b,
            "bob",
            &mut rx_b,
            file4,
            "f4_after_cancel.bin",
            &payload4,
        )
        .await;

        // 6. Simulate NAT block on B -> A must detect dead link quickly & return NoLiveLink.
        peer_b.set_simulate_nat_block(true);
        let res = peer_a
            .send_file_on_existing_link(
                uuid::Uuid::new_v4().to_string(),
                "alice".into(),
                "bob".into(),
                dir_a.join("f1.bin"),
                "f1.bin".into(),
                payload1.len() as u64,
                String::new(),
                Duration::from_millis(600),
            )
            .await;
        assert_eq!(res, Err(ExistingLinkUnavailable::NoLiveLink));
        assert!(!peer_a.has_live_peer_link("bob"));

        let _ = tokio::fs::remove_dir_all(&tmp).await;
    }

    #[tokio::test]
    async fn persistent_link_works_over_ephemeral_birthday_attack_socket_both_directions() {
        let tmp = std::env::temp_dir().join(format!(
            "chat_sym_persistent_{}",
            uuid::Uuid::new_v4()
        ));
        let dir_office = tmp.join("office");
        let dir_home = tmp.join("home");
        tokio::fs::create_dir_all(&dir_office).await.unwrap();
        tokio::fs::create_dir_all(&dir_home).await.unwrap();

        let file_a = dir_office.join("o1.bin");
        let payload_a: Vec<u8> = (0..(96 * 1024)).map(|i| ((i * 5) % 256) as u8).collect();
        tokio::fs::write(&file_a, &payload_a).await.unwrap();

        let file_b = dir_home.join("h1.bin");
        let payload_b: Vec<u8> = (0..(80 * 1024)).map(|i| ((i * 11) % 256) as u8).collect();
        tokio::fs::write(&file_b, &payload_b).await.unwrap();

        let home_pinholes: punch::ConePinholes = Arc::new(std::sync::Mutex::new(HashSet::new()));
        let (office, mut rx_office) = P2pEngine::start_with_options(
            "127.0.0.1:0".parse().unwrap(),
            None,
            None,
            false,
            None,
            dir_office.clone(),
        )
        .unwrap();
        let (home, mut rx_home) = P2pEngine::start_with_options(
            "127.0.0.1:0".parse().unwrap(),
            None,
            None,
            false,
            Some(home_pinholes.clone()),
            dir_home.clone(),
        )
        .unwrap();

        let home_real_addr = home.local_addr();
        let fake_office_stun = SocketAddr::new(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), 12345);
        let office_cands = vec![CandidateAddr {
            addr: fake_office_stun,
            kind: CandidateKind::ServerReflexive,
        }];
        let home_cands = vec![CandidateAddr {
            addr: home_real_addr,
            kind: CandidateKind::ServerReflexive,
        }];
        let ephem_band = Some((32768u16, 65535u16));

        // 1. Punch ONCE via Phase 3 Birthday Attack (Office -> Home).
        let sid = uuid::Uuid::new_v4().to_string();
        let home_params = PunchParams {
            session_id: sid.clone(),
            my_nat: NatType::Cone,
            peer_nat: NatType::SymmetricRandom,
            peer_candidates: office_cands,
            is_initiator: false,
            total_timeout: Duration::from_secs(18),
            birthday_socket_count: 192,
            spray_port_range: ephem_band,
            cone_pinholes: Some(home_pinholes),
        };
        let office_params = PunchParams {
            session_id: sid,
            my_nat: NatType::SymmetricRandom,
            peer_nat: NatType::Cone,
            peer_candidates: home_cands,
            is_initiator: true,
            total_timeout: Duration::from_secs(18),
            birthday_socket_count: 192,
            spray_port_range: ephem_band,
            cone_pinholes: None,
        };

        let home_c = home.clone();
        let t_home = tokio::spawn(async move {
            home_c
                .respond_hole_punch_with_params("office".into(), home_params)
                .await
        });
        let office_c = office.clone();
        let home_cert = home.cert_sha256().to_string();
        let tid1 = uuid::Uuid::new_v4().to_string();
        let src1 = file_a.clone();
        let len1 = payload_a.len() as u64;
        let t_office = tokio::spawn(async move {
            office_c
                .send_file_direct_with_params(
                    tid1,
                    "office".into(),
                    "home".into(),
                    office_params,
                    home_cert,
                    src1,
                    "o1.bin".into(),
                    len1,
                    String::new(),
                )
                .await;
        });

        let mut saved1 = None;
        while let Ok(Some(ev)) =
            tokio::time::timeout(Duration::from_secs(22), rx_home.recv()).await
        {
            match ev {
                P2pEvent::IncomingFileOffer { transfer_id, .. } => {
                    assert!(home.respond_incoming_file(&transfer_id, true).await);
                }
                P2pEvent::TransferCompleted { saved_path, .. } => {
                    saved1 = saved_path;
                    break;
                }
                P2pEvent::TransferFailed { reason, .. } => panic!("dir1 failed: {reason}"),
                _ => {}
            }
        }
        let punch = t_home.await.unwrap().expect("birthday punch must succeed");
        assert_eq!(punch.strategy, PunchStrategy::BirthdayAttack);
        t_office.await.unwrap();
        assert_eq!(tokio::fs::read(saved1.unwrap()).await.unwrap(), payload_a);

        // Give home's event loop a tick if needed; both sides must keep the ephemeral link alive!
        assert!(office.has_live_peer_link("home"));
        assert!(home.has_live_peer_link("office"));

        while rx_office.try_recv().is_ok() {}
        while rx_home.try_recv().is_ok() {}

        // 2. Reuse ephemeral socket link Office -> Home (NO re-punching!).
        let tid2 = uuid::Uuid::new_v4().to_string();
        let o_eng = office.clone();
        let t2 = tid2.clone();
        let f2 = file_a.clone();
        let len2 = payload_a.len() as u64;
        let s2 = tokio::spawn(async move {
            o_eng
                .send_file_on_existing_link(
                    t2,
                    "office".into(),
                    "home".into(),
                    f2,
                    "o2_reused.bin".into(),
                    len2,
                    String::new(),
                    Duration::from_secs(2),
                )
                .await
        });
        let mut saved2 = None;
        while let Ok(Some(ev)) =
            tokio::time::timeout(Duration::from_secs(5), rx_home.recv()).await
        {
            match ev {
                P2pEvent::IncomingFileOffer { transfer_id, .. } if transfer_id == tid2 => {
                    assert!(home.respond_incoming_file(&transfer_id, true).await);
                }
                P2pEvent::TransferCompleted {
                    transfer_id,
                    saved_path,
                    ..
                } if transfer_id == tid2 => {
                    saved2 = saved_path;
                    break;
                }
                P2pEvent::TransferFailed { reason, .. } => panic!("reused o2 failed: {reason}"),
                _ => {}
            }
        }
        s2.await.unwrap().expect("reused Office->Home must succeed");
        assert_eq!(tokio::fs::read(saved2.unwrap()).await.unwrap(), payload_a);

        // 3. Reuse ephemeral socket link Home -> Office (reverse direction, NO re-punching!).
        let tid3 = uuid::Uuid::new_v4().to_string();
        let h_eng = home.clone();
        let t3 = tid3.clone();
        let f3 = file_b.clone();
        let len3 = payload_b.len() as u64;
        let s3 = tokio::spawn(async move {
            h_eng
                .send_file_on_existing_link(
                    t3,
                    "home".into(),
                    "office".into(),
                    f3,
                    "h1_reused.bin".into(),
                    len3,
                    String::new(),
                    Duration::from_secs(2),
                )
                .await
        });
        let mut saved3 = None;
        while let Ok(Some(ev)) =
            tokio::time::timeout(Duration::from_secs(5), rx_office.recv()).await
        {
            match ev {
                P2pEvent::IncomingFileOffer { transfer_id, .. } if transfer_id == tid3 => {
                    assert!(office.respond_incoming_file(&transfer_id, true).await);
                }
                P2pEvent::TransferCompleted {
                    transfer_id,
                    saved_path,
                    ..
                } if transfer_id == tid3 => {
                    saved3 = saved_path;
                    break;
                }
                P2pEvent::TransferFailed { reason, .. } => panic!("reused h1 failed: {reason}"),
                _ => {}
            }
        }
        s3.await.unwrap().expect("reused Home->Office must succeed");
        assert_eq!(tokio::fs::read(saved3.unwrap()).await.unwrap(), payload_b);

        let _ = tokio::fs::remove_dir_all(&tmp).await;
    }
}
