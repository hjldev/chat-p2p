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
    PunchFeedback, PunchParams, PunchSessionMap, PunchStrategy, PunchSuccess,
    run_progressive_hole_punch,
};
use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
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
        );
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
    }

    pub fn is_simulate_nat_block(&self) -> bool {
        self.inner.simulate_nat_block.load(Ordering::Relaxed)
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
        let event_tx = self.inner.event_tx.clone();
        run_progressive_hole_punch(
            self.inner.socket.clone(),
            self.inner.punch_sessions.clone(),
            self.inner.simulate_nat_block.clone(),
            params,
            move |stage| {
                let _ = event_tx.send(P2pEvent::PunchProgress {
                    peer_user_id: peer_user_id.clone(),
                    stage,
                });
            },
        )
        .await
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
        let sid_bytes = session_id_to_bytes(&params.session_id);
        let punched = self.punch_hole_progressive(peer_user_id, params).await?;

        if let Some(win_sock) = punched.winning_socket.clone() {
            // Attach a session QUIC acceptor BEFORE notifying peer with PunchPong!
            let (ep, ctrl_handle) = self
                .create_ephemeral_quic_endpoint(win_sock.clone())
                .map_err(|e| format!("在命中端口上初始化 QUIC 服务端失败: {e}"))?;

            let inner = self.inner.clone();
            tokio::spawn(async move {
                let accept_res = tokio::time::timeout(Duration::from_secs(15), ep.accept()).await;
                if let Ok(Some(incoming)) = accept_res {
                    if let Ok(conn) = incoming.await {
                        let peer_addr = conn.remote_address();
                        while let Ok((send, recv)) = conn.accept_bi().await {
                            let inner_stream = inner.clone();
                            let conn_stream = conn.clone();
                            tokio::spawn(async move {
                                handle_incoming_stream(
                                    inner_stream,
                                    conn_stream,
                                    peer_addr,
                                    send,
                                    recv,
                                )
                                .await;
                            });
                        }
                    }
                }
                // Keep endpoint alive briefly for final close frames, then clean up.
                tokio::time::sleep(Duration::from_secs(2)).await;
                ep.close(0u32.into(), b"session-end");
                ctrl_handle.abort();
            });

            // Now send 4 staggered PunchPongs from the winning socket so the dialer starts QUIC!
            let peer_addr = punched.peer_addr;
            tokio::spawn(async move {
                for i in 0..4 {
                    let pong = UdpControlPacket::PunchPong {
                        session_id: sid_bytes,
                        nonce: rand::random(),
                        observed_addr: peer_addr,
                    }
                    .encode();
                    let _ = win_sock.send_to(&pong, peer_addr).await;
                    if i < 3 {
                        tokio::time::sleep(Duration::from_millis(35)).await;
                    }
                }
            });
        } else {
            // Main socket won; send a couple confirming PunchPongs just in case.
            let main_sock = self.inner.socket.clone();
            let peer_addr = punched.peer_addr;
            tokio::spawn(async move {
                for i in 0..2 {
                    let pong = UdpControlPacket::PunchPong {
                        session_id: sid_bytes,
                        nonce: rand::random(),
                        observed_addr: peer_addr,
                    }
                    .encode();
                    let _ = main_sock.send_to(&pong, peer_addr).await;
                    if i == 0 {
                        tokio::time::sleep(Duration::from_millis(35)).await;
                    }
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
            let conn = tokio::time::timeout(timeout, connecting)
                .await
                .map_err(|_| {
                    ctrl_handle.abort();
                    anyhow!("P2P QUIC 握手超时，无法直连")
                })?
                .map_err(|e| {
                    ctrl_handle.abort();
                    anyhow!("P2P QUIC 握手失败: {e}")
                })?;
            Ok((conn, Some((ep, ctrl_handle))))
        } else {
            let connecting = self
                .inner
                .endpoint
                .connect_with(client_cfg, punched.peer_addr, P2P_SERVER_NAME)
                .context("initiate QUIC connection")?;
            let conn = tokio::time::timeout(timeout, connecting)
                .await
                .map_err(|_| anyhow!("P2P QUIC 握手超时，无法直连"))?
                .context("P2P QUIC 握手失败")?;
            Ok((conn, None))
        }
    }

    fn create_ephemeral_quic_endpoint(
        &self,
        socket: Arc<UdpSocket>,
    ) -> Result<(quinn::Endpoint, tokio::task::JoinHandle<()>)> {
        let server_config = self.inner.identity.build_quinn_server_config()?;
        let (ctrl_tx, mut ctrl_rx) = mpsc::unbounded_channel::<(SocketAddr, Vec<u8>)>();
        let mux = Arc::new(MuxUdpSocket::new(
            socket.clone(),
            ctrl_tx,
            self.inner.simulate_nat_block.clone(),
        ));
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
            .connect_direct_quic_on(&punched, &peer_cert_sha256, Duration::from_secs(4))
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

        let reply: DirectStreamReply = tokio::time::timeout(
            Duration::from_secs(4),
            read_json_frame(&mut recv),
        )
        .await
        .map_err(|_| "等待对方直连探测确认超时".to_string())?
        .map_err(|e| format!("解析直连探测响应失败: {e}"))?;

        conn.close(0u32.into(), b"probe-ok");
        if let Some((ep, ctrl)) = ephemeral_guard {
            ep.close(0u32.into(), b"probe-ok");
            ctrl.abort();
        }

        match reply {
            DirectStreamReply::ProbeOk => {
                let _ = self.inner.event_tx.send(P2pEvent::DirectLinkEstablished {
                    session_id,
                    peer_user_id,
                    peer_addr: punched.peer_addr,
                    rtt_ms: punched.rtt_ms,
                    strategy: punched.strategy,
                });
                Ok(punched)
            }
            _ => Err("对方未确认直连探测".to_string()),
        }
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
        let cancel_code = quinn::VarInt::from_u32(QUIC_CANCEL_CODE);
        let mut cancel_rx = self.register_transfer_cancel(&transfer_id).await;
        if *cancel_rx.borrow() {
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
                self.clear_transfer_cancel(&transfer_id).await;
                let _ = self.inner.event_tx.send(P2pEvent::TransferCancelled {
                    transfer_id,
                    peer_user_id,
                    reason: "已取消发送".to_string(),
                });
                return;
            }
            res = self.connect_direct_quic_on(&punched, &peer_cert_sha256, Duration::from_secs(5)) => match res {
                Ok(c) => c,
                Err(e) => {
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

        let finish_cleanup = |conn: quinn::Connection,
                              ep_guard: Option<(quinn::Endpoint, tokio::task::JoinHandle<()>)>,
                              code: quinn::VarInt,
                              reason: &'static [u8]| {
            conn.close(code, reason);
            if let Some((ep, ctrl)) = ep_guard {
                ep.close(code, reason);
                ctrl.abort();
            }
        };

        // For local cancellation after sending reliable `RESET_STREAM` / `STOP_SENDING` frames,
        // keep the connection alive briefly (up to 300ms) so QUIC reliably delivers the cancel
        // error code to the peer without triggering a racey Stateless Reset on in-flight packets.
        let finish_cancel_graceful =
            |conn: quinn::Connection,
             ep_guard: Option<(quinn::Endpoint, tokio::task::JoinHandle<()>)>| {
                tokio::spawn(async move {
                    let _ = tokio::time::timeout(Duration::from_millis(300), conn.closed()).await;
                    conn.close(cancel_code, b"cancelled");
                    if let Some((ep, ctrl)) = ep_guard {
                        ep.close(cancel_code, b"cancelled");
                        ctrl.abort();
                    }
                });
            };

        if *cancel_rx.borrow() {
            finish_cleanup(conn, ephemeral_guard, cancel_code, b"cancelled");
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

        let (mut send, mut recv) = match conn.open_bi().await {
            Ok(s) => s,
            Err(e) => {
                self.clear_transfer_cancel(&transfer_id).await;
                let _ = self.inner.event_tx.send(P2pEvent::TransferFailed {
                    transfer_id,
                    peer_user_id,
                    reason: format!("创建 QUIC 文件流失败: {e}"),
                });
                finish_cleanup(conn, ephemeral_guard, 0u32.into(), b"open-err");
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
                finish_cancel_graceful(conn, ephemeral_guard);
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
            self.clear_transfer_cancel(&transfer_id).await;
            let _ = self.inner.event_tx.send(P2pEvent::TransferFailed {
                transfer_id,
                peer_user_id,
                reason: format!("发送文件元数据失败: {e}"),
            });
            finish_cleanup(conn, ephemeral_guard, 0u32.into(), b"hdr-err");
            return;
        }

        // Wait up to 5 minutes for the receiver to click "接收文件" or "拒绝" (or sender cancels).
        let reply: DirectStreamReply = tokio::select! {
            biased;
            _ = wait_cancelled(&mut cancel_rx) => {
                let _ = send.reset(cancel_code);
                let _ = recv.stop(cancel_code);
                finish_cancel_graceful(conn, ephemeral_guard);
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
                    finish_cleanup(conn, ephemeral_guard, cancel_code, b"peer-cancelled");
                    self.clear_transfer_cancel(&transfer_id).await;
                    let _ = self.inner.event_tx.send(P2pEvent::TransferCancelled {
                        transfer_id,
                        peer_user_id,
                        reason: "对方已取消接收".to_string(),
                    });
                    return;
                }
                Ok(Err(e)) => {
                    self.clear_transfer_cancel(&transfer_id).await;
                    let _ = self.inner.event_tx.send(P2pEvent::TransferFailed {
                        transfer_id,
                        peer_user_id,
                        reason: format!("等待对方确认时连接中断: {e}"),
                    });
                    finish_cleanup(conn, ephemeral_guard, 0u32.into(), b"reply-err");
                    return;
                }
                Err(_) => {
                    self.clear_transfer_cancel(&transfer_id).await;
                    let _ = self.inner.event_tx.send(P2pEvent::TransferFailed {
                        transfer_id,
                        peer_user_id,
                        reason: "对方长时间未响应文件接收请求，传输已取消".to_string(),
                    });
                    finish_cleanup(conn, ephemeral_guard, 0u32.into(), b"timeout");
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
                finish_cleanup(conn, ephemeral_guard, 0u32.into(), b"rejected");
                return;
            }
            DirectStreamReply::ProbeOk => {
                self.clear_transfer_cancel(&transfer_id).await;
                let _ = self.inner.event_tx.send(P2pEvent::TransferFailed {
                    transfer_id,
                    peer_user_id,
                    reason: "协议响应不匹配".to_string(),
                });
                finish_cleanup(conn, ephemeral_guard, 0u32.into(), b"proto-err");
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
                    finish_cancel_graceful(conn, ephemeral_guard);
                }
                StreamTransferError::PeerCancelled => {
                    let _ = self.inner.event_tx.send(P2pEvent::TransferCancelled {
                        transfer_id,
                        peer_user_id,
                        reason: "对方已取消接收".to_string(),
                    });
                    finish_cleanup(conn, ephemeral_guard, cancel_code, b"peer-cancelled");
                }
                StreamTransferError::Failed(e) => {
                    let _ = self.inner.event_tx.send(P2pEvent::TransferFailed {
                        transfer_id,
                        peer_user_id,
                        reason: format!("直连发送文件中断: {e}"),
                    });
                    finish_cleanup(conn, ephemeral_guard, 0u32.into(), b"stream-err");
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
                finish_cancel_graceful(conn, ephemeral_guard);
            }
            ack_res = tokio::time::timeout(
                Duration::from_secs(30),
                read_json_frame::<TransferCompleteAck>(&mut recv),
            ) => {
                match ack_res {
                    Ok(Ok(ack)) if ack.verified => {
                        let _ = self.inner.event_tx.send(P2pEvent::TransferCompleted {
                            transfer_id: transfer_id.clone(),
                            peer_user_id,
                            saved_path: None,
                        });
                        finish_cleanup(conn, ephemeral_guard, 0u32.into(), b"done");
                    }
                    Ok(Ok(ack)) => {
                        let _ = self.inner.event_tx.send(P2pEvent::TransferFailed {
                            transfer_id: transfer_id.clone(),
                            peer_user_id,
                            reason: format!("对方文件校验失败: {}", ack.message),
                        });
                        finish_cleanup(conn, ephemeral_guard, 0u32.into(), b"verify-err");
                    }
                    Ok(Err(e)) if is_peer_cancel_error(&e) => {
                        let _ = self.inner.event_tx.send(P2pEvent::TransferCancelled {
                            transfer_id: transfer_id.clone(),
                            peer_user_id,
                            reason: "对方已取消接收".to_string(),
                        });
                        finish_cleanup(conn, ephemeral_guard, cancel_code, b"peer-cancelled");
                    }
                    Ok(Err(e)) => {
                        let _ = self.inner.event_tx.send(P2pEvent::TransferFailed {
                            transfer_id: transfer_id.clone(),
                            peer_user_id,
                            reason: format!("等待对方完成确认失败: {e}"),
                        });
                        finish_cleanup(conn, ephemeral_guard, 0u32.into(), b"ack-err");
                    }
                    Err(_) => {
                        let _ = self.inner.event_tx.send(P2pEvent::TransferFailed {
                            transfer_id: transfer_id.clone(),
                            peer_user_id,
                            reason: "等待对方校验确认超时".to_string(),
                        });
                        finish_cleanup(conn, ephemeral_guard, 0u32.into(), b"ack-timeout");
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
                            tracing::debug!("incoming QUIC connection failed: {}", e);
                            return;
                        }
                    };
                    let peer_addr = conn.remote_address();
                    while let Ok((send, recv)) = conn.accept_bi().await {
                        let inner_stream = inner_conn.clone();
                        let conn_stream = conn.clone();
                        tokio::spawn(async move {
                            handle_incoming_stream(
                                inner_stream,
                                conn_stream,
                                peer_addr,
                                send,
                                recv,
                            )
                            .await;
                        });
                    }
                });
            }
        });
    }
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

async fn handle_incoming_stream(
    inner: Arc<P2pInner>,
    conn: quinn::Connection,
    peer_addr: SocketAddr,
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
        DirectStreamHeader::Probe { .. } => {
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
                        conn.close(cancel_code, b"peer-cancelled");
                        let _ = inner.event_tx.send(P2pEvent::TransferCancelled {
                            transfer_id,
                            peer_user_id: from_user_id,
                            reason: "对方已取消发送".to_string(),
                        });
                    } else {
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
                    tokio::spawn(async move {
                        let _ = tokio::time::timeout(Duration::from_millis(300), conn.closed()).await;
                        conn.close(cancel_code, b"cancelled");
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
                conn.close(cancel_code, b"cancelled");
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
                    tokio::spawn(async move {
                        let _ = tokio::time::timeout(Duration::from_millis(300), conn.closed()).await;
                        conn.close(cancel_code, b"cancelled");
                    });
                }
                Err(StreamTransferError::PeerCancelled) => {
                    clear_transfer_cancel_inner(&inner, &transfer_id).await;
                    let _ = send.reset(cancel_code);
                    conn.close(cancel_code, b"peer-cancelled");
                    let _ = inner.event_tx.send(P2pEvent::TransferCancelled {
                        transfer_id,
                        peer_user_id: from_user_id,
                        reason: "对方已取消发送".to_string(),
                    });
                }
                Err(StreamTransferError::Failed(e)) => {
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
}
