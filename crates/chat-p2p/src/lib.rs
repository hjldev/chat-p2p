pub mod cert;
pub mod mux_socket;
pub mod punch;
pub mod stun;
pub mod transfer;

use anyhow::{Context, Result, anyhow};
use cert::{P2P_SERVER_NAME, PeerIdentity, build_pinned_client_config};
use chat_protocol::{CandidateAddr, UdpControlPacket};
use mux_socket::MuxUdpSocket;
use punch::{PunchFeedback, PunchSessionMap, PunchSuccess, run_udp_hole_punch};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use stun::{StunWaiterMap, gather_candidates};
use tokio::net::UdpSocket;
use tokio::sync::{Mutex, RwLock, mpsc, oneshot};
use transfer::{
    DirectStreamHeader, DirectStreamReply, TransferCompleteAck, read_json_frame,
    receive_file_from_peer, stream_file_to_peer, write_json_frame,
};

/// Events emitted by the P2P engine to the chat client / UI layer.
#[derive(Debug, Clone)]
pub enum P2pEvent {
    /// Reflexive NAT address updated from STUN.
    StunUpdated {
        reflexive_addr: Option<SocketAddr>,
        local_addr: SocketAddr,
    },
    /// A direct P2P QUIC link was established with a peer (after NAT hole punching).
    DirectLinkEstablished {
        session_id: String,
        peer_user_id: String,
        peer_addr: SocketAddr,
        rtt_ms: u32,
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
    stun_waiters: StunWaiterMap,
    punch_sessions: PunchSessionMap,
    simulate_nat_block: Arc<AtomicBool>,
    downloads_dir: PathBuf,
    event_tx: mpsc::UnboundedSender<P2pEvent>,
    /// Receiver user accept/reject oneshot decisions keyed by `transfer_id`.
    incoming_decisions: Mutex<HashMap<String, oneshot::Sender<bool>>>,
}

impl P2pEngine {
    /// Start a P2P engine bound to `bind_addr` (usually `0.0.0.0:0`).
    /// Spawns background UDP control dispatcher and QUIC direct-stream acceptor.
    pub fn start(
        bind_addr: SocketAddr,
        stun_server: Option<SocketAddr>,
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
        let mux = Arc::new(MuxUdpSocket::new(
            socket.clone(),
            ctrl_tx,
            simulate_nat_block.clone(),
        ));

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
            stun_waiters: Arc::new(Mutex::new(HashMap::new())),
            punch_sessions: Arc::new(Mutex::new(HashMap::new())),
            simulate_nat_block,
            downloads_dir,
            event_tx,
            incoming_decisions: Mutex::new(HashMap::new()),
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

    pub async fn set_stun_server(&self, stun_server: Option<SocketAddr>) {
        *self.inner.stun_server.write().await = stun_server;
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

    /// Discover our STUN reflexive public address + local LAN + loopback candidates.
    pub async fn discover_candidates(&self) -> Vec<CandidateAddr> {
        let stun_server = *self.inner.stun_server.read().await;
        let (candidates, reflexive) = gather_candidates(
            &self.inner.socket,
            stun_server,
            &self.inner.stun_waiters,
            Duration::from_millis(600),
        )
        .await;
        let _ = self.inner.event_tx.send(P2pEvent::StunUpdated {
            reflexive_addr: reflexive,
            local_addr: self.inner.local_addr,
        });
        candidates
    }

    /// Run simultaneous UDP hole punching toward `peer_candidates`.
    pub async fn punch_hole(
        &self,
        session_id: &str,
        peer_candidates: &[CandidateAddr],
        timeout: Duration,
    ) -> Result<PunchSuccess, String> {
        run_udp_hole_punch(
            self.inner.socket.clone(),
            self.inner.punch_sessions.clone(),
            self.inner.simulate_nat_block.clone(),
            session_id,
            peer_candidates,
            timeout,
        )
        .await
    }

    /// Establish a direct, TLS-pinned QUIC connection to a hole-punched peer address.
    pub async fn connect_direct_quic(
        &self,
        peer_addr: SocketAddr,
        peer_cert_sha256: &str,
        timeout: Duration,
    ) -> Result<quinn::Connection> {
        if self.is_simulate_nat_block() {
            return Err(anyhow!("本地已启用模拟无法直连（对称型 NAT 阻断）"));
        }
        let client_cfg = build_pinned_client_config(peer_cert_sha256)?;
        let connecting = self
            .inner
            .endpoint
            .connect_with(client_cfg, peer_addr, P2P_SERVER_NAME)
            .context("initiate QUIC connection")?;
        let conn = tokio::time::timeout(timeout, connecting)
            .await
            .map_err(|_| anyhow!("P2P QUIC 握手超时，无法直连"))?
            .context("P2P QUIC 握手失败")?;
        Ok(conn)
    }

    /// Run a full direct connectivity probe (hole punch + QUIC TLS handshake + Probe round-trip).
    pub async fn probe_direct_connectivity(
        &self,
        session_id: String,
        peer_user_id: String,
        peer_candidates: Vec<CandidateAddr>,
        peer_cert_sha256: String,
        timeout: Duration,
    ) -> Result<PunchSuccess, String> {
        let punched = self
            .punch_hole(&session_id, &peer_candidates, timeout)
            .await?;

        let conn = self
            .connect_direct_quic(punched.peer_addr, &peer_cert_sha256, Duration::from_secs(3))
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
            Duration::from_secs(3),
            read_json_frame(&mut recv),
        )
        .await
        .map_err(|_| "等待对方直连探测确认超时".to_string())?
        .map_err(|e| format!("解析直连探测响应失败: {e}"))?;

        match reply {
            DirectStreamReply::ProbeOk => {
                let _ = self.inner.event_tx.send(P2pEvent::DirectLinkEstablished {
                    session_id,
                    peer_user_id,
                    peer_addr: punched.peer_addr,
                    rtt_ms: punched.rtt_ms,
                });
                conn.close(0u32.into(), b"probe-ok");
                Ok(punched)
            }
            _ => Err("对方未确认直连探测".to_string()),
        }
    }

    /// Execute the sender side of a P2P direct file transfer:
    /// 1. Simultaneous UDP hole punch
    /// 2. Verified pinned-cert QUIC direct handshake
    /// 3. Offer file metadata over QUIC stream -> wait for receiver Accept/Reject
    /// 4. Stream file directly P2P (zero bytes through server!) -> verify receiver SHA-256 ack
    #[allow(clippy::too_many_arguments)]
    pub async fn send_file_direct(
        &self,
        session_id: String,
        transfer_id: String,
        from_user_id: String,
        peer_user_id: String,
        peer_candidates: Vec<CandidateAddr>,
        peer_cert_sha256: String,
        file_path: PathBuf,
        file_name: String,
        file_size: u64,
        file_sha256: String,
        punch_timeout: Duration,
    ) {
        let punched = match self
            .punch_hole(&session_id, &peer_candidates, punch_timeout)
            .await
        {
            Ok(p) => p,
            Err(reason) => {
                let _ = self.inner.event_tx.send(P2pEvent::TransferFailed {
                    transfer_id,
                    peer_user_id,
                    reason,
                });
                return;
            }
        };

        let conn = match self
            .connect_direct_quic(punched.peer_addr, &peer_cert_sha256, Duration::from_secs(4))
            .await
        {
            Ok(c) => c,
            Err(e) => {
                let _ = self.inner.event_tx.send(P2pEvent::TransferFailed {
                    transfer_id,
                    peer_user_id,
                    reason: format!("P2P 直连握手失败（无法直接传输文件）: {e}"),
                });
                return;
            }
        };

        let _ = self.inner.event_tx.send(P2pEvent::DirectLinkEstablished {
            session_id: session_id.clone(),
            peer_user_id: peer_user_id.clone(),
            peer_addr: punched.peer_addr,
            rtt_ms: punched.rtt_ms,
        });

        let (mut send, mut recv) = match conn.open_bi().await {
            Ok(s) => s,
            Err(e) => {
                let _ = self.inner.event_tx.send(P2pEvent::TransferFailed {
                    transfer_id,
                    peer_user_id,
                    reason: format!("创建 QUIC 文件流失败: {e}"),
                });
                return;
            }
        };

        let header = DirectStreamHeader::FileOffer {
            session_id,
            transfer_id: transfer_id.clone(),
            from_user_id,
            file_name,
            file_size,
            file_sha256,
        };
        if let Err(e) = write_json_frame(&mut send, &header).await {
            let _ = self.inner.event_tx.send(P2pEvent::TransferFailed {
                transfer_id,
                peer_user_id,
                reason: format!("发送文件元数据失败: {e}"),
            });
            return;
        }

        // Wait up to 5 minutes for the receiver to click "接收文件" or "拒绝".
        let reply: DirectStreamReply = match tokio::time::timeout(
            Duration::from_secs(300),
            read_json_frame(&mut recv),
        )
        .await
        {
            Ok(Ok(r)) => r,
            Ok(Err(e)) => {
                let _ = self.inner.event_tx.send(P2pEvent::TransferFailed {
                    transfer_id,
                    peer_user_id,
                    reason: format!("等待对方确认时连接中断: {e}"),
                });
                return;
            }
            Err(_) => {
                let _ = self.inner.event_tx.send(P2pEvent::TransferFailed {
                    transfer_id,
                    peer_user_id,
                    reason: "对方长时间未响应文件接收请求，传输已取消".to_string(),
                });
                return;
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
                let _ = self.inner.event_tx.send(P2pEvent::TransferRejected {
                    transfer_id,
                    peer_user_id,
                    reason,
                });
                conn.close(0u32.into(), b"rejected");
                return;
            }
            DirectStreamReply::ProbeOk => {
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
        if let Err(e) = stream_file_to_peer(&mut send, &file_path, file_size, |sent, speed_bps| {
            let _ = event_tx.send(P2pEvent::TransferProgress {
                transfer_id: tid_prog.clone(),
                peer_user_id: pid_prog.clone(),
                transferred_bytes: sent,
                total_bytes: file_size,
                speed_bps,
            });
        })
        .await
        {
            let _ = self.inner.event_tx.send(P2pEvent::TransferFailed {
                transfer_id,
                peer_user_id,
                reason: format!("直连发送文件中断: {e}"),
            });
            return;
        }

        // Wait for receiver's SHA-256 verification ack.
        match tokio::time::timeout(Duration::from_secs(30), read_json_frame::<TransferCompleteAck>(&mut recv)).await {
            Ok(Ok(ack)) if ack.verified => {
                let _ = self.inner.event_tx.send(P2pEvent::TransferCompleted {
                    transfer_id,
                    peer_user_id,
                    saved_path: None,
                });
            }
            Ok(Ok(ack)) => {
                let _ = self.inner.event_tx.send(P2pEvent::TransferFailed {
                    transfer_id,
                    peer_user_id,
                    reason: format!("对方文件校验失败: {}", ack.message),
                });
            }
            Ok(Err(e)) => {
                let _ = self.inner.event_tx.send(P2pEvent::TransferFailed {
                    transfer_id,
                    peer_user_id,
                    reason: format!("等待对方完成确认失败: {e}"),
                });
            }
            Err(_) => {
                let _ = self.inner.event_tx.send(P2pEvent::TransferFailed {
                    transfer_id,
                    peer_user_id,
                    reason: "等待对方校验确认超时".to_string(),
                });
            }
        }

        conn.close(0u32.into(), b"done");
    }

    /// Resolve a receiver's Accept / Reject button click for an incoming direct file offer.
    pub async fn respond_incoming_file(&self, transfer_id: &str, accept: bool) -> bool {
        if let Some(tx) = self.inner.incoming_decisions.lock().await.remove(transfer_id) {
            tx.send(accept).is_ok()
        } else {
            false
        }
    }

    fn spawn_control_dispatcher(&self, mut ctrl_rx: mpsc::UnboundedReceiver<(SocketAddr, Vec<u8>)>) {
        let inner = self.inner.clone();
        tokio::spawn(async move {
            while let Some((src, data)) = ctrl_rx.recv().await {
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
                            // Drop incoming P2P punch packets when simulating blocked NAT.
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
                    UdpControlPacket::StunRequest { .. } => {
                        // Clients do not serve STUN requests.
                    }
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
                        tokio::spawn(async move {
                            handle_incoming_stream(inner_stream, peer_addr, send, recv).await;
                        });
                    }
                });
            }
        });
    }
}

async fn handle_incoming_stream(
    inner: Arc<P2pInner>,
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

            let accepted = match tokio::time::timeout(Duration::from_secs(300), dec_rx).await {
                Ok(Ok(true)) => true,
                _ => false,
            };
            inner.incoming_decisions.lock().await.remove(&transfer_id);

            if !accepted {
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
                return;
            }

            if let Err(e) = write_json_frame(&mut send, &DirectStreamReply::Accepted).await {
                let _ = inner.event_tx.send(P2pEvent::TransferFailed {
                    transfer_id,
                    peer_user_id: from_user_id,
                    reason: format!("回复接收确认失败: {e}"),
                });
                return;
            }

            let event_tx = inner.event_tx.clone();
            let tid_prog = transfer_id.clone();
            let pid_prog = from_user_id.clone();
            match receive_file_from_peer(
                &mut recv,
                &inner.downloads_dir,
                &file_name,
                file_size,
                &file_sha256,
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
                Err(e) => {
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

    #[tokio::test]
    async fn direct_hole_punch_and_file_transfer_and_blocked_nat_fallback() {
        let tmp = std::env::temp_dir().join(format!("chat_p2p_test_{}", uuid::Uuid::new_v4()));
        let dir_a = tmp.join("a");
        let dir_b = tmp.join("b");
        tokio::fs::create_dir_all(&dir_a).await.unwrap();
        tokio::fs::create_dir_all(&dir_b).await.unwrap();

        // Create a 512 KB sample file to send directly over QUIC.
        let src_file = dir_a.join("demo_report.bin");
        let payload: Vec<u8> = (0..(512 * 1024)).map(|i| (i % 251) as u8).collect();
        tokio::fs::write(&src_file, &payload).await.unwrap();
        let (file_size, file_sha256) = compute_file_sha256(&src_file).await.unwrap();

        let (peer_a, mut rx_a) =
            P2pEngine::start("127.0.0.1:0".parse().unwrap(), None, dir_a.clone()).unwrap();
        let (peer_b, mut rx_b) =
            P2pEngine::start("127.0.0.1:0".parse().unwrap(), None, dir_b.clone()).unwrap();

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

        // Receiver auto-accepts once IncomingFileOffer arrives over direct QUIC.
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

        // 2. Now simulate strict Symmetric NAT block on Peer B -> direct file transfer MUST FAIL!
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
}
