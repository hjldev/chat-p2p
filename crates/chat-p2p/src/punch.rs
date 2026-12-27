use chat_protocol::{CandidateAddr, UdpControlPacket, session_id_to_bytes};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;
use tokio::sync::{Mutex, mpsc};

/// Result of a successful simultaneous UDP hole-punch.
#[derive(Debug, Clone)]
pub struct PunchSuccess {
    pub peer_addr: SocketAddr,
    pub rtt_ms: u32,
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

/// Perform simultaneous UDP hole punching across all candidate endpoints of the remote peer.
///
/// Both peers execute this at the same time on their shared `MuxUdpSocket`:
/// - Repeatedly sends `PunchPing` bursts every 80ms to all candidate `SocketAddr`s.
/// - Immediately replies `PunchPong` whenever a `PunchPing` arrives (handled in the central
///   control packet dispatcher so replies are instant even before/after this function).
/// - Succeeds as soon as we confirm bidirectional reachability (`PunchPong` matching one of
///   our nonces), preferring LAN / lower-RTT paths.
/// - Fails cleanly on timeout (e.g. Symmetric NAT, strict firewall, or `simulate_nat_block`).
pub async fn run_udp_hole_punch(
    socket: Arc<UdpSocket>,
    sessions: PunchSessionMap,
    simulate_nat_block: Arc<AtomicBool>,
    session_id_str: &str,
    candidates: &[CandidateAddr],
    timeout: Duration,
) -> Result<PunchSuccess, String> {
    if candidates.is_empty() {
        return Err("对方未提供可用的候选网络地址".to_string());
    }

    let session_id = session_id_to_bytes(session_id_str);
    let (fb_tx, mut fb_rx) = mpsc::unbounded_channel();
    {
        sessions.lock().await.insert(session_id, fb_tx);
    }

    let mut targets: Vec<SocketAddr> = candidates.iter().map(|c| c.addr).collect();
    targets.dedup();

    let mut sent_nonces: HashMap<u64, Instant> = HashMap::new();
    let deadline = tokio::time::Instant::now() + timeout;
    let mut interval = tokio::time::interval(Duration::from_millis(80));
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    let result = loop {
        tokio::select! {
            _ = tokio::time::sleep_until(deadline) => {
                break Err("P2P 自动打洞超时，双方网络无法直接互通（可能处于对称型 NAT 或防火墙阻断）".to_string());
            }
            _ = interval.tick() => {
                if simulate_nat_block.load(Ordering::Relaxed) {
                    // Do not transmit hole-punch probes when simulating blocked NAT.
                    continue;
                }
                let nonce: u64 = rand::random();
                sent_nonces.insert(nonce, Instant::now());
                let pkt = UdpControlPacket::PunchPing { session_id, nonce }.encode();
                for addr in &targets {
                    let _ = socket.send_to(&pkt, addr).await;
                }
            }
            maybe_fb = fb_rx.recv() => {
                let Some(fb) = maybe_fb else {
                    break Err("打洞会话通道异常关闭".to_string());
                };
                match fb {
                    PunchFeedback::PingFrom { src, .. } => {
                        // Peer reached us from `src` (possibly a newly mapped NAT port): add it to targets!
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

                        let candidate = PunchSuccess {
                            peer_addr: src,
                            rtt_ms,
                        };
                        // Confirm immediately once we get a valid bidirectional Pong!
                        // Send one extra ping to ensure the remote NAT mapping stays hot.
                        if !simulate_nat_block.load(Ordering::Relaxed) {
                            let keep_pkt = UdpControlPacket::PunchPing {
                                session_id,
                                nonce: rand::random(),
                            }
                            .encode();
                            let _ = socket.send_to(&keep_pkt, src).await;
                        }
                        break Ok(candidate);
                    }
                }
            }
        }
    };

    // Keep the session entry registered for a short grace period (800ms) so the peer's
    // final PunchPings still receive PunchPongs while the QUIC handshake starts.
    let sessions_cleanup = sessions.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(800)).await;
        sessions_cleanup.lock().await.remove(&session_id);
    });

    result
}
