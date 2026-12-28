use chat_protocol::is_non_quic_control_packet;
use quinn::udp::{RecvMeta, Transmit};
use quinn::{AsyncUdpSocket, UdpPoller};
use std::collections::HashSet;
use std::io::{self, IoSliceMut};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use tokio::io::ReadBuf;
use tokio::net::UdpSocket;
use tokio::sync::mpsc;

/// A single OS UDP socket multiplexed between:
/// 1. Our lightweight binary control datagrams (STUN reflexive discovery + NAT hole punching)
/// 2. Quinn QUIC transport packets (encrypted direct P2P file streams)
///
/// Sharing one exact UDP socket is essential for UDP hole punching so that the NAT port
/// mapping punched by `PunchPing`/`PunchPong` is reused immediately by the QUIC handshake.
#[derive(Debug)]
pub struct MuxUdpSocket {
    socket: Arc<UdpSocket>,
    ctrl_tx: mpsc::UnboundedSender<(SocketAddr, Vec<u8>)>,
    /// Optional test flag simulating Symmetric NAT / strict firewall blocking all peer P2P UDP.
    simulate_nat_block: Arc<AtomicBool>,
    /// Optional test-only Port-Restricted Cone NAT inbound pinhole filter.
    /// When `Some`, inbound packets from `src` are dropped unless `src` was previously dialed.
    cone_pinholes: Option<Arc<Mutex<HashSet<SocketAddr>>>>,
}

impl MuxUdpSocket {
    pub fn new(
        socket: Arc<UdpSocket>,
        ctrl_tx: mpsc::UnboundedSender<(SocketAddr, Vec<u8>)>,
        simulate_nat_block: Arc<AtomicBool>,
    ) -> Self {
        Self {
            socket,
            ctrl_tx,
            simulate_nat_block,
            cone_pinholes: None,
        }
    }

    pub fn with_cone_pinholes(mut self, pinholes: Arc<Mutex<HashSet<SocketAddr>>>) -> Self {
        self.cone_pinholes = Some(pinholes);
        self
    }

    pub fn raw_socket(&self) -> Arc<UdpSocket> {
        self.socket.clone()
    }
}

#[derive(Debug)]
struct TokioUdpPoller {
    socket: Arc<UdpSocket>,
}

impl UdpPoller for TokioUdpPoller {
    fn poll_writable(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.socket.poll_send_ready(cx)
    }
}

impl AsyncUdpSocket for MuxUdpSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(TokioUdpPoller {
            socket: self.socket.clone(),
        })
    }

    fn try_send(&self, transmit: &Transmit) -> io::Result<()> {
        if self.simulate_nat_block.load(Ordering::Relaxed) {
            // Simulate silent UDP packet drop by strict NAT/firewall.
            return Ok(());
        }
        if let Some(pinholes) = &self.cone_pinholes {
            pinholes.lock().unwrap().insert(transmit.destination);
        }
        match self.socket.try_send_to(transmit.contents, transmit.destination) {
            Ok(_) => Ok(()),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => Err(e),
            Err(e) => {
                // Transient ICMP / host-unreachable errors should not tear down the whole endpoint.
                tracing::debug!("MuxUdpSocket try_send error to {}: {}", transmit.destination, e);
                Ok(())
            }
        }
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        if bufs.is_empty() || meta.is_empty() {
            return Poll::Ready(Ok(0));
        }

        loop {
            let mut read_buf = ReadBuf::new(bufs[0].as_mut());
            match self.socket.poll_recv_from(cx, &mut read_buf) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => {
                    if e.kind() == io::ErrorKind::ConnectionReset {
                        continue;
                    }
                    return Poll::Ready(Err(e));
                }
                Poll::Ready(Ok(src)) => {
                    if let Some(pinholes) = &self.cone_pinholes {
                        if !pinholes.lock().unwrap().contains(&src) {
                            continue;
                        }
                    }
                    let filled = read_buf.filled();
                    if is_non_quic_control_packet(filled) {
                        let _ = self.ctrl_tx.send((src, filled.to_vec()));
                        // Continue polling for the next QUIC datagram (keeping waker registered).
                        continue;
                    }

                    if self.simulate_nat_block.load(Ordering::Relaxed) {
                        // Drop incoming QUIC packets while simulating blocked NAT.
                        continue;
                    }

                    let len = filled.len();
                    meta[0] = RecvMeta {
                        addr: src,
                        len,
                        stride: len,
                        ecn: None,
                        dst_ip: None,
                    };
                    return Poll::Ready(Ok(1));
                }
            }
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.socket.local_addr()
    }

    fn max_transmit_segments(&self) -> usize {
        1
    }

    fn max_receive_segments(&self) -> usize {
        1
    }

    fn may_fragment(&self) -> bool {
        true
    }
}
