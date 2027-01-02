use chat_protocol::is_non_quic_control_packet;
use quinn::udp::{RecvMeta, Transmit};
use quinn::{AsyncUdpSocket, UdpPoller};
use std::collections::HashSet;
use std::io::{self, IoSliceMut};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, ready};
use tokio::io::Interest;
use tokio::net::UdpSocket;
use tokio::sync::mpsc;

const CANDIDATE_BUFFER_SIZES: &[usize] = &[
    4 * 1024 * 1024,
    2 * 1024 * 1024,
    1024 * 1024,
    512 * 1024,
    256 * 1024,
];

/// A single OS UDP socket multiplexed between:
/// 1. Our lightweight binary control datagrams (STUN reflexive discovery + NAT hole punching)
/// 2. Quinn QUIC transport packets (encrypted direct P2P file streams)
///
/// Backed by `quinn_udp::UdpSocketState` for batched syscalls (`sendmsg_x`/`recvmsg_x`/`recvmmsg`),
/// GSO/GRO offload, ECN, `IP_DONTFRAG` Path MTU Discovery, and tuned OS socket buffers so macOS's
/// 9 KiB default `SO_SNDBUF` never silently drops bursts with `ENOBUFS`.
#[derive(Debug)]
pub struct MuxUdpSocket {
    socket: Arc<UdpSocket>,
    state: quinn_udp::UdpSocketState,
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
    ) -> io::Result<Self> {
        let state = quinn_udp::UdpSocketState::new((&*socket).into())?;
        tune_udp_socket_buffers(&state, &socket);
        tracing::debug!(
            "MuxUdpSocket ready: local={}, sndbuf={:?}, rcvbuf={:?}, gso={}, gro={}, may_fragment={}",
            socket.local_addr().ok().map(|a| a.to_string()).unwrap_or_default(),
            state.send_buffer_size((&*socket).into()).ok(),
            state.recv_buffer_size((&*socket).into()).ok(),
            state.max_gso_segments(),
            state.gro_segments(),
            state.may_fragment()
        );
        Ok(Self {
            socket,
            state,
            ctrl_tx,
            simulate_nat_block,
            cone_pinholes: None,
        })
    }

    pub fn with_cone_pinholes(mut self, pinholes: Arc<Mutex<HashSet<SocketAddr>>>) -> Self {
        self.cone_pinholes = Some(pinholes);
        self
    }

    pub fn raw_socket(&self) -> Arc<UdpSocket> {
        self.socket.clone()
    }

    pub fn send_buffer_size(&self) -> io::Result<usize> {
        self.state.send_buffer_size((&*self.socket).into())
    }

    pub fn recv_buffer_size(&self) -> io::Result<usize> {
        self.state.recv_buffer_size((&*self.socket).into())
    }
}

fn tune_udp_socket_buffers(state: &quinn_udp::UdpSocketState, socket: &UdpSocket) {
    for &size in CANDIDATE_BUFFER_SIZES {
        if state.set_send_buffer_size(socket.into(), size).is_ok() {
            break;
        }
    }
    for &size in CANDIDATE_BUFFER_SIZES {
        if state.set_recv_buffer_size(socket.into(), size).is_ok() {
            break;
        }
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
        match self.socket.try_io(Interest::WRITABLE, || {
            self.state.send((&*self.socket).into(), transmit)
        }) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => Err(e),
            Err(e) => {
                tracing::debug!(
                    "MuxUdpSocket transient send error to {} (ignored): {}",
                    transmit.destination,
                    e
                );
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
            ready!(self.socket.poll_recv_ready(cx))?;
            let count = match self.socket.try_io(Interest::READABLE, || {
                self.state.recv((&*self.socket).into(), bufs, meta)
            }) {
                Ok(n) => n,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                Err(e) => {
                    // Match Quinn's TokioRuntime::poll_recv: never terminate EndpointDriver on
                    // transient UDP/ICMP errors (e.g. ECONNREFUSED, EHOSTUNREACH, EMSGSIZE).
                    tracing::debug!("MuxUdpSocket transient recv error (ignored): {}", e);
                    continue;
                }
            };

            let mut write_idx = 0usize;
            for i in 0..count {
                let m = meta[i];
                if let Some(pinholes) = &self.cone_pinholes {
                    if !pinholes.lock().unwrap().contains(&m.addr) {
                        continue;
                    }
                }

                let len = m.len.min(bufs[i].len());
                let is_control = if m.stride > 0 && len > m.stride {
                    if is_non_quic_control_packet(&bufs[i][..m.stride]) {
                        for chunk in bufs[i][..len].chunks(m.stride) {
                            let _ = self.ctrl_tx.send((m.addr, chunk.to_vec()));
                        }
                        true
                    } else {
                        false
                    }
                } else if is_non_quic_control_packet(&bufs[i][..len]) {
                    let _ = self.ctrl_tx.send((m.addr, bufs[i][..len].to_vec()));
                    true
                } else {
                    false
                };
                if is_control {
                    continue;
                }

                if self.simulate_nat_block.load(Ordering::Relaxed) {
                    // Drop incoming QUIC packets while simulating blocked NAT.
                    continue;
                }

                if write_idx != i {
                    let (left, right) = bufs.split_at_mut(i);
                    left[write_idx][..len].copy_from_slice(&right[0][..len]);
                    meta[write_idx] = m;
                }
                write_idx += 1;
            }

            if write_idx > 0 {
                return Poll::Ready(Ok(write_idx));
            }
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.socket.local_addr()
    }

    fn max_transmit_segments(&self) -> usize {
        self.state.max_gso_segments()
    }

    fn max_receive_segments(&self) -> usize {
        self.state.gro_segments()
    }

    fn may_fragment(&self) -> bool {
        self.state.may_fragment()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn mux_udp_socket_tunes_buffers_and_enables_pmtud() {
        let std_sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        std_sock.set_nonblocking(true).unwrap();
        let sock = Arc::new(UdpSocket::from_std(std_sock).unwrap());
        let (ctrl_tx, _ctrl_rx) = mpsc::unbounded_channel();
        let mux = MuxUdpSocket::new(sock, ctrl_tx, Arc::new(AtomicBool::new(false)))
            .expect("initialize MuxUdpSocket with quinn-udp");

        let sndbuf = mux.send_buffer_size().expect("read SO_SNDBUF");
        let rcvbuf = mux.recv_buffer_size().expect("read SO_RCVBUF");
        assert!(
            sndbuf >= 256 * 1024,
            "expected SO_SNDBUF >= 256 KiB (avoid macOS 9 KiB default), got {sndbuf}"
        );
        assert!(
            rcvbuf >= 256 * 1024,
            "expected SO_RCVBUF >= 256 KiB, got {rcvbuf}"
        );
        #[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
        assert!(
            !mux.may_fragment(),
            "expected IP_DONTFRAG / PMTUD enabled on desktop OS"
        );
    }
}
