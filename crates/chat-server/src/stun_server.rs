use chat_protocol::UdpControlPacket;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::net::UdpSocket;

/// Lightweight UDP STUN reflexive endpoint responder.
///
/// Clients send a tiny `StunRequest` packet from their QUIC `MuxUdpSocket`; this server
/// immediately echoes back the client's NAT-mapped public `SocketAddr` so both peers can
/// exchange external endpoints over WebSocket signaling and perform simultaneous UDP hole punching.
pub async fn spawn_stun_server(bind_addr: SocketAddr) -> anyhow::Result<(SocketAddr, tokio::task::JoinHandle<()>)> {
    let socket = Arc::new(UdpSocket::bind(bind_addr).await?);
    let local_addr = socket.local_addr()?;
    tracing::info!("UDP STUN server listening on {}", local_addr);

    let handle = tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        loop {
            match socket.recv_from(&mut buf).await {
                Ok((len, src)) => {
                    if let Ok(UdpControlPacket::StunRequest { transaction_id }) =
                        UdpControlPacket::decode(&buf[..len])
                    {
                        let resp = UdpControlPacket::StunResponse {
                            transaction_id,
                            observed_addr: src,
                        }
                        .encode();
                        let _ = socket.send_to(&resp, src).await;
                    }
                }
                Err(e) => {
                    tracing::warn!("UDP STUN recv error: {}", e);
                }
            }
        }
    });

    Ok((local_addr, handle))
}
