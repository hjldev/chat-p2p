pub mod db;
pub mod state;
pub mod stun_server;
pub mod tcp_handler;

use anyhow::Result;
use chat_protocol::ServerIdentity;
use db::Database;
pub use state::RegisterPolicy;
use state::AppState;
use std::net::SocketAddr;
use std::path::Path;
use stun_server::spawn_stun_server;
use tokio::net::TcpListener;

pub struct RunningServer {
    pub tcp_addr: SocketAddr,
    pub stun_addr: SocketAddr,
    pub stun_alt_addr: Option<SocketAddr>,
    pub server_fingerprint_sha256: String,
    pub tcp_task: tokio::task::JoinHandle<()>,
    pub stun_task: tokio::task::JoinHandle<()>,
    pub stun_alt_task: Option<tokio::task::JoinHandle<()>>,
    shutdown_tx: tokio::sync::broadcast::Sender<()>,
}

impl RunningServer {
    pub fn shutdown(self) {
        let _ = self.shutdown_tx.send(());
        self.tcp_task.abort();
        self.stun_task.abort();
        if let Some(t) = self.stun_alt_task {
            t.abort();
        }
    }
}

pub async fn start_server(
    tcp_bind: SocketAddr,
    stun_bind: SocketAddr,
    db_path: &Path,
) -> Result<RunningServer> {
    start_server_with_policy(tcp_bind, stun_bind, db_path, RegisterPolicy::default()).await
}

pub async fn start_server_with_policy(
    tcp_bind: SocketAddr,
    stun_bind: SocketAddr,
    db_path: &Path,
    policy: RegisterPolicy,
) -> Result<RunningServer> {
    let db = Database::open(db_path)?;
    let identity_path = db_path.with_extension("identity.pkcs8");
    let identity = ServerIdentity::load_or_generate(&identity_path)?;
    let server_fingerprint_sha256 = identity.fingerprint_sha256().to_string();

    let (stun_addr, stun_task) = spawn_stun_server(stun_bind).await?;

    // Also open an optional secondary UDP STUN port (stun_port + 1, or ephemeral if 0)
    // so clients can detect Cone vs Symmetric NAT directly against our own server.
    let alt_bind = if stun_bind.port() == 0 {
        SocketAddr::new(stun_bind.ip(), 0)
    } else {
        SocketAddr::new(stun_bind.ip(), stun_bind.port().saturating_add(1))
    };
    let (stun_alt_addr, stun_alt_task) = match spawn_stun_server(alt_bind).await {
        Ok((addr, task)) => (Some(addr), Some(task)),
        Err(e) => {
            tracing::warn!(
                "Secondary UDP STUN port {} unavailable ({}), clients will fall back to public RFC 5389 STUN for NAT detection",
                alt_bind,
                e
            );
            (None, None)
        }
    };

    let state = AppState::new(db, stun_addr.port(), stun_alt_addr.map(|a| a.port()), policy);
    let shutdown_tx = state.shutdown_tx.clone();

    let listener = TcpListener::bind(tcp_bind).await?;
    let tcp_addr = listener.local_addr()?;
    tracing::info!(
        "TLS 1.3 binary TCP server listening on {} (Cert SHA-256: {})",
        tcp_addr,
        server_fingerprint_sha256
    );

    let tcp_task = tokio::spawn(async move {
        let mut shutdown_rx = state.shutdown_tx.subscribe();
        loop {
            tokio::select! {
                _ = shutdown_rx.recv() => break,
                res = listener.accept() => {
                    match res {
                        Ok((stream, peer_addr)) => {
                            let st = state.clone();
                            let id = identity.clone();
                            tokio::spawn(async move {
                                tcp_handler::handle_connection(stream, peer_addr, st, id).await;
                            });
                        }
                        Err(e) => {
                            tracing::warn!("TCP accept error: {}", e);
                            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                        }
                    }
                }
            }
        }
    });

    Ok(RunningServer {
        tcp_addr,
        stun_addr,
        stun_alt_addr,
        server_fingerprint_sha256,
        tcp_task,
        stun_task,
        stun_alt_task,
        shutdown_tx,
    })
}
