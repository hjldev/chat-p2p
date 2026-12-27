pub mod db;
pub mod state;
pub mod stun_server;
pub mod ws_handler;

use anyhow::Result;
use axum::extract::State;
use axum::routing::get;
use axum::{Json, Router};
use db::Database;
use serde_json::json;
use state::AppState;
use std::net::SocketAddr;
use std::path::Path;
use stun_server::spawn_stun_server;
use tokio::net::TcpListener;

pub struct RunningServer {
    pub ws_addr: SocketAddr,
    pub stun_addr: SocketAddr,
    pub http_task: tokio::task::JoinHandle<()>,
    pub stun_task: tokio::task::JoinHandle<()>,
    shutdown_tx: tokio::sync::broadcast::Sender<()>,
}

impl RunningServer {
    pub fn shutdown(self) {
        let _ = self.shutdown_tx.send(());
        self.http_task.abort();
        self.stun_task.abort();
    }
}

pub async fn start_server(
    http_bind: SocketAddr,
    stun_bind: SocketAddr,
    db_path: &Path,
) -> Result<RunningServer> {
    let db = Database::open(db_path)?;
    let (stun_addr, stun_task) = spawn_stun_server(stun_bind).await?;
    let state = AppState::new(db, stun_addr.port());
    let shutdown_tx = state.shutdown_tx.clone();

    let app = Router::new()
        .route("/health", get(health))
        .route("/ws", get(ws_handler::ws_upgrade))
        .with_state(state);

    let listener = TcpListener::bind(http_bind).await?;
    let ws_addr = listener.local_addr()?;
    tracing::info!("Chat WebSocket/HTTP server listening on ws://{}/ws", ws_addr);

    let http_task = tokio::spawn(async move {
        if let Err(e) = axum::serve(listener, app).await {
            tracing::error!("HTTP server exited with error: {}", e);
        }
    });

    Ok(RunningServer {
        ws_addr,
        stun_addr,
        http_task,
        stun_task,
        shutdown_tx,
    })
}

async fn health(State(state): State<AppState>) -> Json<serde_json::Value> {
    let online_count = state.online_user_ids().await.len();
    Json(json!({
        "status": "ok",
        "stun_port": state.stun_port,
        "online_users": online_count
    }))
}
