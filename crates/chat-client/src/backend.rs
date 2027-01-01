use crate::app_state::{FileTransferItem, FileTransferStatus, PeerP2pStatus, TransferDirection};
use chat_p2p::punch::PunchParams;
use chat_p2p::{ExistingLinkUnavailable, P2pEngine, P2pEvent};
use chat_protocol::{
    ChatMessage, ClientPacket, ConversationSummary, FriendInfo, FriendRequestItem, NatType,
    P2pPurpose, SecureTcpConnection, ServerEndpoint, ServerPacket, UserProfile,
};
use futures::channel::mpsc as futures_mpsc;
use std::collections::{HashMap, HashSet};
use std::net::{SocketAddr, ToSocketAddrs};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{Mutex, mpsc as tokio_mpsc, oneshot};
use uuid::Uuid;

/// Commands sent from the GPUI UI thread to the background Tokio networking engine.
#[derive(Debug)]
pub enum BackendCommand {
    Login {
        server_url: String,
        username: String,
        password: String,
    },
    Register {
        server_url: String,
        username: String,
        nickname: String,
        password: String,
        invite_code: String,
    },
    /// Manually trigger an immediate reconnect attempt when disconnected.
    ReconnectNow,
    /// Dynamically switch the active server address while running (auto re-authenticates if logged in).
    SwitchServer {
        server_url: String,
    },
    Disconnect,
    SearchUsers {
        query: String,
    },
    SendFriendRequest {
        to_user_id: String,
        greeting: String,
    },
    RespondFriendRequest {
        request_id: String,
        accept: bool,
    },
    LoadHistory {
        peer_user_id: String,
    },
    MarkRead {
        peer_user_id: String,
    },
    SendTextMessage {
        client_msg_id: String,
        to_user_id: String,
        content: String,
    },
    ProbeP2p {
        peer_user_id: String,
    },
    SendFile {
        peer_user_id: String,
        file_path: PathBuf,
    },
    RespondIncomingFile {
        transfer_id: String,
        accept: bool,
    },
    CancelFileTransfer {
        peer_user_id: String,
        transfer_id: String,
    },
    SetSimulateNatBlock {
        blocked: bool,
    },
}

/// Events emitted from the Tokio networking engine back to GPUI for reactive UI updates.
#[derive(Debug, Clone)]
pub enum UiEvent {
    AuthOk {
        user: UserProfile,
    },
    AuthError(String),
    Disconnected(String),
    /// Server connection dropped after login; backend is automatically reconnecting.
    Reconnecting {
        attempt: u32,
        delay_secs: u64,
    },
    Toast {
        message: String,
        is_error: bool,
    },
    StateSynced {
        me: UserProfile,
        friends: Vec<FriendInfo>,
        friend_requests: Vec<FriendRequestItem>,
        conversations: Vec<ConversationSummary>,
    },
    SearchResults {
        users: Vec<UserProfile>,
    },
    FriendRequestCreated(FriendRequestItem),
    FriendRequestUpdated {
        request: FriendRequestItem,
        new_friend: Option<FriendInfo>,
    },
    PresenceChanged {
        user_id: String,
        online: bool,
    },
    HistoryLoaded {
        peer_user_id: String,
        messages: Vec<ChatMessage>,
    },
    MessageDelivered {
        client_msg_id: Option<String>,
        message: ChatMessage,
    },
    TextSendFailed {
        client_msg_id: String,
        peer_user_id: String,
        reason: String,
    },
    StunUpdated {
        local_addr: SocketAddr,
        reflexive_addr: Option<SocketAddr>,
        nat_type: NatType,
    },
    PeerP2pStatusChanged {
        peer_user_id: String,
        status: PeerP2pStatus,
    },
    PeerP2pLinkClosed {
        peer_user_id: String,
    },
    FileTransferUpserted(FileTransferItem),
    FileTransferStatusUpdated {
        peer_user_id: String,
        transfer_id: String,
        status: FileTransferStatus,
    },
    SystemNotice {
        peer_user_id: String,
        text: String,
        is_warning: bool,
    },
}

#[derive(Clone)]
pub struct BackendHandle {
    cmd_tx: tokio_mpsc::UnboundedSender<BackendCommand>,
}

impl BackendHandle {
    pub fn send(&self, cmd: BackendCommand) {
        let _ = self.cmd_tx.send(cmd);
    }

    pub fn spawn(downloads_dir: PathBuf) -> (Self, futures_mpsc::UnboundedReceiver<UiEvent>) {
        let (cmd_tx, cmd_rx) = tokio_mpsc::unbounded_channel();
        let (ui_tx, ui_rx) = futures_mpsc::unbounded();

        std::thread::Builder::new()
            .name("chat-p2p-runtime".into())
            .spawn(move || {
                let rt = tokio::runtime::Builder::new_multi_thread()
                    .enable_all()
                    .build()
                    .expect("build tokio runtime");
                rt.block_on(run_backend(downloads_dir, cmd_rx, ui_tx));
            })
            .expect("spawn backend runtime thread");

        (Self { cmd_tx }, ui_rx)
    }
}

enum PendingInitiatedSession {
    Probe {
        peer_user_id: String,
        my_nat: NatType,
        on_link_ready: Option<oneshot::Sender<()>>,
    },
    FileTransfer {
        transfer_id: String,
        peer_user_id: String,
        my_nat: NatType,
        file_path: PathBuf,
        file_name: String,
        file_size: u64,
        file_sha256: String,
        on_link_ready: Option<oneshot::Sender<()>>,
    },
}

async fn get_peer_punch_lock(
    locks: &Arc<Mutex<HashMap<String, Arc<Mutex<()>>>>>,
    peer_user_id: &str,
) -> Arc<Mutex<()>> {
    let mut guard = locks.lock().await;
    guard
        .entry(peer_user_id.to_string())
        .or_insert_with(|| Arc::new(Mutex::new(())))
        .clone()
}

fn bind_guard_to_ready(guard: tokio::sync::OwnedMutexGuard<()>) -> oneshot::Sender<()> {
    let (tx, rx) = oneshot::channel();
    tokio::spawn(async move {
        let _guard = guard;
        let _ = rx.await;
    });
    tx
}

struct ActiveWs {
    conn_gen: u64,
    out_tx: tokio_mpsc::UnboundedSender<ClientPacket>,
    reader_task: tokio::task::JoinHandle<()>,
    writer_task: tokio::task::JoinHandle<()>,
}

impl ActiveWs {
    fn shutdown(self) {
        self.reader_task.abort();
        self.writer_task.abort();
    }
}

#[derive(Clone)]
struct SavedCredentials {
    server_url: String,
    username: String,
    password: String,
}

fn reconnect_backoff_secs(attempt: u32) -> u64 {
    match attempt {
        0 | 1 => 1,
        2 => 2,
        3 => 3,
        _ => 5,
    }
}

async fn run_backend(
    downloads_dir: PathBuf,
    mut cmd_rx: tokio_mpsc::UnboundedReceiver<BackendCommand>,
    ui_tx: futures_mpsc::UnboundedSender<UiEvent>,
) {
    let (p2p, mut p2p_rx) =
        match P2pEngine::start("0.0.0.0:0".parse().unwrap(), None, downloads_dir) {
            Ok(v) => v,
            Err(e) => {
                let _ = ui_tx.unbounded_send(UiEvent::AuthError(format!(
                    "初始化本地 P2P UDP/QUIC 引擎失败: {e}"
                )));
                return;
            }
        };

    let _ = ui_tx.unbounded_send(UiEvent::StunUpdated {
        local_addr: p2p.local_addr(),
        reflexive_addr: None,
        nat_type: NatType::Unknown,
    });

    let pending_sessions: Arc<Mutex<HashMap<String, PendingInitiatedSession>>> =
        Arc::new(Mutex::new(HashMap::new()));
    let active_probes: Arc<Mutex<HashSet<String>>> = Arc::new(Mutex::new(HashSet::new()));
    let peer_punch_locks: Arc<Mutex<HashMap<String, Arc<Mutex<()>>>>> =
        Arc::new(Mutex::new(HashMap::new()));
    let current_user_id: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
    let current_server_host: Arc<Mutex<String>> = Arc::new(Mutex::new("127.0.0.1".to_string()));
    let (ws_in_tx, mut ws_in_rx) = tokio_mpsc::unbounded_channel::<WsIncoming>();
    let mut active_ws: Option<ActiveWs> = None;
    let mut ws_gen: u64 = 0;

    // Credentials remembered after successful auth so we can auto-relogin after server restarts.
    let mut pending_creds: Option<SavedCredentials> = None;
    let mut saved_session: Option<SavedCredentials> = None;
    let mut reconnect_attempt: u32 = 0;
    let mut reconnect_deadline: Option<tokio::time::Instant> = None;

    // Periodic heartbeat to detect silent network / server stalls.
    let mut last_server_activity = tokio::time::Instant::now();
    let mut heartbeat_interval = tokio::time::interval(Duration::from_secs(10));
    heartbeat_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    loop {
        let reconnect_sleep = async {
            match reconnect_deadline {
                Some(deadline) => tokio::time::sleep_until(deadline).await,
                None => std::future::pending::<()>().await,
            }
        };

        tokio::select! {
            Some(cmd) = cmd_rx.recv() => {
                match cmd {
                    BackendCommand::Login { server_url, username, password } => {
                        if let Some(old) = active_ws.take() {
                            old.shutdown();
                        }
                        reconnect_deadline = None;
                        reconnect_attempt = 0;
                        saved_session = None;
                        *current_server_host.lock().await = extract_host(&server_url);
                        ws_gen += 1;
                        match tokio::time::timeout(
                            Duration::from_secs(12),
                            connect_secure_tcp(&server_url, ws_gen, ws_in_tx.clone()),
                        )
                        .await
                        {
                            Ok(Ok(ws)) => {
                                pending_creds = Some(SavedCredentials {
                                    server_url,
                                    username: username.clone(),
                                    password: password.clone(),
                                });
                                last_server_activity = tokio::time::Instant::now();
                                let _ = ws.out_tx.send(ClientPacket::Login { username, password });
                                active_ws = Some(ws);
                            }
                            Ok(Err(e)) => {
                                pending_creds = None;
                                let _ = ui_tx.unbounded_send(UiEvent::AuthError(format!(
                                    "无法连接聊天服务器 ({server_url}): {e}"
                                )));
                            }
                            Err(_) => {
                                pending_creds = None;
                                let _ = ui_tx.unbounded_send(UiEvent::AuthError(format!(
                                    "连接聊天服务器超时 ({server_url})"
                                )));
                            }
                        }
                    }
                    BackendCommand::Register { server_url, username, nickname, password, invite_code } => {
                        if let Some(old) = active_ws.take() {
                            old.shutdown();
                        }
                        reconnect_deadline = None;
                        reconnect_attempt = 0;
                        saved_session = None;
                        *current_server_host.lock().await = extract_host(&server_url);
                        ws_gen += 1;
                        match tokio::time::timeout(
                            Duration::from_secs(12),
                            connect_secure_tcp(&server_url, ws_gen, ws_in_tx.clone()),
                        )
                        .await
                        {
                            Ok(Ok(ws)) => {
                                pending_creds = Some(SavedCredentials {
                                    server_url,
                                    username: username.clone(),
                                    password: password.clone(),
                                });
                                last_server_activity = tokio::time::Instant::now();
                                let _ = ws.out_tx.send(ClientPacket::Register {
                                    username,
                                    nickname,
                                    password,
                                    invite_code,
                                });
                                active_ws = Some(ws);
                            }
                            Ok(Err(e)) => {
                                pending_creds = None;
                                let _ = ui_tx.unbounded_send(UiEvent::AuthError(format!(
                                    "无法连接聊天服务器 ({server_url}): {e}"
                                )));
                            }
                            Err(_) => {
                                pending_creds = None;
                                let _ = ui_tx.unbounded_send(UiEvent::AuthError(format!(
                                    "连接聊天服务器超时 ({server_url})"
                                )));
                            }
                        }
                    }
                    BackendCommand::ReconnectNow => {
                        if active_ws.is_none() && saved_session.is_some() {
                            reconnect_deadline = Some(tokio::time::Instant::now());
                        }
                    }
                    BackendCommand::SwitchServer { server_url } => {
                        if let Some(old) = active_ws.take() {
                            old.shutdown();
                        }
                        reconnect_deadline = None;
                        reconnect_attempt = 0;
                        *current_user_id.lock().await = None;
                        pending_sessions.lock().await.clear();
                        active_probes.lock().await.clear();
                        p2p.close_all_peer_links();
                        *current_server_host.lock().await = extract_host(&server_url);

                        if let Some(creds) = saved_session.as_mut() {
                            creds.server_url = server_url.clone();
                            let creds_clone = creds.clone();
                            pending_creds = Some(creds_clone.clone());
                            ws_gen += 1;
                            tracing::info!("正在动态切换聊天服务器至: {}", server_url);
                            match tokio::time::timeout(
                                Duration::from_secs(5),
                                connect_secure_tcp(&server_url, ws_gen, ws_in_tx.clone()),
                            )
                            .await
                            {
                                Ok(Ok(ws)) => {
                                    last_server_activity = tokio::time::Instant::now();
                                    let _ = ws.out_tx.send(ClientPacket::Login {
                                        username: creds_clone.username,
                                        password: creds_clone.password,
                                    });
                                    active_ws = Some(ws);
                                }
                                Ok(Err(e)) => {
                                    reconnect_attempt = 1;
                                    let delay_secs = reconnect_backoff_secs(reconnect_attempt);
                                    reconnect_deadline = Some(
                                        tokio::time::Instant::now()
                                            + Duration::from_secs(delay_secs),
                                    );
                                    let _ = ui_tx.unbounded_send(UiEvent::Toast {
                                        message: format!("无法连接新服务器 ({server_url}): {e}"),
                                        is_error: true,
                                    });
                                    let _ = ui_tx.unbounded_send(UiEvent::Reconnecting {
                                        attempt: reconnect_attempt,
                                        delay_secs,
                                    });
                                }
                                Err(_) => {
                                    reconnect_attempt = 1;
                                    let delay_secs = reconnect_backoff_secs(reconnect_attempt);
                                    reconnect_deadline = Some(
                                        tokio::time::Instant::now()
                                            + Duration::from_secs(delay_secs),
                                    );
                                    let _ = ui_tx.unbounded_send(UiEvent::Toast {
                                        message: format!("连接新服务器超时 ({server_url})"),
                                        is_error: true,
                                    });
                                    let _ = ui_tx.unbounded_send(UiEvent::Reconnecting {
                                        attempt: reconnect_attempt,
                                        delay_secs,
                                    });
                                }
                            }
                        }
                    }
                    BackendCommand::Disconnect => {
                        if let Some(old) = active_ws.take() {
                            old.shutdown();
                        }
                        ws_gen += 1;
                        saved_session = None;
                        pending_creds = None;
                        reconnect_deadline = None;
                        reconnect_attempt = 0;
                        *current_user_id.lock().await = None;
                        pending_sessions.lock().await.clear();
                        active_probes.lock().await.clear();
                        p2p.close_all_peer_links();
                    }
                    BackendCommand::SearchUsers { query } => {
                        if !send_ws_or_warn(&active_ws, ClientPacket::SearchUsers { query }, &ui_tx) {
                            continue;
                        }
                    }
                    BackendCommand::SendFriendRequest { to_user_id, greeting } => {
                        let _ = send_ws_or_warn(
                            &active_ws,
                            ClientPacket::SendFriendRequest { to_user_id, greeting },
                            &ui_tx,
                        );
                    }
                    BackendCommand::RespondFriendRequest { request_id, accept } => {
                        let _ = send_ws_or_warn(
                            &active_ws,
                            ClientPacket::RespondFriendRequest { request_id, accept },
                            &ui_tx,
                        );
                    }
                    BackendCommand::LoadHistory { peer_user_id } => {
                        send_ws(&active_ws, ClientPacket::LoadHistory { peer_user_id, limit: 150 });
                    }
                    BackendCommand::MarkRead { peer_user_id } => {
                        send_ws(&active_ws, ClientPacket::MarkRead { peer_user_id });
                    }
                    BackendCommand::SendTextMessage {
                        client_msg_id,
                        to_user_id,
                        content,
                    } => {
                        let sent = active_ws
                            .as_ref()
                            .is_some_and(|ws| {
                                ws.out_tx
                                    .send(ClientPacket::SendTextMessage {
                                        client_msg_id: client_msg_id.clone(),
                                        to_user_id: to_user_id.clone(),
                                        content,
                                    })
                                    .is_ok()
                            });
                        if !sent {
                            let _ = ui_tx.unbounded_send(UiEvent::TextSendFailed {
                                client_msg_id,
                                peer_user_id: to_user_id,
                                reason: "当前与服务器断开，正在自动重连，请稍候...".to_string(),
                            });
                        }
                    }
                    BackendCommand::SetSimulateNatBlock { blocked } => {
                        p2p.set_simulate_nat_block(blocked);
                        let msg = if blocked {
                            "已开启「模拟无法直连(对称NAT)」：文件打洞将会失败，普通文字聊天仍通过服务器正常收发"
                        } else {
                            "已恢复「正常 P2P 自动打洞模式」：可与好友建立直连并传输文件"
                        };
                        let _ = ui_tx.unbounded_send(UiEvent::Toast {
                            message: msg.to_string(),
                            is_error: false,
                        });
                    }
                    BackendCommand::RespondIncomingFile { transfer_id, accept } => {
                        p2p.respond_incoming_file(&transfer_id, accept).await;
                    }
                    BackendCommand::CancelFileTransfer {
                        peer_user_id,
                        transfer_id,
                    } => {
                        p2p.cancel_transfer(&transfer_id).await;
                        // If the transfer is still waiting for signaling response (`P2pPeerAnswer`),
                        // remove it from `pending_sessions` and immediately mark it Cancelled.
                        let removed_pending = {
                            let mut guard = pending_sessions.lock().await;
                            let matched_sid = guard.iter().find_map(|(sid, s)| match s {
                                PendingInitiatedSession::FileTransfer {
                                    transfer_id: tid, ..
                                } if tid == &transfer_id => Some(sid.clone()),
                                _ => None,
                            });
                            if let Some(sid) = matched_sid {
                                guard.remove(&sid);
                                true
                            } else {
                                false
                            }
                        };
                        if removed_pending {
                            p2p.clear_transfer_cancel(&transfer_id).await;
                            let _ = ui_tx.unbounded_send(UiEvent::FileTransferStatusUpdated {
                                peer_user_id,
                                transfer_id,
                                status: FileTransferStatus::Cancelled {
                                    reason: "已取消发送".to_string(),
                                },
                            });
                        }
                    }
                    BackendCommand::ProbeP2p { peer_user_id } => {
                        let Some(ws_tx) = active_ws.as_ref().map(|w| w.out_tx.clone()) else {
                            let _ = ui_tx.unbounded_send(UiEvent::PeerP2pStatusChanged {
                                peer_user_id,
                                status: PeerP2pStatus::Unknown,
                            });
                            let _ = ui_tx.unbounded_send(UiEvent::Toast {
                                message: "当前与服务器断开，正在自动重连，请稍候再试".to_string(),
                                is_error: true,
                            });
                            continue;
                        };
                        // Deduplicate concurrent probes for the same peer so a double-click
                        // or rapid click never starts two overlapping NAT hole-punch sessions.
                        if !active_probes.lock().await.insert(peer_user_id.clone()) {
                            continue;
                        }
                        let p2p_c = p2p.clone();
                        let pending_c = pending_sessions.clone();
                        let probes_c = active_probes.clone();
                        let locks_c = peer_punch_locks.clone();
                        let ui_c = ui_tx.clone();
                        tokio::spawn(async move {
                            // Fast path: reuse and verify existing persistent P2P link.
                            if p2p_c.has_live_peer_link(&peer_user_id) {
                                if let Some((peer_addr, rtt_ms, strategy)) =
                                    p2p_c.verify_peer_link(&peer_user_id, Duration::from_secs(2)).await
                                {
                                    let _ = ui_c.unbounded_send(UiEvent::PeerP2pStatusChanged {
                                        peer_user_id: peer_user_id.clone(),
                                        status: PeerP2pStatus::DirectReady {
                                            peer_addr,
                                            rtt_ms,
                                            strategy: strategy.label_zh().to_string(),
                                        },
                                    });
                                    let _ = ui_c.unbounded_send(UiEvent::SystemNotice {
                                        peer_user_id: peer_user_id.clone(),
                                        text: format!(
                                            "P2P 直连通道保持活跃（{}，{}，RTT {}ms），传文件无需重新打洞。",
                                            strategy.label_zh(),
                                            peer_addr,
                                            rtt_ms
                                        ),
                                        is_warning: false,
                                    });
                                    probes_c.lock().await.remove(&peer_user_id);
                                    return;
                                }
                            }

                            let peer_lock = get_peer_punch_lock(&locks_c, &peer_user_id).await;
                            let punch_guard = peer_lock.lock_owned().await;

                            // Re-check after acquiring lock in case a concurrent transfer just established it.
                            if p2p_c.has_live_peer_link(&peer_user_id) {
                                if let Some((peer_addr, rtt_ms, strategy)) =
                                    p2p_c.verify_peer_link(&peer_user_id, Duration::from_secs(2)).await
                                {
                                    drop(punch_guard);
                                    let _ = ui_c.unbounded_send(UiEvent::PeerP2pStatusChanged {
                                        peer_user_id: peer_user_id.clone(),
                                        status: PeerP2pStatus::DirectReady {
                                            peer_addr,
                                            rtt_ms,
                                            strategy: strategy.label_zh().to_string(),
                                        },
                                    });
                                    let _ = ui_c.unbounded_send(UiEvent::SystemNotice {
                                        peer_user_id: peer_user_id.clone(),
                                        text: format!(
                                            "P2P 直连通道保持活跃（{}，{}，RTT {}ms），传文件无需重新打洞。",
                                            strategy.label_zh(),
                                            peer_addr,
                                            rtt_ms
                                        ),
                                        is_warning: false,
                                    });
                                    probes_c.lock().await.remove(&peer_user_id);
                                    return;
                                }
                            }

                            let session_id = Uuid::new_v4().to_string();
                            let _ = ui_c.unbounded_send(UiEvent::PeerP2pStatusChanged {
                                peer_user_id: peer_user_id.clone(),
                                status: PeerP2pStatus::Punching(
                                    "正在通过 STUN 探测外网地址与 NAT 类型...".to_string(),
                                ),
                            });
                            let discovery = p2p_c.discover_candidates_and_nat().await;
                            let ready_tx = bind_guard_to_ready(punch_guard);
                            pending_c.lock().await.insert(
                                session_id.clone(),
                                PendingInitiatedSession::Probe {
                                    peer_user_id: peer_user_id.clone(),
                                    my_nat: discovery.nat_type,
                                    on_link_ready: Some(ready_tx),
                                },
                            );
                            if ws_tx
                                .send(ClientPacket::P2pOffer {
                                    session_id: session_id.clone(),
                                    to_user_id: peer_user_id.clone(),
                                    purpose: P2pPurpose::ConnectivityProbe,
                                    candidates: discovery.candidates,
                                    cert_sha256: p2p_c.cert_sha256().to_string(),
                                    nat_type: discovery.nat_type,
                                })
                                .is_err()
                            {
                                pending_c.lock().await.remove(&session_id);
                                probes_c.lock().await.remove(&peer_user_id);
                                return;
                            }
                            spawn_signaling_timeout(
                                pending_c,
                                Some(probes_c),
                                ui_c,
                                session_id,
                                peer_user_id,
                                None,
                            );
                        });
                    }
                    BackendCommand::SendFile { peer_user_id, file_path } => {
                        let Some(ws_tx) = active_ws.as_ref().map(|w| w.out_tx.clone()) else {
                            let _ = ui_tx.unbounded_send(UiEvent::Toast {
                                message: "当前与服务器断开，无法交换 P2P 打洞信令，正在自动重连...".to_string(),
                                is_error: true,
                            });
                            continue;
                        };
                        let p2p_c = p2p.clone();
                        let pending_c = pending_sessions.clone();
                        let locks_c = peer_punch_locks.clone();
                        let current_uid_c = current_user_id.clone();
                        let ui_c = ui_tx.clone();
                        tokio::spawn(async move {
                            let file_name = file_path
                                .file_name()
                                .and_then(|s| s.to_str())
                                .unwrap_or("file.bin")
                                .to_string();

                            // Only verify file readability & size via fast metadata syscall (<1ms)
                            // so large files appear in the chat immediately; SHA-256 is computed
                            // on the fly in a single pass while streaming over P2P QUIC.
                            let file_size = match tokio::fs::File::open(&file_path).await {
                                Ok(file) => match file.metadata().await {
                                    Ok(meta) if meta.is_file() => meta.len(),
                                    Ok(_) => {
                                        let _ = ui_c.unbounded_send(UiEvent::Toast {
                                            message: "仅支持发送普通文件，暂不支持直接发送文件夹"
                                                .to_string(),
                                            is_error: true,
                                        });
                                        return;
                                    }
                                    Err(e) => {
                                        let _ = ui_c.unbounded_send(UiEvent::Toast {
                                            message: format!("无法读取本地文件信息: {e}"),
                                            is_error: true,
                                        });
                                        return;
                                    }
                                },
                                Err(e) => {
                                    let _ = ui_c.unbounded_send(UiEvent::Toast {
                                        message: format!("无法读取本地文件: {e}"),
                                        is_error: true,
                                    });
                                    return;
                                }
                            };
                            let file_sha256 = String::new();

                            let transfer_id = Uuid::new_v4().to_string();
                            let now = chrono::Utc::now().timestamp_millis();
                            let had_live_link = p2p_c.has_live_peer_link(&peer_user_id);

                            let initial_status = if had_live_link {
                                "正在复用已建立的 P2P 直连通道...".to_string()
                            } else {
                                "正在探测本机 NAT 类型并交换打洞信令...".to_string()
                            };

                            if !had_live_link {
                                let _ = ui_c.unbounded_send(UiEvent::PeerP2pStatusChanged {
                                    peer_user_id: peer_user_id.clone(),
                                    status: PeerP2pStatus::Punching(initial_status.clone()),
                                });
                            }
                            let mut cancel_rx = p2p_c.register_transfer_cancel(&transfer_id).await;
                            let _ = ui_c.unbounded_send(UiEvent::FileTransferUpserted(FileTransferItem {
                                transfer_id: transfer_id.clone(),
                                peer_user_id: peer_user_id.clone(),
                                direction: TransferDirection::Outgoing,
                                file_name: file_name.clone(),
                                file_size,
                                local_source_path: Some(file_path.clone()),
                                status: FileTransferStatus::Punching(initial_status),
                                created_at_ms: now,
                            }));

                            // Fast path: reuse already-established persistent direct QUIC link
                            // without re-running STUN, signaling, or NAT hole punching.
                            if had_live_link {
                                let my_uid = current_uid_c.lock().await.clone().unwrap_or_default();
                                match p2p_c
                                    .send_file_on_existing_link(
                                        transfer_id.clone(),
                                        my_uid,
                                        peer_user_id.clone(),
                                        file_path.clone(),
                                        file_name.clone(),
                                        file_size,
                                        file_sha256.clone(),
                                        Duration::from_millis(1_500),
                                    )
                                    .await
                                {
                                    Ok(()) | Err(ExistingLinkUnavailable::Cancelled) => return,
                                    Err(ExistingLinkUnavailable::NoLiveLink) => {
                                        let _ = ui_c.unbounded_send(UiEvent::FileTransferStatusUpdated {
                                            peer_user_id: peer_user_id.clone(),
                                            transfer_id: transfer_id.clone(),
                                            status: FileTransferStatus::Punching(
                                                "直连通道已断开，正在重新探测并自动打洞..."
                                                    .to_string(),
                                            ),
                                        });
                                    }
                                }
                            }

                            // Punch path: serialize concurrent hole-punching per peer so only one
                            // punch runs at a time and subsequent queued transfers reuse it.
                            let peer_lock = get_peer_punch_lock(&locks_c, &peer_user_id).await;
                            let mut tried_reuse_after_lock = false;
                            let punch_guard = loop {
                                let guard = tokio::select! {
                                    biased;
                                    _ = chat_p2p::transfer::wait_cancelled(&mut cancel_rx) => {
                                        p2p_c.clear_transfer_cancel(&transfer_id).await;
                                        let _ = ui_c.unbounded_send(UiEvent::FileTransferStatusUpdated {
                                            peer_user_id,
                                            transfer_id,
                                            status: FileTransferStatus::Cancelled {
                                                reason: "已取消发送".to_string(),
                                            },
                                        });
                                        return;
                                    }
                                    g = peer_lock.clone().lock_owned() => g,
                                };

                                if !tried_reuse_after_lock && p2p_c.has_live_peer_link(&peer_user_id) {
                                    tried_reuse_after_lock = true;
                                    drop(guard);
                                    let my_uid = current_uid_c.lock().await.clone().unwrap_or_default();
                                    match p2p_c
                                        .send_file_on_existing_link(
                                            transfer_id.clone(),
                                            my_uid,
                                            peer_user_id.clone(),
                                            file_path.clone(),
                                            file_name.clone(),
                                            file_size,
                                            file_sha256.clone(),
                                            Duration::from_millis(1_500),
                                        )
                                        .await
                                    {
                                        Ok(()) | Err(ExistingLinkUnavailable::Cancelled) => return,
                                        Err(ExistingLinkUnavailable::NoLiveLink) => {
                                            let _ = ui_c.unbounded_send(UiEvent::FileTransferStatusUpdated {
                                                peer_user_id: peer_user_id.clone(),
                                                transfer_id: transfer_id.clone(),
                                                status: FileTransferStatus::Punching(
                                                    "直连通道已断开，正在重新探测并自动打洞..."
                                                        .to_string(),
                                                ),
                                            });
                                            continue;
                                        }
                                    }
                                }

                                break guard;
                            };

                            let _ = ui_c.unbounded_send(UiEvent::PeerP2pStatusChanged {
                                peer_user_id: peer_user_id.clone(),
                                status: PeerP2pStatus::Punching(
                                    "正在通过 STUN 探测外网地址与 NAT 类型...".to_string(),
                                ),
                            });

                            let discovery = tokio::select! {
                                biased;
                                _ = chat_p2p::transfer::wait_cancelled(&mut cancel_rx) => {
                                    drop(punch_guard);
                                    p2p_c.clear_transfer_cancel(&transfer_id).await;
                                    let _ = ui_c.unbounded_send(UiEvent::FileTransferStatusUpdated {
                                        peer_user_id,
                                        transfer_id,
                                        status: FileTransferStatus::Cancelled {
                                            reason: "已取消发送".to_string(),
                                        },
                                    });
                                    return;
                                }
                                d = p2p_c.discover_candidates_and_nat() => d,
                            };

                            if p2p_c.is_transfer_cancelled(&transfer_id).await {
                                drop(punch_guard);
                                p2p_c.clear_transfer_cancel(&transfer_id).await;
                                let _ = ui_c.unbounded_send(UiEvent::FileTransferStatusUpdated {
                                    peer_user_id,
                                    transfer_id,
                                    status: FileTransferStatus::Cancelled {
                                        reason: "已取消发送".to_string(),
                                    },
                                });
                                return;
                            }

                            let session_id = Uuid::new_v4().to_string();
                            let ready_tx = bind_guard_to_ready(punch_guard);
                            pending_c.lock().await.insert(
                                session_id.clone(),
                                PendingInitiatedSession::FileTransfer {
                                    transfer_id: transfer_id.clone(),
                                    peer_user_id: peer_user_id.clone(),
                                    my_nat: discovery.nat_type,
                                    file_path,
                                    file_name: file_name.clone(),
                                    file_size,
                                    file_sha256: file_sha256.clone(),
                                    on_link_ready: Some(ready_tx),
                                },
                            );

                            if ws_tx
                                .send(ClientPacket::P2pOffer {
                                    session_id: session_id.clone(),
                                    to_user_id: peer_user_id.clone(),
                                    purpose: P2pPurpose::FileTransfer {
                                        transfer_id: transfer_id.clone(),
                                        file_name,
                                        file_size,
                                        file_sha256,
                                    },
                                    candidates: discovery.candidates,
                                    cert_sha256: p2p_c.cert_sha256().to_string(),
                                    nat_type: discovery.nat_type,
                                })
                                .is_err()
                            {
                                pending_c.lock().await.remove(&session_id);
                                p2p_c.clear_transfer_cancel(&transfer_id).await;
                                let _ = ui_c.unbounded_send(UiEvent::FileTransferStatusUpdated {
                                    peer_user_id,
                                    transfer_id,
                                    status: FileTransferStatus::FailedDirectUnavailable {
                                        reason: "发送 P2P 信令失败，与服务器连接已断开".to_string(),
                                    },
                                });
                                return;
                            }

                            spawn_signaling_timeout(
                                pending_c,
                                None,
                                ui_c,
                                session_id,
                                peer_user_id,
                                Some(transfer_id),
                            );
                        });
                    }
                }
            }

            Some(ws_msg) = ws_in_rx.recv() => {
                match ws_msg {
                    WsIncoming::Closed { conn_gen, reason } => {
                        // Ignore stale close notifications from already-replaced connections.
                        if active_ws.as_ref().is_none_or(|w| w.conn_gen != conn_gen) {
                            continue;
                        }
                        if let Some(old) = active_ws.take() {
                            old.shutdown();
                        }
                        *current_user_id.lock().await = None;
                        pending_sessions.lock().await.clear();
                        active_probes.lock().await.clear();

                        if saved_session.is_some() {
                            reconnect_attempt = reconnect_attempt.saturating_add(1);
                            let delay_secs = reconnect_backoff_secs(reconnect_attempt);
                            reconnect_deadline =
                                Some(tokio::time::Instant::now() + Duration::from_secs(delay_secs));
                            tracing::warn!(
                                "加密 TCP 连接断开 ({})，将在 {}s 后进行第 {} 次自动重连",
                                reason,
                                delay_secs,
                                reconnect_attempt
                            );
                            let _ = ui_tx.unbounded_send(UiEvent::Reconnecting {
                                attempt: reconnect_attempt,
                                delay_secs,
                            });
                        } else {
                            pending_creds = None;
                            let _ = ui_tx.unbounded_send(UiEvent::Disconnected(reason));
                        }
                    }
                    WsIncoming::Packet { conn_gen, pkt } => {
                        if active_ws.as_ref().is_none_or(|w| w.conn_gen != conn_gen) {
                            continue;
                        }
                        last_server_activity = tokio::time::Instant::now();

                        match &pkt {
                            ServerPacket::AuthOk { .. } => {
                                if let Some(creds) = pending_creds.take() {
                                    saved_session = Some(creds);
                                }
                                reconnect_attempt = 0;
                                reconnect_deadline = None;
                            }
                            ServerPacket::AuthError { .. } => {
                                // Stop auto-reconnecting if server explicitly rejected credentials.
                                pending_creds = None;
                                saved_session = None;
                                reconnect_deadline = None;
                                reconnect_attempt = 0;
                            }
                            _ => {}
                        }

                        handle_server_packet(
                            pkt,
                            &active_ws,
                            &p2p,
                            &pending_sessions,
                            &active_probes,
                            &current_user_id,
                            &current_server_host,
                            &ui_tx,
                        )
                        .await;
                    }
                }
            }

            _ = reconnect_sleep => {
                reconnect_deadline = None;
                if active_ws.is_some() {
                    continue;
                }
                let Some(creds) = saved_session.clone() else {
                    continue;
                };
                *current_server_host.lock().await = extract_host(&creds.server_url);
                ws_gen += 1;
                tracing::info!(
                    "正在尝试第 {} 次自动重连服务器: {}",
                    reconnect_attempt,
                    creds.server_url
                );
                match tokio::time::timeout(
                    Duration::from_secs(12),
                    connect_secure_tcp(&creds.server_url, ws_gen, ws_in_tx.clone()),
                )
                .await
                {
                    Ok(Ok(ws)) => {
                        last_server_activity = tokio::time::Instant::now();
                        let _ = ws.out_tx.send(ClientPacket::Login {
                            username: creds.username,
                            password: creds.password,
                        });
                        active_ws = Some(ws);
                    }
                    Ok(Err(e)) => {
                        tracing::debug!("自动重连失败: {}", e);
                        reconnect_attempt = reconnect_attempt.saturating_add(1);
                        let delay_secs = reconnect_backoff_secs(reconnect_attempt);
                        reconnect_deadline =
                            Some(tokio::time::Instant::now() + Duration::from_secs(delay_secs));
                        let _ = ui_tx.unbounded_send(UiEvent::Reconnecting {
                            attempt: reconnect_attempt,
                            delay_secs,
                        });
                    }
                    Err(_) => {
                        reconnect_attempt = reconnect_attempt.saturating_add(1);
                        let delay_secs = reconnect_backoff_secs(reconnect_attempt);
                        reconnect_deadline =
                            Some(tokio::time::Instant::now() + Duration::from_secs(delay_secs));
                        let _ = ui_tx.unbounded_send(UiEvent::Reconnecting {
                            attempt: reconnect_attempt,
                            delay_secs,
                        });
                    }
                }
            }

            _ = heartbeat_interval.tick() => {
                if let Some(ws) = active_ws.as_ref() {
                    if last_server_activity.elapsed() > Duration::from_secs(25) {
                        if let Some(old) = active_ws.take() {
                            old.shutdown();
                        }
                        *current_user_id.lock().await = None;
                        pending_sessions.lock().await.clear();
                        active_probes.lock().await.clear();
                        if saved_session.is_some() {
                            reconnect_attempt = reconnect_attempt.saturating_add(1);
                            let delay_secs = reconnect_backoff_secs(reconnect_attempt);
                            reconnect_deadline =
                                Some(tokio::time::Instant::now() + Duration::from_secs(delay_secs));
                            let _ = ui_tx.unbounded_send(UiEvent::Reconnecting {
                                attempt: reconnect_attempt,
                                delay_secs,
                            });
                        }
                    } else {
                        let _ = ws.out_tx.send(ClientPacket::Ping);
                    }
                }
            }

            Some(p2p_ev) = p2p_rx.recv() => {
                handle_p2p_event(p2p_ev, &p2p, &ui_tx);
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_server_packet(
    pkt: ServerPacket,
    active_ws: &Option<ActiveWs>,
    p2p: &P2pEngine,
    pending_sessions: &Arc<Mutex<HashMap<String, PendingInitiatedSession>>>,
    active_probes: &Arc<Mutex<HashSet<String>>>,
    current_user_id: &Arc<Mutex<Option<String>>>,
    current_server_host: &Arc<Mutex<String>>,
    ui_tx: &futures_mpsc::UnboundedSender<UiEvent>,
) {
    match pkt {
        ServerPacket::AuthOk {
            user,
            stun_port,
            stun_alt_port,
        } => {
            *current_user_id.lock().await = Some(user.id.clone());
            let host = current_server_host.lock().await.clone();
            let primary = resolve_stun_addr(&host, stun_port);
            let alt = stun_alt_port.and_then(|p| resolve_stun_addr(&host, p));
            if primary.is_some() {
                p2p.set_stun_servers(primary, alt).await;
                let p2p_c = p2p.clone();
                tokio::spawn(async move {
                    let _ = p2p_c.discover_candidates_and_nat().await;
                });
            }
            let _ = ui_tx.unbounded_send(UiEvent::AuthOk { user });
        }
        ServerPacket::AuthError { message } => {
            let _ = ui_tx.unbounded_send(UiEvent::AuthError(message));
        }
        ServerPacket::Error { message } => {
            let _ = ui_tx.unbounded_send(UiEvent::Toast {
                message,
                is_error: true,
            });
        }
        ServerPacket::StateSynced {
            me,
            friends,
            friend_requests,
            conversations,
        } => {
            let _ = ui_tx.unbounded_send(UiEvent::StateSynced {
                me,
                friends,
                friend_requests,
                conversations,
            });
        }
        ServerPacket::SearchResults { users, .. } => {
            let _ = ui_tx.unbounded_send(UiEvent::SearchResults { users });
        }
        ServerPacket::FriendRequestCreated { request } => {
            let _ = ui_tx.unbounded_send(UiEvent::FriendRequestCreated(request));
        }
        ServerPacket::FriendRequestUpdated {
            request,
            new_friend,
        } => {
            let _ = ui_tx.unbounded_send(UiEvent::FriendRequestUpdated {
                request,
                new_friend,
            });
        }
        ServerPacket::PresenceChanged { user_id, online } => {
            if !online {
                p2p.close_peer_link(&user_id);
            }
            let _ = ui_tx.unbounded_send(UiEvent::PresenceChanged { user_id, online });
        }
        ServerPacket::HistoryLoaded {
            peer_user_id,
            messages,
        } => {
            let _ = ui_tx.unbounded_send(UiEvent::HistoryLoaded {
                peer_user_id,
                messages,
            });
        }
        ServerPacket::MessageDelivered {
            client_msg_id,
            message,
        } => {
            let _ = ui_tx.unbounded_send(UiEvent::MessageDelivered {
                client_msg_id,
                message,
            });
        }
        ServerPacket::P2pIncomingOffer {
            session_id,
            from_user_id,
            purpose,
            candidates,
            cert_sha256: _,
            nat_type: peer_nat,
        } => {
            // Responder side: discover STUN/NAT type, reply P2pAnswer, and run 3-phase progressive
            // hole punching (including ephemeral QUIC acceptor if Symmetric NAT Birthday Attack hits!).
            let Some(ws_tx) = active_ws.as_ref().map(|w| w.out_tx.clone()) else {
                return;
            };
            let p2p_c = p2p.clone();
            let ui_c = ui_tx.clone();
            tokio::spawn(async move {
                let _ = ui_c.unbounded_send(UiEvent::PeerP2pStatusChanged {
                    peer_user_id: from_user_id.clone(),
                    status: PeerP2pStatus::Punching(
                        "收到好友 P2P 直连请求，正在探测 NAT 类型...".to_string(),
                    ),
                });
                let discovery = p2p_c.discover_candidates_and_nat().await;
                let _ = ws_tx.send(ClientPacket::P2pAnswer {
                    session_id: session_id.clone(),
                    to_user_id: from_user_id.clone(),
                    candidates: discovery.candidates,
                    cert_sha256: p2p_c.cert_sha256().to_string(),
                    nat_type: discovery.nat_type,
                });

                match p2p_c
                    .respond_hole_punch(
                        &session_id,
                        from_user_id.clone(),
                        discovery.nat_type,
                        peer_nat,
                        candidates,
                        Duration::from_secs(22),
                    )
                    .await
                {
                    Ok(punched) => {
                        let _ = ui_c.unbounded_send(UiEvent::PeerP2pStatusChanged {
                            peer_user_id: from_user_id,
                            status: PeerP2pStatus::DirectReady {
                                peer_addr: punched.peer_addr,
                                rtt_ms: punched.rtt_ms,
                                strategy: punched.strategy.label_zh().to_string(),
                            },
                        });
                    }
                    Err(reason) => {
                        if reason == chat_p2p::punch::PUNCH_SUPERSEDED_ERR
                            || p2p_c.has_live_peer_link(&from_user_id)
                        {
                            return;
                        }
                        let _ = ui_c.unbounded_send(UiEvent::PeerP2pStatusChanged {
                            peer_user_id: from_user_id.clone(),
                            status: PeerP2pStatus::Unreachable {
                                reason: reason.clone(),
                            },
                        });
                        if let P2pPurpose::FileTransfer { file_name, .. } = purpose {
                            let _ = ui_c.unbounded_send(UiEvent::SystemNotice {
                                peer_user_id: from_user_id,
                                text: format!(
                                    "对方尝试直连发送文件「{}」，但 P2P 自动打洞失败（{}），当前仅支持服务器文字消息。",
                                    file_name, reason
                                ),
                                is_warning: true,
                            });
                        }
                    }
                }
            });
        }
        ServerPacket::P2pPeerAnswer {
            session_id,
            from_user_id,
            candidates,
            cert_sha256,
            nat_type: peer_nat,
        } => {
            let pending = pending_sessions.lock().await.remove(&session_id);
            let Some(session) = pending else {
                return;
            };
            let my_uid = current_user_id
                .lock()
                .await
                .clone()
                .unwrap_or_default();
            let p2p_c = p2p.clone();
            let ui_c = ui_tx.clone();

            match session {
                PendingInitiatedSession::Probe {
                    peer_user_id,
                    my_nat,
                    on_link_ready,
                } => {
                    let probes_c = active_probes.clone();
                    tokio::spawn(async move {
                        let res = p2p_c
                            .probe_direct_connectivity(
                                session_id,
                                peer_user_id.clone(),
                                my_nat,
                                peer_nat,
                                candidates,
                                cert_sha256,
                                Duration::from_secs(22),
                            )
                            .await;
                        drop(on_link_ready);
                        probes_c.lock().await.remove(&peer_user_id);
                        match res {
                            Ok(punched) => {
                                let _ = ui_c.unbounded_send(UiEvent::SystemNotice {
                                    peer_user_id,
                                    text: format!(
                                        "P2P 自动打洞探测成功（{}）！已建立并保持 QUIC 直连（{}，RTT {}ms），后续互传文件无需重新打洞。",
                                        punched.strategy.label_zh(),
                                        punched.peer_addr,
                                        punched.rtt_ms
                                    ),
                                    is_warning: false,
                                });
                            }
                            Err(reason) => {
                                let _ = ui_c.unbounded_send(UiEvent::PeerP2pStatusChanged {
                                    peer_user_id: peer_user_id.clone(),
                                    status: PeerP2pStatus::Unreachable {
                                        reason: reason.clone(),
                                    },
                                });
                                let _ = ui_c.unbounded_send(UiEvent::SystemNotice {
                                    peer_user_id,
                                    text: format!(
                                        "P2P 连通性探测失败：{}。当前无法直连传文件，仅支持通过服务器发送普通聊天消息。",
                                        reason
                                    ),
                                    is_warning: true,
                                });
                            }
                        }
                    });
                }
                PendingInitiatedSession::FileTransfer {
                    transfer_id,
                    peer_user_id,
                    my_nat,
                    file_path,
                    file_name,
                    file_size,
                    file_sha256,
                    on_link_ready,
                } => {
                    let _ = from_user_id;
                    tokio::spawn(async move {
                        let params = PunchParams::standard(
                            session_id,
                            my_nat,
                            peer_nat,
                            candidates,
                            true,
                            Duration::from_secs(22),
                        );
                        p2p_c
                            .send_file_direct_with_ready(
                                transfer_id,
                                my_uid,
                                peer_user_id,
                                params,
                                cert_sha256,
                                file_path,
                                file_name,
                                file_size,
                                file_sha256,
                                on_link_ready,
                            )
                            .await;
                    });
                }
            }
        }
        ServerPacket::P2pSignalingFailed {
            session_id,
            peer_user_id,
            reason,
        } => {
            let pending = pending_sessions.lock().await.remove(&session_id);
            if matches!(pending, Some(PendingInitiatedSession::Probe { .. })) {
                active_probes.lock().await.remove(&peer_user_id);
            }
            let _ = ui_tx.unbounded_send(UiEvent::PeerP2pStatusChanged {
                peer_user_id: peer_user_id.clone(),
                status: PeerP2pStatus::Unreachable {
                    reason: reason.clone(),
                },
            });
            if let Some(PendingInitiatedSession::FileTransfer { transfer_id, .. }) = pending {
                let _ = ui_tx.unbounded_send(UiEvent::FileTransferStatusUpdated {
                    peer_user_id: peer_user_id.clone(),
                    transfer_id,
                    status: FileTransferStatus::FailedDirectUnavailable {
                        reason: reason.clone(),
                    },
                });
            }
            let _ = ui_tx.unbounded_send(UiEvent::SystemNotice {
                peer_user_id,
                text: format!("{reason}（文件不经服务器中转，仅普通消息走服务器）"),
                is_warning: true,
            });
        }
        ServerPacket::Pong => {}
    }
}

fn handle_p2p_event(
    ev: P2pEvent,
    p2p: &P2pEngine,
    ui_tx: &futures_mpsc::UnboundedSender<UiEvent>,
) {
    match ev {
        P2pEvent::StunUpdated {
            reflexive_addr,
            local_addr,
            nat_type,
        } => {
            let _ = ui_tx.unbounded_send(UiEvent::StunUpdated {
                local_addr,
                reflexive_addr,
                nat_type,
            });
        }
        P2pEvent::PunchProgress {
            peer_user_id,
            stage,
        } => {
            let _ = ui_tx.unbounded_send(UiEvent::PeerP2pStatusChanged {
                peer_user_id,
                status: PeerP2pStatus::Punching(stage),
            });
        }
        P2pEvent::DirectLinkEstablished {
            peer_user_id,
            peer_addr,
            rtt_ms,
            strategy,
            ..
        } => {
            let _ = ui_tx.unbounded_send(UiEvent::PeerP2pStatusChanged {
                peer_user_id,
                status: PeerP2pStatus::DirectReady {
                    peer_addr,
                    rtt_ms,
                    strategy: strategy.label_zh().to_string(),
                },
            });
        }
        P2pEvent::DirectLinkClosed { peer_user_id, .. } => {
            let _ = ui_tx.unbounded_send(UiEvent::PeerP2pLinkClosed { peer_user_id });
        }
        P2pEvent::IncomingFileOffer {
            transfer_id,
            from_user_id,
            file_name,
            file_size,
            peer_addr,
            ..
        } => {
            let _ = ui_tx.unbounded_send(UiEvent::FileTransferUpserted(FileTransferItem {
                transfer_id,
                peer_user_id: from_user_id,
                direction: TransferDirection::Incoming,
                file_name,
                file_size,
                local_source_path: None,
                status: FileTransferStatus::WaitingAccept { peer_addr },
                created_at_ms: chrono::Utc::now().timestamp_millis(),
            }));
        }
        P2pEvent::TransferAccepted {
            transfer_id,
            peer_user_id,
        } => {
            let _ = ui_tx.unbounded_send(UiEvent::FileTransferStatusUpdated {
                peer_user_id,
                transfer_id,
                status: FileTransferStatus::Transferring {
                    transferred_bytes: 0,
                    speed_bps: 0.0,
                },
            });
        }
        P2pEvent::TransferProgress {
            transfer_id,
            peer_user_id,
            transferred_bytes,
            speed_bps,
            ..
        } => {
            let _ = ui_tx.unbounded_send(UiEvent::FileTransferStatusUpdated {
                peer_user_id,
                transfer_id,
                status: FileTransferStatus::Transferring {
                    transferred_bytes,
                    speed_bps,
                },
            });
        }
        P2pEvent::TransferCompleted {
            transfer_id,
            peer_user_id,
            saved_path,
        } => {
            let _ = ui_tx.unbounded_send(UiEvent::FileTransferStatusUpdated {
                peer_user_id: peer_user_id.clone(),
                transfer_id,
                status: FileTransferStatus::Completed { saved_path },
            });
        }
        P2pEvent::TransferRejected {
            transfer_id,
            peer_user_id,
            reason,
        } => {
            let _ = ui_tx.unbounded_send(UiEvent::FileTransferStatusUpdated {
                peer_user_id,
                transfer_id,
                status: FileTransferStatus::Rejected { reason },
            });
        }
        P2pEvent::TransferCancelled {
            transfer_id,
            peer_user_id,
            reason,
        } => {
            let _ = ui_tx.unbounded_send(UiEvent::FileTransferStatusUpdated {
                peer_user_id,
                transfer_id,
                status: FileTransferStatus::Cancelled { reason },
            });
        }
        P2pEvent::TransferFailed {
            transfer_id,
            peer_user_id,
            reason,
        } => {
            let link_still_alive = p2p.has_live_peer_link(&peer_user_id);
            if !link_still_alive {
                let _ = ui_tx.unbounded_send(UiEvent::PeerP2pStatusChanged {
                    peer_user_id: peer_user_id.clone(),
                    status: PeerP2pStatus::Unreachable {
                        reason: reason.clone(),
                    },
                });
            }
            let _ = ui_tx.unbounded_send(UiEvent::FileTransferStatusUpdated {
                peer_user_id: peer_user_id.clone(),
                transfer_id,
                status: FileTransferStatus::FailedDirectUnavailable {
                    reason: reason.clone(),
                },
            });
            let notice_text = if link_still_alive {
                format!("文件传输失败：{}", reason)
            } else {
                format!(
                    "P2P 自动打洞失败（{}），无法直接传输文件。当前仅支持通过服务器发送普通文字消息。",
                    reason
                )
            };
            let _ = ui_tx.unbounded_send(UiEvent::SystemNotice {
                peer_user_id,
                text: notice_text,
                is_warning: true,
            });
        }
    }
}

fn spawn_signaling_timeout(
    pending: Arc<Mutex<HashMap<String, PendingInitiatedSession>>>,
    active_probes: Option<Arc<Mutex<HashSet<String>>>>,
    ui_tx: futures_mpsc::UnboundedSender<UiEvent>,
    session_id: String,
    peer_user_id: String,
    transfer_id: Option<String>,
) {
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_secs(10)).await;
        if pending.lock().await.remove(&session_id).is_some() {
            if let Some(probes) = active_probes {
                probes.lock().await.remove(&peer_user_id);
            }
            let reason = "等待对方 P2P 打洞信令响应超时，无法建立直连".to_string();
            let _ = ui_tx.unbounded_send(UiEvent::PeerP2pStatusChanged {
                peer_user_id: peer_user_id.clone(),
                status: PeerP2pStatus::Unreachable {
                    reason: reason.clone(),
                },
            });
            if let Some(tid) = transfer_id {
                let _ = ui_tx.unbounded_send(UiEvent::FileTransferStatusUpdated {
                    peer_user_id: peer_user_id.clone(),
                    transfer_id: tid,
                    status: FileTransferStatus::FailedDirectUnavailable {
                        reason: reason.clone(),
                    },
                });
            }
            let _ = ui_tx.unbounded_send(UiEvent::SystemNotice {
                peer_user_id,
                text: format!("{reason}，当前仅支持服务器普通文字消息。"),
                is_warning: true,
            });
        }
    });
}

enum WsIncoming {
    Packet { conn_gen: u64, pkt: ServerPacket },
    Closed { conn_gen: u64, reason: String },
}

async fn connect_secure_tcp(
    endpoint: &str,
    conn_gen: u64,
    in_tx: tokio_mpsc::UnboundedSender<WsIncoming>,
) -> anyhow::Result<ActiveWs> {
    let conn = SecureTcpConnection::connect_client(endpoint).await?;
    let mut reader = conn.reader;
    let mut writer = conn.writer;
    let (out_tx, mut out_rx) = tokio_mpsc::unbounded_channel::<ClientPacket>();

    let in_tx_writer = in_tx.clone();
    let writer_task = tokio::spawn(async move {
        while let Some(pkt) = out_rx.recv().await {
            if let Err(e) = writer.send_packet(&pkt).await {
                let _ = in_tx_writer.send(WsIncoming::Closed {
                    conn_gen,
                    reason: format!("发送消息失败，连接已中断: {e}"),
                });
                break;
            }
        }
        writer.shutdown().await;
    });

    let reader_task = tokio::spawn(async move {
        loop {
            match reader.recv_packet::<ServerPacket>().await {
                Ok(Some(pkt)) => {
                    let _ = in_tx.send(WsIncoming::Packet { conn_gen, pkt });
                }
                Ok(None) => break,
                Err(e) => {
                    let _ = in_tx.send(WsIncoming::Closed {
                        conn_gen,
                        reason: format!("与服务器连接断开: {e}"),
                    });
                    return;
                }
            }
        }
        let _ = in_tx.send(WsIncoming::Closed {
            conn_gen,
            reason: "与服务器连接已断开".to_string(),
        });
    });

    Ok(ActiveWs {
        conn_gen,
        out_tx,
        reader_task,
        writer_task,
    })
}

fn send_ws(active: &Option<ActiveWs>, pkt: ClientPacket) {
    if let Some(ws) = active {
        let _ = ws.out_tx.send(pkt);
    }
}

fn send_ws_or_warn(
    active: &Option<ActiveWs>,
    pkt: ClientPacket,
    ui_tx: &futures_mpsc::UnboundedSender<UiEvent>,
) -> bool {
    if let Some(ws) = active {
        ws.out_tx.send(pkt).is_ok()
    } else {
        let _ = ui_tx.unbounded_send(UiEvent::Toast {
            message: "当前与服务器断开，正在自动重连，请稍候...".to_string(),
            is_error: true,
        });
        false
    }
}

fn extract_host(server_addr: &str) -> String {
    ServerEndpoint::parse(server_addr)
        .map(|ep| ep.host)
        .unwrap_or_else(|_| "127.0.0.1".to_string())
}

fn resolve_stun_addr(host: &str, port: u16) -> Option<SocketAddr> {
    (host, port).to_socket_addrs().ok()?.next()
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures_util::StreamExt;

    async fn wait_event<F>(
        rx: &mut futures_mpsc::UnboundedReceiver<UiEvent>,
        timeout: Duration,
        mut pred: F,
    ) -> UiEvent
    where
        F: FnMut(&UiEvent) -> bool,
    {
        tokio::time::timeout(timeout, async {
            while let Some(ev) = rx.next().await {
                if pred(&ev) {
                    return ev;
                }
            }
            panic!("ui event channel closed unexpectedly");
        })
        .await
        .expect("timed out waiting for expected UiEvent")
    }

    #[tokio::test]
    async fn auto_reconnects_after_server_restart() {
        let tmp = std::env::temp_dir().join(format!("chat_reconnect_{}", Uuid::new_v4()));
        tokio::fs::create_dir_all(&tmp).await.unwrap();
        let db_path = tmp.join("server.db");
        let dl_dir = tmp.join("downloads");

        // 1. Start initial server on ephemeral ports and remember its exact addresses.
        let server1 = chat_server::start_server(
            "127.0.0.1:0".parse().unwrap(),
            "127.0.0.1:0".parse().unwrap(),
            &db_path,
        )
        .await
        .expect("start server1");
        let tcp_addr = server1.tcp_addr;
        let stun_addr = server1.stun_addr;
        // Also pin the server Ed25519 fingerprint to verify identity persists across restarts!
        let server_target = format!("{}#{}", tcp_addr, server1.server_fingerprint_sha256);

        let (backend, mut ui_rx) = BackendHandle::spawn(dl_dir);

        // 2. Register & log in through the real client BackendHandle over encrypted binary TCP.
        backend.send(BackendCommand::Register {
            server_url: server_target.clone(),
            username: "reconn_user".into(),
            nickname: "重连测试".into(),
            password: "password123".into(),
            invite_code: String::new(),
        });
        wait_event(&mut ui_rx, Duration::from_secs(5), |e| {
            matches!(e, UiEvent::StateSynced { .. })
        })
        .await;

        // 3. Simulate server crash / abrupt shutdown.
        server1.shutdown();
        // Give OS a moment to close listening socket & notify client TCP stream.
        wait_event(&mut ui_rx, Duration::from_secs(5), |e| {
            matches!(e, UiEvent::Reconnecting { attempt, .. } if *attempt >= 1)
        })
        .await;

        // 4. Restart a fresh server on the SAME address & SQLite database (and persisted identity key).
        tokio::time::sleep(Duration::from_millis(200)).await;
        let server2 = chat_server::start_server(tcp_addr, stun_addr, &db_path)
            .await
            .expect("restart server2 on same port");

        // 5. Client MUST automatically reconnect, re-authenticate, and resync state!
        wait_event(&mut ui_rx, Duration::from_secs(6), |e| {
            matches!(e, UiEvent::AuthOk { user } if user.username == "reconn_user")
        })
        .await;
        wait_event(&mut ui_rx, Duration::from_secs(5), |e| {
            matches!(e, UiEvent::StateSynced { .. })
        })
        .await;

        // 6. Verify regular RPC works again immediately after auto-reconnect.
        backend.send(BackendCommand::SearchUsers { query: "".into() });
        wait_event(&mut ui_rx, Duration::from_secs(5), |e| {
            matches!(e, UiEvent::SearchResults { .. })
        })
        .await;

        // 7. Dynamically switch to a fresh server running on a DIFFERENT port with the same DB!
        let server3 = chat_server::start_server(
            "127.0.0.1:0".parse().unwrap(),
            "127.0.0.1:0".parse().unwrap(),
            &db_path,
        )
        .await
        .expect("start server3 on new port");
        assert_ne!(server3.tcp_addr, tcp_addr);
        backend.send(BackendCommand::SwitchServer {
            server_url: format!("{}#{}", server3.tcp_addr, server3.server_fingerprint_sha256),
        });
        wait_event(&mut ui_rx, Duration::from_secs(5), |e| {
            matches!(e, UiEvent::AuthOk { user } if user.username == "reconn_user")
        })
        .await;
        wait_event(&mut ui_rx, Duration::from_secs(5), |e| {
            matches!(e, UiEvent::StateSynced { .. })
        })
        .await;

        backend.send(BackendCommand::Disconnect);
        server2.shutdown();
        server3.shutdown();
        let _ = tokio::fs::remove_dir_all(&tmp).await;
    }

    #[tokio::test]
    async fn reuses_single_hole_punch_across_multiple_bidirectional_file_transfers() {
        let tmp = std::env::temp_dir().join(format!("chat_backend_reuse_{}", Uuid::new_v4()));
        let dl_a = tmp.join("dl_a");
        let dl_b = tmp.join("dl_b");
        tokio::fs::create_dir_all(&dl_a).await.unwrap();
        tokio::fs::create_dir_all(&dl_b).await.unwrap();
        let db_path = tmp.join("server.db");

        let f1 = tmp.join("a1.bin");
        let f2 = tmp.join("a2.bin");
        let f3 = tmp.join("b1.bin");
        let p1: Vec<u8> = (0..(64 * 1024)).map(|i| (i % 251) as u8).collect();
        let p2: Vec<u8> = (0..(96 * 1024)).map(|i| ((i * 3) % 256) as u8).collect();
        let p3: Vec<u8> = (0..(80 * 1024)).map(|i| ((i * 9) % 256) as u8).collect();
        tokio::fs::write(&f1, &p1).await.unwrap();
        tokio::fs::write(&f2, &p2).await.unwrap();
        tokio::fs::write(&f3, &p3).await.unwrap();

        let server = chat_server::start_server(
            "127.0.0.1:0".parse().unwrap(),
            "127.0.0.1:0".parse().unwrap(),
            &db_path,
        )
        .await
        .expect("start server");
        let target = format!("{}#{}", server.tcp_addr, server.server_fingerprint_sha256);

        let (backend_a, mut rx_a) = BackendHandle::spawn(dl_a);
        let (backend_b, mut rx_b) = BackendHandle::spawn(dl_b);

        backend_a.send(BackendCommand::Register {
            server_url: target.clone(),
            username: "alice_reuse".into(),
            nickname: "Alice".into(),
            password: "password123".into(),
            invite_code: String::new(),
        });
        let alice_id = match wait_event(&mut rx_a, Duration::from_secs(5), |e| {
            matches!(e, UiEvent::AuthOk { .. })
        })
        .await
        {
            UiEvent::AuthOk { user } => user.id,
            _ => unreachable!(),
        };

        backend_b.send(BackendCommand::Register {
            server_url: target,
            username: "bob_reuse".into(),
            nickname: "Bob".into(),
            password: "password123".into(),
            invite_code: String::new(),
        });
        let bob_id = match wait_event(&mut rx_b, Duration::from_secs(5), |e| {
            matches!(e, UiEvent::AuthOk { .. })
        })
        .await
        {
            UiEvent::AuthOk { user } => user.id,
            _ => unreachable!(),
        };

        // Become friends.
        backend_a.send(BackendCommand::SendFriendRequest {
            to_user_id: bob_id.clone(),
            greeting: "hi".into(),
        });
        let req_id = match wait_event(&mut rx_b, Duration::from_secs(5), |e| {
            matches!(e, UiEvent::FriendRequestCreated(_))
        })
        .await
        {
            UiEvent::FriendRequestCreated(r) => r.id,
            _ => unreachable!(),
        };
        backend_b.send(BackendCommand::RespondFriendRequest {
            request_id: req_id,
            accept: true,
        });
        wait_event(&mut rx_a, Duration::from_secs(5), |e| {
            matches!(e, UiEvent::FriendRequestUpdated { new_friend: Some(_), .. })
        })
        .await;
        wait_event(&mut rx_b, Duration::from_secs(5), |e| {
            matches!(e, UiEvent::FriendRequestUpdated { new_friend: Some(_), .. })
        })
        .await;

        // 1. Alice probes once to establish persistent P2P link.
        backend_a.send(BackendCommand::ProbeP2p {
            peer_user_id: bob_id.clone(),
        });
        wait_event(&mut rx_a, Duration::from_secs(8), |e| {
            matches!(e, UiEvent::PeerP2pStatusChanged { peer_user_id, status: PeerP2pStatus::DirectReady { .. } } if peer_user_id == &bob_id)
        })
        .await;
        wait_event(&mut rx_b, Duration::from_secs(8), |e| {
            matches!(e, UiEvent::PeerP2pStatusChanged { peer_user_id, status: PeerP2pStatus::DirectReady { .. } } if peer_user_id == &alice_id)
        })
        .await;

        // Drain stale events before sending files.
        while rx_a.try_recv().is_ok() {}
        while rx_b.try_recv().is_ok() {}

        async fn transfer_via_backend(
            sender: &BackendHandle,
            sender_rx: &mut futures_mpsc::UnboundedReceiver<UiEvent>,
            receiver: &BackendHandle,
            receiver_rx: &mut futures_mpsc::UnboundedReceiver<UiEvent>,
            receiver_id: &str,
            path: PathBuf,
            expected: &[u8],
        ) {
            sender.send(BackendCommand::SendFile {
                peer_user_id: receiver_id.to_string(),
                file_path: path,
            });

            let mut saved_path = None;
            let mut transfer_id = String::new();
            tokio::time::timeout(Duration::from_secs(6), async {
                while let Some(ev) = receiver_rx.next().await {
                    match ev {
                        UiEvent::PeerP2pStatusChanged {
                            status: PeerP2pStatus::Punching(stage),
                            ..
                        } => {
                            panic!("receiver should not re-punch on reused link: {stage}");
                        }
                        UiEvent::FileTransferUpserted(item)
                            if item.direction == TransferDirection::Incoming =>
                        {
                            transfer_id = item.transfer_id.clone();
                            receiver.send(BackendCommand::RespondIncomingFile {
                                transfer_id: item.transfer_id,
                                accept: true,
                            });
                        }
                        UiEvent::FileTransferStatusUpdated {
                            transfer_id: tid,
                            status: FileTransferStatus::Completed { saved_path: sp },
                            ..
                        } if tid == transfer_id => {
                            saved_path = sp;
                            break;
                        }
                        UiEvent::FileTransferStatusUpdated {
                            status: FileTransferStatus::FailedDirectUnavailable { reason },
                            ..
                        } => panic!("receiver transfer failed: {reason}"),
                        _ => {}
                    }
                }
            })
            .await
            .expect("timed out waiting for receiver completion");

            tokio::time::timeout(Duration::from_secs(6), async {
                while let Some(ev) = sender_rx.next().await {
                    match ev {
                        UiEvent::PeerP2pStatusChanged {
                            status: PeerP2pStatus::Punching(stage),
                            ..
                        } => {
                            panic!("sender should not re-punch on reused link: {stage}");
                        }
                        UiEvent::FileTransferStatusUpdated {
                            status: FileTransferStatus::Completed { .. },
                            ..
                        } => break,
                        UiEvent::FileTransferStatusUpdated {
                            status: FileTransferStatus::FailedDirectUnavailable { reason },
                            ..
                        } => panic!("sender transfer failed: {reason}"),
                        _ => {}
                    }
                }
            })
            .await
            .expect("timed out waiting for sender completion");

            assert_eq!(tokio::fs::read(saved_path.unwrap()).await.unwrap(), expected);
        }

        // 2. Alice sends 2 files and Bob sends 1 file back — ZERO re-punching!
        transfer_via_backend(&backend_a, &mut rx_a, &backend_b, &mut rx_b, &bob_id, f1, &p1).await;
        transfer_via_backend(&backend_a, &mut rx_a, &backend_b, &mut rx_b, &bob_id, f2, &p2).await;
        transfer_via_backend(&backend_b, &mut rx_b, &backend_a, &mut rx_a, &alice_id, f3, &p3).await;

        backend_a.send(BackendCommand::Disconnect);
        backend_b.send(BackendCommand::Disconnect);
        server.shutdown();
        let _ = tokio::fs::remove_dir_all(&tmp).await;
    }
}
